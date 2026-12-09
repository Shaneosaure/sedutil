// SPDX-License-Identifier: GPL-3.0-or-later

use std::ffi::{OsString, c_void};
use std::fs::{File, OpenOptions};
use std::io;
use std::mem::{offset_of, size_of};
use std::os::windows::{ffi::OsStringExt, fs::OpenOptionsExt, io::AsRawHandle};
use std::ptr::{from_mut, null, null_mut};
use std::sync::mpsc::SyncSender;

use serde::Serialize;
use windows_sys::Win32::{
    Devices::DeviceAndDriverInstallation::{
        CM_GET_DEVICE_INTERFACE_LIST_PRESENT, CM_Get_Device_Interface_List_SizeW,
        CM_Get_Device_Interface_ListW, CM_NOTIFY_ACTION, CM_NOTIFY_ACTION_DEVICEINTERFACEARRIVAL,
        CM_NOTIFY_ACTION_DEVICEINTERFACEREMOVAL, CM_NOTIFY_EVENT_DATA, CM_NOTIFY_FILTER,
        CM_NOTIFY_FILTER_0_0, CM_NOTIFY_FILTER_TYPE_DEVICEINTERFACE, CM_Register_Notification,
        CM_Unregister_Notification, CR_BUFFER_SMALL, CR_SUCCESS, HCMNOTIFICATION,
    },
    Storage::FileSystem::{
        BusTypeAta as BUS_ATA, BusTypeNvme as BUS_NVME, BusTypeRAID as BUS_RAID,
        BusTypeSas as BUS_SAS, BusTypeSata as BUS_SATA, BusTypeScsi as BUS_SCSI,
        BusTypeUsb as BUS_USB, BusTypeVirtual as BUS_VIRTUAL, FILE_SHARE_READ, FILE_SHARE_WRITE,
    },
    System::{
        IO::DeviceIoControl,
        Ioctl::{
            DISK_GEOMETRY_EX, IOCTL_DISK_GET_DRIVE_GEOMETRY_EX, IOCTL_STORAGE_GET_DEVICE_NUMBER,
            STORAGE_DEVICE_DESCRIPTOR, STORAGE_DEVICE_NUMBER, StorageDeviceProperty,
        },
    },
};
use windows_sys::core::GUID;

use super::{
    DiskAddress, Report, Result, descriptor_string, disk_is_offline, inspect, read_u32,
    serial_number, storage_property,
};

const DISK_INTERFACE: GUID = GUID::from_u128(0x53f56307_b6bf_11d0_94f2_00a0c91efb8b);

#[derive(Debug, Serialize)]
pub struct Inventory {
    schema_version: u8,
    pub disks: Vec<DiskInfo>,
    pub unavailable_interfaces: usize,
}

#[derive(Debug, Serialize)]
pub struct DiskInfo {
    #[serde(skip)]
    pub address: DiskAddress,
    pub device: String,
    pub model: String,
    pub serial_number: Option<String>,
    pub bus: &'static str,
    pub size_bytes: Option<u64>,
    pub windows_offline: Option<bool>,
    #[serde(flatten)]
    pub probe: ProbeStatus,
}

#[derive(Debug, Serialize)]
#[serde(tag = "opal_status", rename_all = "snake_case")]
pub enum ProbeStatus {
    OpalV2 { report: Report },
    OpalV1 { report: Report },
    OpalNotAdvertised { report: Report },
    ProbeUnavailable { error: String },
    TransportUnsupported,
}

impl ProbeStatus {
    pub fn from_report(report: Report) -> Self {
        if report.discovery.opal_v2.is_some() {
            Self::OpalV2 { report }
        } else if report.discovery.feature_codes.contains(&0x0200) {
            Self::OpalV1 { report }
        } else {
            Self::OpalNotAdvertised { report }
        }
    }

    pub fn report(&self) -> Option<&Report> {
        match self {
            Self::OpalV2 { report }
            | Self::OpalV1 { report }
            | Self::OpalNotAdvertised { report } => Some(report),
            Self::ProbeUnavailable { .. } | Self::TransportUnsupported => None,
        }
    }
}

/// Enumerate Windows disk interfaces and run Discovery 0 on USB/SCSI and NVMe disks.
/// A failed probe is reported separately from a successful probe without Opal.
pub fn list_disks() -> Result<Inventory> {
    let mut disks = Vec::new();
    let mut unavailable_interfaces = 0;
    for path in disk_interfaces()? {
        match disk_info(path) {
            Ok(info) => disks.push(info),
            Err(_) => unavailable_interfaces += 1,
        }
    }
    disks.sort_by_key(|disk| disk.address.number());
    disks.dedup_by_key(|disk| disk.address.number());
    Ok(Inventory {
        schema_version: 1,
        disks,
        unavailable_interfaces,
    })
}

/// Refresh metadata and, where supported, the read-only Opal probe of a listed disk.
pub fn inspect_disk(address: &DiskAddress, serial: Option<&str>) -> Result<DiskInfo> {
    let path = address
        .interface
        .clone()
        .ok_or("disk interface unavailable")?;
    let disk = disk_info(path)?;
    if disk.address != *address || disk.serial_number.as_deref() != serial {
        return Err("disk identity changed; refresh the disk list".into());
    }
    Ok(disk)
}

fn disk_info(path: OsString) -> Result<DiskInfo> {
    // A metadata-only handle also enumerates disks that decline SCSI pass-through.
    let file = OpenOptions::new()
        .access_mode(0)
        .share_mode(FILE_SHARE_READ | FILE_SHARE_WRITE)
        .open(&path)?;
    let number = disk_number(&file)?;
    let address = DiskAddress {
        number,
        interface: Some(path),
    };
    let device = address.physical_path();
    let windows_offline = disk_is_offline(&file).ok();
    let size_bytes = disk_size(&file);
    let mut info = DiskInfo {
        address,
        device,
        model: format!("Disk {number}"),
        serial_number: None,
        bus: "Unknown",
        size_bytes,
        windows_offline,
        probe: ProbeStatus::TransportUnsupported,
    };
    let descriptor = match storage_property(&file, StorageDeviceProperty, "device descriptor") {
        Ok(descriptor) => descriptor,
        Err(error) => {
            info.probe = ProbeStatus::ProbeUnavailable {
                error: error.to_string(),
            };
            return Ok(info);
        }
    };
    let bus = read_u32(&descriptor, offset_of!(STORAGE_DEVICE_DESCRIPTOR, BusType))? as i32;
    info.bus = match bus {
        BUS_USB => "USB",
        BUS_NVME => "NVMe",
        BUS_SATA => "SATA",
        BUS_ATA => "ATA",
        BUS_SAS => "SAS",
        BUS_SCSI => "SCSI",
        BUS_RAID => "RAID",
        BUS_VIRTUAL => "Virtual",
        _ => "Other",
    };
    info.model = descriptor_string(
        &descriptor,
        offset_of!(STORAGE_DEVICE_DESCRIPTOR, ProductIdOffset),
    )
    .ok()
    .flatten()
    .unwrap_or(info.model);
    info.serial_number = serial_number(&descriptor).ok().flatten();
    drop(file);
    if matches!(bus, BUS_USB | BUS_NVME) {
        info.probe = match inspect(&info.address) {
            Ok(report) if report.serial_number == info.serial_number && report.bus == info.bus => {
                ProbeStatus::from_report(report)
            }
            Ok(_) => ProbeStatus::ProbeUnavailable {
                error: "disk identity changed during enumeration".into(),
            },
            Err(error) => ProbeStatus::ProbeUnavailable {
                error: error.to_string(),
            },
        };
    }
    Ok(info)
}

pub(super) fn disk_number(file: &File) -> Result<u32> {
    let mut device = STORAGE_DEVICE_NUMBER::default();
    let mut returned = 0;
    // SAFETY: the live file handle and writable output are valid for this synchronous IOCTL.
    let ok = unsafe {
        DeviceIoControl(
            file.as_raw_handle(),
            IOCTL_STORAGE_GET_DEVICE_NUMBER,
            null(),
            0,
            from_mut(&mut device).cast(),
            size_of::<STORAGE_DEVICE_NUMBER>() as u32,
            &mut returned,
            null_mut(),
        )
    };
    if ok == 0 {
        return Err(io::Error::last_os_error().into());
    }
    if returned as usize != size_of::<STORAGE_DEVICE_NUMBER>() || device.DeviceNumber == u32::MAX {
        return Err("invalid Windows disk number response".into());
    }
    Ok(device.DeviceNumber)
}

fn disk_size(file: &File) -> Option<u64> {
    let mut geometry = DISK_GEOMETRY_EX::default();
    let mut returned = 0;
    // SAFETY: the handle and writable geometry buffer stay live until the call returns.
    let ok = unsafe {
        DeviceIoControl(
            file.as_raw_handle(),
            IOCTL_DISK_GET_DRIVE_GEOMETRY_EX,
            null(),
            0,
            from_mut(&mut geometry).cast(),
            size_of::<DISK_GEOMETRY_EX>() as u32,
            &mut returned,
            null_mut(),
        )
    };
    (ok != 0 && returned as usize >= offset_of!(DISK_GEOMETRY_EX, Data) && geometry.DiskSize > 0)
        .then_some(geometry.DiskSize as u64)
}

fn disk_interfaces() -> Result<Vec<OsString>> {
    // The disk set can change between the size query and the read.
    for _ in 0..4 {
        let mut len = 0;
        // SAFETY: the class GUID and output length are valid, and a null device ID
        // requests the list for all devices in the interface class.
        let status = unsafe {
            CM_Get_Device_Interface_List_SizeW(
                &mut len,
                &DISK_INTERFACE,
                null(),
                CM_GET_DEVICE_INTERFACE_LIST_PRESENT,
            )
        };
        if status != CR_SUCCESS {
            return Err(
                format!("sizing the Windows disk interface list: CONFIGRET {status:#x}").into(),
            );
        }
        let mut buffer = vec![0u16; len as usize];
        // SAFETY: the buffer has exactly len UTF-16 elements, as required by the API.
        let status = unsafe {
            CM_Get_Device_Interface_ListW(
                &DISK_INTERFACE,
                null(),
                buffer.as_mut_ptr(),
                len,
                CM_GET_DEVICE_INTERFACE_LIST_PRESENT,
            )
        };
        match status {
            CR_BUFFER_SMALL => continue,
            CR_SUCCESS => {
                return Ok(buffer
                    .split(|unit| *unit == 0)
                    .take_while(|path| !path.is_empty())
                    .map(OsString::from_wide)
                    .collect());
            }
            _ => {
                return Err(format!(
                    "reading the Windows disk interface list: CONFIGRET {status:#x}"
                )
                .into());
            }
        }
    }
    Err("the Windows disk interface list kept changing".into())
}

pub struct DiskNotifications {
    handle: HCMNOTIFICATION,
    sender: *mut SyncSender<()>,
}

/// Coalesce Windows disk-interface arrivals and removals into a bounded channel.
/// The callback never opens a device or waits for the receiver.
pub fn watch_disks(sender: SyncSender<()>) -> Result<DiskNotifications> {
    let mut filter = CM_NOTIFY_FILTER {
        cbSize: size_of::<CM_NOTIFY_FILTER>() as u32,
        FilterType: CM_NOTIFY_FILTER_TYPE_DEVICEINTERFACE,
        ..Default::default()
    };
    filter.u.DeviceInterface = CM_NOTIFY_FILTER_0_0 {
        ClassGuid: DISK_INTERFACE,
    };
    let sender = Box::into_raw(Box::new(sender));
    let mut handle = null_mut();
    // SAFETY: the filter and handle output live through registration. The context
    // is a boxed SyncSender kept alive until unregistration completes.
    let status = unsafe {
        CM_Register_Notification(&filter, sender.cast(), Some(disk_changed), &mut handle)
    };
    if status != CR_SUCCESS {
        // SAFETY: registration failed, so no callback owns the pointer.
        drop(unsafe { Box::from_raw(sender) });
        return Err(
            format!("registering Windows disk notifications: CONFIGRET {status:#x}").into(),
        );
    }
    Ok(DiskNotifications { handle, sender })
}

unsafe extern "system" fn disk_changed(
    _: HCMNOTIFICATION,
    context: *const c_void,
    action: CM_NOTIFY_ACTION,
    _: *const CM_NOTIFY_EVENT_DATA,
    _: u32,
) -> u32 {
    if matches!(
        action,
        CM_NOTIFY_ACTION_DEVICEINTERFACEARRIVAL | CM_NOTIFY_ACTION_DEVICEINTERFACEREMOVAL
    ) {
        // SAFETY: the registered context is our live SyncSender.
        let sender = unsafe { &*context.cast::<SyncSender<()>>() };
        let _ = sender.try_send(());
    }
    0
}

impl Drop for DiskNotifications {
    fn drop(&mut self) {
        // SAFETY: this handle comes from successful registration. The API waits
        // for outstanding callbacks before returning success.
        if unsafe { CM_Unregister_Notification(self.handle) } == CR_SUCCESS {
            // SAFETY: unregistration completed and this is the only owning pointer.
            drop(unsafe { Box::from_raw(self.sender) });
        }
        // On unregistration failure the system may still use the context.
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::discovery::Discovery;

    #[test]
    fn classifies_discovery_from_another_vendor_and_distinguishes_failed_probes() {
        let report = Report {
            schema_version: 1,
            device: DiskAddress::physical(4).physical_path(),
            bus: "USB",
            vendor_id: "Example".into(),
            product_id: "Lab SSD".into(),
            firmware_revision: String::new(),
            serial_number: Some("LAB-4".into()),
            legacy_scsi_salt_hex: Some(String::new()),
            discovery: Discovery::parse(include_bytes!("../../tests/fixtures/discovery.bin"))
                .unwrap(),
        };
        let ProbeStatus::OpalV2 { mut report } = ProbeStatus::from_report(report) else {
            panic!("Opal 2.0 is advertised");
        };
        report.discovery.opal_v2 = None;
        report.discovery.feature_codes = vec![0x0200];
        let ProbeStatus::OpalV1 { mut report } = ProbeStatus::from_report(report) else {
            panic!("Opal 1.0 is advertised");
        };
        report.discovery.feature_codes.clear();
        assert!(matches!(
            ProbeStatus::from_report(report),
            ProbeStatus::OpalNotAdvertised { .. }
        ));
        let denied = ProbeStatus::ProbeUnavailable {
            error: "access denied".into(),
        };
        assert!(denied.report().is_none());
    }
}
