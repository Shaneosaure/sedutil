// SPDX-License-Identifier: GPL-3.0-or-later

#[cfg(all(windows, target_arch = "x86_64"))]
use sedutil_rs::windows::{self, DiskAddress};
use sedutil_rs::{CredentialProfile, DiagnosticKind, Lr0Operation, ProvisionStep};
use std::ffi::{OsStr, OsString};
use std::io::{self, Write};
use std::process::ExitCode;

const DEVICE_PREFIX: &str = r"\\.\PhysicalDrive";
const USAGE: &str = r"Usage: sedutil-rs list --json
       sedutil-rs inspect --json \\.\PhysicalDriveN
       sedutil-rs inspect-lr0 PROFILE --serial SERIAL --json \\.\PhysicalDriveN [--compat-rw-session]
       sedutil-rs inspect-locking PROFILE --serial SERIAL --json \\.\PhysicalDriveN [--range N] [--compat-rw-session]
       sedutil-rs provision-check --serial SERIAL --json \\.\PhysicalDriveN
       sedutil-rs take-ownership --device-serial-v1 --serial SERIAL --json \\.\PhysicalDriveN
       sedutil-rs activate-locking-sp PROFILE --serial SERIAL --json \\.\PhysicalDriveN
       sedutil-rs psid-revert --dry-run --serial SERIAL --json \\.\PhysicalDriveN
       sedutil-rs psid-revert --confirm-erase --serial SERIAL --json \\.\PhysicalDriveN
       sedutil-rs enable-lr0-locking PROFILE --serial SERIAL --json \\.\PhysicalDriveN
       sedutil-rs unlock-lr0 PROFILE --serial SERIAL --json \\.\PhysicalDriveN [--no-auto-mount]
       sedutil-rs lock-lr0 PROFILE --serial SERIAL --json \\.\PhysicalDriveN [--no-auto-unmount]
       sedutil-rs --version

PROFILE is --device-serial-v1 for new provisioning or --legacy-scsi-salt for
credentials previously set with the historical SCSI profile.

Inspect USB/SCSI and NVMe disks on Windows x64. LR0 operations use USB/SCSI.
Run from an elevated terminal. By default, lock-lr0 takes the disk offline
before locking and unlock-lr0 brings it online after a verified unlock.";

#[derive(Debug, PartialEq, Eq)]
enum Action {
    Help,
    Version,
    List,
    Inspect(u32),
    InspectLr0 {
        index: u32,
        serial: String,
        profile: CredentialProfile,
        compat_rw_session: bool,
    },
    InspectLocking {
        index: u32,
        serial: String,
        profile: CredentialProfile,
        compat_rw_session: bool,
        range: Option<u16>,
    },
    Diagnose {
        index: u32,
        serial: String,
        kind: DiagnosticKind,
    },
    Provision {
        index: u32,
        serial: String,
        profile: CredentialProfile,
        step: ProvisionStep,
    },
    RevertPsid {
        index: u32,
        serial: String,
    },
    SetLr0 {
        index: u32,
        serial: String,
        profile: CredentialProfile,
        operation: Lr0Operation,
        manage_mount: bool,
    },
}

fn parse_args(args: &[OsString]) -> Result<Action, &'static str> {
    match args {
        [] => Ok(Action::Help),
        [flag] if flag == "--help" || flag == "-h" => Ok(Action::Help),
        [flag] if flag == "--version" || flag == "-V" => Ok(Action::Version),
        [cmd, json] if cmd == "list" && json == "--json" => Ok(Action::List),
        [cmd, flag, device] if cmd == "inspect" && flag == "--json" => {
            Ok(Action::Inspect(disk_index(device)?))
        }
        [cmd, serial_flag, serial, json, device]
            if cmd == "provision-check" && serial_flag == "--serial" && json == "--json" =>
        {
            Ok(Action::Diagnose {
                index: disk_index(device)?,
                serial: disk_serial(serial)?,
                kind: DiagnosticKind::ProvisionCheck,
            })
        }
        [cmd, dry_run, serial_flag, serial, json, device]
            if cmd == "psid-revert"
                && dry_run == "--dry-run"
                && serial_flag == "--serial"
                && json == "--json" =>
        {
            Ok(Action::Diagnose {
                index: disk_index(device)?,
                serial: disk_serial(serial)?,
                kind: DiagnosticKind::PsidRevertDryRun,
            })
        }
        [cmd, confirm, serial_flag, serial, json, device]
            if cmd == "psid-revert"
                && confirm == "--confirm-erase"
                && serial_flag == "--serial"
                && json == "--json" =>
        {
            Ok(Action::RevertPsid {
                index: disk_index(device)?,
                serial: disk_serial(serial)?,
            })
        }
        [cmd, profile, serial_flag, serial, json, device]
            if (cmd == "take-ownership" || cmd == "activate-locking-sp")
                && serial_flag == "--serial"
                && json == "--json" =>
        {
            let profile = credential_profile(profile)?;
            let step = if cmd == "take-ownership" {
                if profile != CredentialProfile::DeviceSerialV1 {
                    return Err("take-ownership requires --device-serial-v1");
                }
                ProvisionStep::TakeOwnership
            } else {
                ProvisionStep::ActivateLockingSp
            };
            Ok(Action::Provision {
                index: disk_index(device)?,
                serial: disk_serial(serial)?,
                profile,
                step,
            })
        }
        [cmd, profile, serial_flag, serial, json, device]
            if cmd == "enable-lr0-locking" && serial_flag == "--serial" && json == "--json" =>
        {
            Ok(Action::SetLr0 {
                index: disk_index(device)?,
                serial: disk_serial(serial)?,
                profile: credential_profile(profile)?,
                operation: Lr0Operation::EnableLocking,
                manage_mount: false,
            })
        }
        [
            cmd,
            profile,
            serial_flag,
            serial,
            json,
            device,
            options @ ..,
        ] if cmd == "inspect-locking" && serial_flag == "--serial" && json == "--json" => {
            let (range, compat_rw_session) = locking_options(options)?;
            Ok(Action::InspectLocking {
                index: disk_index(device)?,
                serial: disk_serial(serial)?,
                profile: credential_profile(profile)?,
                compat_rw_session,
                range,
            })
        }
        [
            cmd,
            profile,
            serial_flag,
            serial,
            json,
            device,
            options @ ..,
        ] if (cmd == "inspect-lr0" || cmd == "unlock-lr0" || cmd == "lock-lr0")
            && serial_flag == "--serial"
            && json == "--json" =>
        {
            let serial = disk_serial(serial)?;
            let index = disk_index(device)?;
            let profile = credential_profile(profile)?;
            if cmd == "inspect-lr0" {
                let compat_rw_session = match options {
                    [] => false,
                    [flag] if flag == "--compat-rw-session" => true,
                    _ => return Err("unsupported inspect-lr0 options (see --help)"),
                };
                Ok(Action::InspectLr0 {
                    index,
                    serial,
                    profile,
                    compat_rw_session,
                })
            } else {
                let locked = cmd == "lock-lr0";
                let (enable, disable) = if locked {
                    ("--auto-unmount", "--no-auto-unmount")
                } else {
                    ("--auto-mount", "--no-auto-mount")
                };
                let manage_mount = match options {
                    [] => true,
                    [flag] if flag == enable => true,
                    [flag] if flag == disable => false,
                    _ => return Err("unsupported lock or unlock options (see --help)"),
                };
                Ok(Action::SetLr0 {
                    index,
                    serial,
                    profile,
                    operation: if locked {
                        Lr0Operation::Lock
                    } else {
                        Lr0Operation::Unlock
                    },
                    manage_mount,
                })
            }
        }
        _ => Err("unsupported arguments (see --help)"),
    }
}

fn credential_profile(profile: &OsStr) -> Result<CredentialProfile, &'static str> {
    match profile.to_str() {
        Some("--device-serial-v1") => Ok(CredentialProfile::DeviceSerialV1),
        Some("--legacy-scsi-salt") => Ok(CredentialProfile::LegacyScsiSalt),
        _ => Err("expected --device-serial-v1 or --legacy-scsi-salt"),
    }
}

fn locking_options(options: &[OsString]) -> Result<(Option<u16>, bool), &'static str> {
    let (value, compat) = match options {
        [] => return Ok((None, false)),
        [flag] if flag == "--compat-rw-session" => return Ok((None, true)),
        [range, number] if range == "--range" => (number, false),
        [range, number, compat] | [compat, range, number]
            if range == "--range" && compat == "--compat-rw-session" =>
        {
            (number, true)
        }
        _ => return Err("unsupported inspect-locking options (see --help)"),
    };
    let index = value
        .to_str()
        .filter(|s| !s.is_empty() && s.bytes().all(|b| b.is_ascii_digit()))
        .and_then(|s| s.parse().ok())
        .ok_or("expected --range as a decimal integer from 0 to 65535")?;
    Ok((Some(index), compat))
}

fn disk_serial(serial: &OsStr) -> Result<String, &'static str> {
    serial
        .to_str()
        .filter(|s| {
            !s.is_empty()
                && s.len() <= 256
                && s.trim() == *s
                && s.bytes().all(|b| b == b' ' || b.is_ascii_graphic())
        })
        .map(str::to_owned)
        .ok_or("expected a nonempty printable disk serial number")
}

fn disk_index(device: &OsStr) -> Result<u32, &'static str> {
    device
        .to_str()
        .and_then(|path| path.strip_prefix(DEVICE_PREFIX))
        .filter(|s| !s.is_empty() && s.bytes().all(|b| b.is_ascii_digit()))
        .and_then(|s| s.parse::<u32>().ok())
        .ok_or(r"expected a disk path of the form \\.\PhysicalDriveN")
}

fn run(action: Action) -> Result<(), Box<dyn std::error::Error>> {
    let mut out = io::stdout().lock();
    match action {
        Action::Help => writeln!(out, "{USAGE}")?,
        Action::Version => writeln!(out, "sedutil-rs {}", env!("CARGO_PKG_VERSION"))?,
        #[cfg(all(windows, target_arch = "x86_64"))]
        Action::List => {
            serde_json::to_writer_pretty(&mut out, &windows::list_disks()?)?;
            writeln!(out)?;
        }
        #[cfg(all(windows, target_arch = "x86_64"))]
        Action::Inspect(index) => {
            let report = windows::inspect(&DiskAddress::physical(index))?;
            serde_json::to_writer_pretty(&mut out, &report)?;
            writeln!(out)?;
        }
        #[cfg(all(windows, target_arch = "x86_64"))]
        Action::InspectLr0 {
            index,
            serial,
            profile,
            compat_rw_session,
        } => {
            let address = DiskAddress::physical(index);
            let report =
                windows::inspect_lr0(&address, &serial, profile, compat_rw_session, || {
                    prompt_admin1("Read LR0", &address, &serial)
                })?;
            serde_json::to_writer_pretty(&mut out, &report)?;
            writeln!(out)?;
        }
        #[cfg(all(windows, target_arch = "x86_64"))]
        Action::InspectLocking {
            index,
            serial,
            profile,
            compat_rw_session,
            range,
        } => {
            let address = DiskAddress::physical(index);
            let report = windows::inspect_locking(
                &address,
                &serial,
                profile,
                compat_rw_session,
                range,
                || prompt_admin1("Read locking ranges", &address, &serial),
            )?;
            serde_json::to_writer_pretty(&mut out, &report)?;
            writeln!(out)?;
        }
        #[cfg(all(windows, target_arch = "x86_64"))]
        Action::Diagnose {
            index,
            serial,
            kind,
        } => {
            let report = windows::diagnose(&DiskAddress::physical(index), &serial, kind)?;
            serde_json::to_writer_pretty(&mut out, &report)?;
            writeln!(out)?;
        }
        #[cfg(all(windows, target_arch = "x86_64"))]
        Action::Provision {
            index,
            serial,
            profile,
            step,
        } => {
            use zeroize::Zeroizing;
            let address = DiskAddress::physical(index);
            let report = windows::provision(&address, &serial, step, profile, || {
                let path = address.physical_path();
                let label = match step {
                    ProvisionStep::TakeOwnership => "New SID password",
                    ProvisionStep::ActivateLockingSp => {
                        "Current SID password to activate the Locking SP"
                    }
                };
                let password = Zeroizing::new(rpassword::prompt_password(format!(
                    "{label} for {path} (serial {serial}): "
                ))?);
                if step == ProvisionStep::TakeOwnership {
                    let confirmation = Zeroizing::new(rpassword::prompt_password(
                        "Confirm the new SID password: ",
                    )?);
                    if *password != *confirmation {
                        return Err("SID passwords do not match".into());
                    }
                }
                Ok(password)
            })?;
            serde_json::to_writer_pretty(&mut out, &report)?;
            writeln!(out)?;
        }
        #[cfg(all(windows, target_arch = "x86_64"))]
        Action::RevertPsid { index, serial } => {
            use zeroize::Zeroizing;
            let address = DiskAddress::physical(index);
            let report = windows::revert_psid(&address, &serial, || {
                let path = address.physical_path();
                let confirmation = rpassword::prompt_password(format!(
                    "PSID Revert permanently erases data on {path}. Type its serial ({serial}) to confirm: "
                ))?;
                if confirmation != serial {
                    return Err("disk serial confirmation did not match".into());
                }
                Ok(Zeroizing::new(rpassword::prompt_password(
                    "PSID printed on the disk: ",
                )?))
            })?;
            serde_json::to_writer_pretty(&mut out, &report)?;
            writeln!(out)?;
        }
        #[cfg(all(windows, target_arch = "x86_64"))]
        Action::SetLr0 {
            index,
            serial,
            profile,
            operation,
            manage_mount,
        } => {
            let address = DiskAddress::physical(index);
            let label = match operation {
                Lr0Operation::EnableLocking => "Enable read and write locking for LR0",
                Lr0Operation::Lock if manage_mount => "Take disk offline and lock LR0",
                Lr0Operation::Lock => "Lock LR0",
                Lr0Operation::Unlock => "Unlock LR0",
            };
            let report =
                windows::set_lr0(&address, &serial, profile, operation, manage_mount, || {
                    prompt_admin1(label, &address, &serial)
                })?;
            serde_json::to_writer_pretty(&mut out, &report)?;
            writeln!(out)?;
        }
        #[cfg(not(all(windows, target_arch = "x86_64")))]
        Action::List
        | Action::Inspect(_)
        | Action::InspectLr0 { .. }
        | Action::InspectLocking { .. }
        | Action::Diagnose { .. }
        | Action::Provision { .. }
        | Action::RevertPsid { .. }
        | Action::SetLr0 { .. } => {
            return Err("disk operations require Windows x64".into());
        }
    }
    Ok(())
}

#[cfg(all(windows, target_arch = "x86_64"))]
fn prompt_admin1(
    action: &str,
    address: &DiskAddress,
    serial: &str,
) -> windows::Result<zeroize::Zeroizing<String>> {
    let path = address.physical_path();
    let prompt = format!("{action}. Admin1 password for {path} (serial {serial}): ");
    Ok(zeroize::Zeroizing::new(rpassword::prompt_password(prompt)?))
}

fn main() -> ExitCode {
    match parse_args(&std::env::args_os().skip(1).collect::<Vec<_>>()) {
        Ok(action) => match run(action) {
            Ok(()) => ExitCode::SUCCESS,
            Err(error) => {
                let _ = writeln!(io::stderr().lock(), "sedutil-rs: {error}");
                ExitCode::FAILURE
            }
        },
        Err(error) => {
            let _ = writeln!(io::stderr().lock(), "sedutil-rs: {error}");
            ExitCode::from(2)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn cli(args: &[&str]) -> Result<Action, &'static str> {
        parse_args(&args.iter().map(OsString::from).collect::<Vec<_>>())
    }

    #[test]
    fn alpha7_diagnostics_require_an_explicit_disk_and_serial() {
        for (command, kind) in [
            (&["provision-check"][..], DiagnosticKind::ProvisionCheck),
            (
                &["psid-revert", "--dry-run"][..],
                DiagnosticKind::PsidRevertDryRun,
            ),
        ] {
            let mut args = command.to_vec();
            args.extend(["--serial", "T7-123", "--json", r"\\.\PhysicalDrive23"]);
            assert_eq!(
                cli(&args),
                Ok(Action::Diagnose {
                    index: 23,
                    serial: "T7-123".into(),
                    kind,
                }),
            );
            *args.last_mut().unwrap() = "D:";
            assert!(cli(&args).is_err());
            *args.last_mut().unwrap() = r"\\.\PhysicalDrive23";
            args[command.len() + 1] = " ";
            assert!(cli(&args).is_err());
        }
    }

    #[test]
    fn inspect_locking_accepts_one_range_selector_and_session_flag() {
        let prefix = [
            "inspect-locking",
            "--legacy-scsi-salt",
            "--serial",
            "T7-123",
            "--json",
            r"\\.\PhysicalDrive23",
        ];
        assert_eq!(
            cli(&prefix),
            Ok(Action::InspectLocking {
                index: 23,
                serial: "T7-123".into(),
                profile: CredentialProfile::LegacyScsiSalt,
                compat_rw_session: false,
                range: None,
            }),
        );
        for suffix in [
            ["--range", "1", "--compat-rw-session"],
            ["--compat-rw-session", "--range", "1"],
        ] {
            assert_eq!(
                cli(&[prefix.as_slice(), &suffix].concat()),
                Ok(Action::InspectLocking {
                    index: 23,
                    serial: "T7-123".into(),
                    profile: CredentialProfile::LegacyScsiSalt,
                    compat_rw_session: true,
                    range: Some(1),
                }),
            );
        }
        for suffix in [
            &["--range", "1", "--range", "2"][..],
            &["--range", "65536"][..],
            &["--range", "+1"][..],
            &["--auto-unmount"][..],
        ] {
            assert!(cli(&[prefix.as_slice(), suffix].concat()).is_err());
        }
    }

    fn inspect_args(path: &str) -> Vec<OsString> {
        ["inspect", "--json", path]
            .into_iter()
            .map(OsString::from)
            .collect()
    }

    #[test]
    fn accepts_explicit_physical_disk_path() {
        assert_eq!(
            parse_args(&inspect_args(r"\\.\PhysicalDrive23")),
            Ok(Action::Inspect(23))
        );
    }

    #[test]
    fn lr0_requires_the_explicit_profile_and_serial() {
        let mut args: Vec<OsString> = [
            "inspect-lr0",
            "--legacy-scsi-salt",
            "--serial",
            "T7-123",
            "--json",
            r"\\.\PhysicalDrive23",
        ]
        .into_iter()
        .map(OsString::from)
        .collect();
        assert_eq!(
            parse_args(&args),
            Ok(Action::InspectLr0 {
                index: 23,
                serial: "T7-123".into(),
                profile: CredentialProfile::LegacyScsiSalt,
                compat_rw_session: false
            })
        );
        args.push("--compat-rw-session".into());
        assert_eq!(
            parse_args(&args),
            Ok(Action::InspectLr0 {
                index: 23,
                serial: "T7-123".into(),
                profile: CredentialProfile::LegacyScsiSalt,
                compat_rw_session: true,
            })
        );
        args.push("--compat-rw-session".into());
        assert!(parse_args(&args).is_err());
        args.truncate(6);
        args[1] = "--password".into();
        assert!(parse_args(&args).is_err());
        args[1] = "--legacy-scsi-salt".into();
        args[3] = "".into();
        assert!(parse_args(&args).is_err());
    }

    #[test]
    fn new_sid_uses_the_device_profile_and_existing_sid_can_use_either_profile() {
        let mut args = [
            "take-ownership",
            "--device-serial-v1",
            "--serial",
            "T7-123",
            "--json",
            r"\\.\PhysicalDrive23",
        ];
        assert_eq!(
            cli(&args),
            Ok(Action::Provision {
                index: 23,
                serial: "T7-123".into(),
                profile: CredentialProfile::DeviceSerialV1,
                step: ProvisionStep::TakeOwnership,
            })
        );
        args[1] = "--legacy-scsi-salt";
        assert!(cli(&args).is_err());
        args[0] = "activate-locking-sp";
        for (flag, profile) in [
            ("--device-serial-v1", CredentialProfile::DeviceSerialV1),
            ("--legacy-scsi-salt", CredentialProfile::LegacyScsiSalt),
        ] {
            args[1] = flag;
            assert_eq!(
                cli(&args),
                Ok(Action::Provision {
                    index: 23,
                    serial: "T7-123".into(),
                    profile,
                    step: ProvisionStep::ActivateLockingSp,
                })
            );
        }
    }

    #[test]
    fn lock_and_unlock_require_the_serial_and_explicit_profile() {
        let mut args: Vec<OsString> = [
            "unlock-lr0",
            "--legacy-scsi-salt",
            "--serial",
            "T7-123",
            "--json",
            r"\\.\PhysicalDrive23",
        ]
        .into_iter()
        .map(OsString::from)
        .collect();
        assert_eq!(
            parse_args(&args),
            Ok(Action::SetLr0 {
                index: 23,
                serial: "T7-123".into(),
                profile: CredentialProfile::LegacyScsiSalt,
                operation: Lr0Operation::Unlock,
                manage_mount: true,
            })
        );
        args[0] = "lock-lr0".into();
        assert_eq!(
            parse_args(&args),
            Ok(Action::SetLr0 {
                index: 23,
                serial: "T7-123".into(),
                profile: CredentialProfile::LegacyScsiSalt,
                operation: Lr0Operation::Lock,
                manage_mount: true,
            })
        );
        args.push("--compat-rw-session".into());
        assert!(parse_args(&args).is_err());
        args.truncate(6);
        args[3] = "".into();
        assert!(parse_args(&args).is_err());
        args[3] = "T7-123".into();
        args[1] = "--password".into();
        assert!(parse_args(&args).is_err());
    }

    #[test]
    fn enable_locking_requires_the_serial_and_profile_and_rejects_mount_flags() {
        let mut args: Vec<OsString> = [
            "enable-lr0-locking",
            "--legacy-scsi-salt",
            "--serial",
            "T7-123",
            "--json",
            r"\\.\PhysicalDrive23",
        ]
        .into_iter()
        .map(OsString::from)
        .collect();
        assert_eq!(
            parse_args(&args),
            Ok(Action::SetLr0 {
                index: 23,
                serial: "T7-123".into(),
                profile: CredentialProfile::LegacyScsiSalt,
                operation: Lr0Operation::EnableLocking,
                manage_mount: false,
            })
        );
        args.push("--auto-unmount".into());
        assert!(parse_args(&args).is_err());
        args.pop();
        args[3] = "".into();
        assert!(parse_args(&args).is_err());
        args[3] = "T7-123".into();
        args[1] = "--password".into();
        assert!(parse_args(&args).is_err());
    }

    #[test]
    fn mount_flags_support_manual_mode_and_legacy_scripts() {
        for (command, enable, disable, wrong_enable, wrong_disable, operation) in [
            (
                "lock-lr0",
                "--auto-unmount",
                "--no-auto-unmount",
                "--auto-mount",
                "--no-auto-mount",
                Lr0Operation::Lock,
            ),
            (
                "unlock-lr0",
                "--auto-mount",
                "--no-auto-mount",
                "--auto-unmount",
                "--no-auto-unmount",
                Lr0Operation::Unlock,
            ),
        ] {
            let mut args: Vec<_> = [
                command,
                "--legacy-scsi-salt",
                "--serial",
                "T7-123",
                "--json",
                r"\\.\PhysicalDrive23",
            ]
            .into_iter()
            .map(OsString::from)
            .collect();
            for (option, manage_mount) in [(enable, true), (disable, false)] {
                args.push(option.into());
                assert_eq!(
                    parse_args(&args),
                    Ok(Action::SetLr0 {
                        index: 23,
                        serial: "T7-123".into(),
                        profile: CredentialProfile::LegacyScsiSalt,
                        operation,
                        manage_mount,
                    })
                );
                args.push(option.into());
                assert!(parse_args(&args).is_err());
                args.truncate(6);
            }
            args.push(enable.into());
            args.push(disable.into());
            assert!(parse_args(&args).is_err());
            args.truncate(6);
            for option in [wrong_enable, wrong_disable] {
                args.push(option.into());
                assert!(parse_args(&args).is_err());
                args.pop();
            }
        }
    }

    #[test]
    fn rejects_volume_paths_and_device_path_suffixes() {
        for path in [
            "D:",
            r"\\.\C:",
            r"\\.\PhysicalDrive",
            r"\\.\PhysicalDrive+1",
            r"\\.\PhysicalDrive1\foo",
            r"\\.\PhysicalDrive4294967296",
            r"\\?\GLOBALROOT\Device\Harddisk0",
        ] {
            assert!(parse_args(&inspect_args(path)).is_err(), "{path}");
        }
    }
}
