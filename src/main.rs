// SPDX-License-Identifier: GPL-3.0-or-later

use std::ffi::{OsStr, OsString};
use std::io::{self, Write};
use std::process::ExitCode;

#[cfg(any(test, all(windows, target_arch = "x86_64")))]
mod diagnostics;
#[cfg(any(test, all(windows, target_arch = "x86_64")))]
mod opal;
#[cfg(all(windows, target_arch = "x86_64"))]
mod windows;

const DEVICE_PREFIX: &str = r"\\.\PhysicalDrive";
const USAGE: &str = r"Usage: sedutil-rs inspect --json \\.\PhysicalDriveN
       sedutil-rs inspect-lr0 --legacy-scsi-salt --serial SERIAL --json \\.\PhysicalDriveN [--compat-rw-session]
       sedutil-rs inspect-locking --legacy-scsi-salt --serial SERIAL --json \\.\PhysicalDriveN [--range N] [--compat-rw-session]
       sedutil-rs provision-check --serial SERIAL --json \\.\PhysicalDriveN
       sedutil-rs psid-revert --dry-run --serial SERIAL --json \\.\PhysicalDriveN
       sedutil-rs unlock-lr0 --legacy-scsi-salt --serial SERIAL --json \\.\PhysicalDriveN [--auto-mount]
       sedutil-rs lock-lr0 --legacy-scsi-salt --serial SERIAL --json \\.\PhysicalDriveN [--auto-unmount]
       sedutil-rs --version

Inspect a USB/SCSI disk or change its global locking range state on Windows x64.
Run from an elevated terminal. The lock command requires an offline disk or --auto-unmount.";

#[derive(Debug, PartialEq, Eq)]
enum Action {
    Help,
    Version,
    Inspect(u32),
    InspectLr0 {
        index: u32,
        serial: String,
        compat_rw_session: bool,
    },
    InspectLocking {
        index: u32,
        serial: String,
        compat_rw_session: bool,
        range: Option<u16>,
    },
    Diagnose {
        index: u32,
        serial: String,
        kind: DiagnosticKind,
    },
    SetLr0 {
        index: u32,
        serial: String,
        locked: bool,
        manage_mount: bool,
    },
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum DiagnosticKind {
    ProvisionCheck,
    PsidRevertDryRun,
}

fn parse_args(args: &[OsString]) -> Result<Action, &'static str> {
    match args {
        [] => Ok(Action::Help),
        [flag] if flag == "--help" || flag == "-h" => Ok(Action::Help),
        [flag] if flag == "--version" || flag == "-V" => Ok(Action::Version),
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
        [
            cmd,
            profile,
            serial_flag,
            serial,
            json,
            device,
            options @ ..,
        ] if cmd == "inspect-locking"
            && profile == "--legacy-scsi-salt"
            && serial_flag == "--serial"
            && json == "--json" =>
        {
            let (range, compat_rw_session) = locking_options(options)?;
            Ok(Action::InspectLocking {
                index: disk_index(device)?,
                serial: disk_serial(serial)?,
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
            && profile == "--legacy-scsi-salt"
            && serial_flag == "--serial"
            && json == "--json"
            && (options.is_empty()
                || matches!(options, [flag] if
                    (cmd == "inspect-lr0" && flag == "--compat-rw-session")
                    || (cmd == "lock-lr0" && flag == "--auto-unmount")
                    || (cmd == "unlock-lr0" && flag == "--auto-mount"))) =>
        {
            let serial = disk_serial(serial)?;
            let index = disk_index(device)?;
            if cmd == "inspect-lr0" {
                Ok(Action::InspectLr0 {
                    index,
                    serial,
                    compat_rw_session: !options.is_empty(),
                })
            } else {
                Ok(Action::SetLr0 {
                    index,
                    serial,
                    locked: cmd == "lock-lr0",
                    manage_mount: !options.is_empty(),
                })
            }
        }
        _ => Err("unsupported arguments (see --help)"),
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
        Action::Inspect(index) => {
            let report = windows::inspect(format!("{DEVICE_PREFIX}{index}"))?;
            serde_json::to_writer_pretty(&mut out, &report)?;
            writeln!(out)?;
        }
        #[cfg(all(windows, target_arch = "x86_64"))]
        Action::InspectLr0 {
            index,
            serial,
            compat_rw_session,
        } => {
            let report = windows::inspect_lr0(
                format!("{DEVICE_PREFIX}{index}"),
                &serial,
                compat_rw_session,
            )?;
            serde_json::to_writer_pretty(&mut out, &report)?;
            writeln!(out)?;
        }
        #[cfg(all(windows, target_arch = "x86_64"))]
        Action::InspectLocking {
            index,
            serial,
            compat_rw_session,
            range,
        } => {
            let report = windows::inspect_locking(
                format!("{DEVICE_PREFIX}{index}"),
                &serial,
                compat_rw_session,
                range,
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
            let report = windows::diagnose(format!("{DEVICE_PREFIX}{index}"), &serial, kind)?;
            serde_json::to_writer_pretty(&mut out, &report)?;
            writeln!(out)?;
        }
        #[cfg(all(windows, target_arch = "x86_64"))]
        Action::SetLr0 {
            index,
            serial,
            locked,
            manage_mount,
        } => {
            let report = windows::set_lr0(
                format!("{DEVICE_PREFIX}{index}"),
                &serial,
                locked,
                manage_mount,
            )?;
            serde_json::to_writer_pretty(&mut out, &report)?;
            writeln!(out)?;
        }
        #[cfg(not(all(windows, target_arch = "x86_64")))]
        Action::Inspect(_)
        | Action::InspectLr0 { .. }
        | Action::InspectLocking { .. }
        | Action::Diagnose { .. }
        | Action::SetLr0 { .. } => {
            return Err("USB/SCSI inspection requires Windows x64".into());
        }
    }
    Ok(())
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
                compat_rw_session: false
            })
        );
        args.push("--compat-rw-session".into());
        assert_eq!(
            parse_args(&args),
            Ok(Action::InspectLr0 {
                index: 23,
                serial: "T7-123".into(),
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
    fn lock_and_unlock_require_the_serial_and_legacy_profile() {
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
                locked: false,
                manage_mount: false,
            })
        );
        args[0] = "lock-lr0".into();
        assert_eq!(
            parse_args(&args),
            Ok(Action::SetLr0 {
                index: 23,
                serial: "T7-123".into(),
                locked: true,
                manage_mount: false,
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
    fn mount_flags_are_opt_in_and_specific_to_the_operation() {
        for (command, correct, incorrect, locked) in [
            ("lock-lr0", "--auto-unmount", "--auto-mount", true),
            ("unlock-lr0", "--auto-mount", "--auto-unmount", false),
        ] {
            let mut args: Vec<_> = [
                command,
                "--legacy-scsi-salt",
                "--serial",
                "T7-123",
                "--json",
                r"\\.\PhysicalDrive23",
                correct,
            ]
            .into_iter()
            .map(OsString::from)
            .collect();
            assert_eq!(
                parse_args(&args),
                Ok(Action::SetLr0 {
                    index: 23,
                    serial: "T7-123".into(),
                    locked,
                    manage_mount: true,
                })
            );
            args.push(correct.into());
            assert!(parse_args(&args).is_err());
            args.pop();
            args[6] = incorrect.into();
            assert!(parse_args(&args).is_err());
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
