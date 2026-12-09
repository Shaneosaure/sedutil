// SPDX-License-Identifier: GPL-3.0-or-later

use std::process::Command;

#[test]
fn version_and_help_work_without_a_device() {
    let exe = env!("CARGO_BIN_EXE_sedutil-rs");
    let help = Command::new(exe).arg("--help").output().unwrap();
    assert!(help.status.success());
    assert!(String::from_utf8_lossy(&help.stdout).contains("inspect --json"));
    let help = String::from_utf8_lossy(&help.stdout);
    assert!(help.contains("list --json"));
    assert!(help.contains("inspect-locking PROFILE"));
    assert!(help.contains("--legacy-scsi-salt"));
    assert!(help.contains("provision-check --serial"));
    assert!(help.contains("psid-revert --dry-run"));
    assert!(help.contains("psid-revert --confirm-erase"));
    assert!(help.contains("take-ownership --device-serial-v1"));
    assert!(help.contains("activate-locking-sp PROFILE"));
    assert!(help.contains("enable-lr0-locking PROFILE"));
    let version = Command::new(exe).arg("--version").output().unwrap();
    assert!(version.status.success());
    assert_eq!(
        String::from_utf8_lossy(&version.stdout).trim(),
        concat!("sedutil-rs ", env!("CARGO_PKG_VERSION"))
    );
}

#[test]
fn unconfirmed_destructive_commands_and_volume_paths_are_rejected_by_the_cli() {
    let exe = env!("CARGO_BIN_EXE_sedutil-rs");
    for args in [
        &["list", "--json", r"\\.\PhysicalDrive0"][..],
        &["psid-revert", r"\\.\PhysicalDrive0"][..],
        &[
            "psid-revert",
            "--serial",
            "T7-123",
            "--json",
            r"\\.\PhysicalDrive0",
        ][..],
        &[
            "psid-revert",
            "--dry-run",
            "--psid",
            "invalid",
            "--serial",
            "T7-123",
            "--json",
            r"\\.\PhysicalDrive0",
        ][..],
        &[
            "psid-revert",
            "--confirm-erase",
            "--serial",
            "T7-123",
            "--json",
            "D:",
        ][..],
        &[
            "take-ownership",
            "--serial",
            "T7-123",
            "--json",
            r"\\.\PhysicalDrive0",
        ][..],
        &["inspect", "--json", "D:"][..],
    ] {
        let out = Command::new(exe).args(args).output().unwrap();
        assert_eq!(out.status.code(), Some(2));
        assert!(out.stdout.is_empty());
    }
}
