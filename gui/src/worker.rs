// SPDX-License-Identifier: GPL-3.0-or-later

use std::path::PathBuf;
use std::sync::mpsc::{self, Receiver, Sender};
use std::thread;

use eframe::egui;
use sedutil_rs::windows::{
    self, AuthenticatedReport, DiagnosticReport, DiskAddress, DiskInfo, Inventory, LockingReport,
    ProvisionReport, PsidRevertReport, SetLr0Report,
};
use sedutil_rs::{CredentialProfile, DiagnosticKind, Lr0Operation, ProvisionStep};
use serde_json::Value;
use zeroize::Zeroizing;

#[derive(Clone, PartialEq, Eq)]
pub struct Target {
    pub address: DiskAddress,
    pub serial: Option<String>,
}

impl From<&DiskInfo> for Target {
    fn from(disk: &DiskInfo) -> Self {
        Self {
            address: disk.address.clone(),
            serial: disk.serial_number.clone(),
        }
    }
}

impl Target {
    pub fn matches(&self, disk: &DiskInfo) -> bool {
        self.address == disk.address && self.serial == disk.serial_number
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub enum Operation {
    Inspect,
    ReadLr0(bool),
    ReadRanges(Option<u16>, bool),
    Diagnose(DiagnosticKind),
    Provision(ProvisionStep),
    RevertPsid,
    Change(Lr0Operation, bool),
}

impl Operation {
    pub fn label(self) -> &'static str {
        match self {
            Self::Inspect => "Inspecter le disque",
            Self::ReadLr0(_) => "Lire LR0",
            Self::ReadRanges(Some(_), _) => "Lire la plage choisie",
            Self::ReadRanges(None, _) => "Lire toutes les plages",
            Self::Diagnose(DiagnosticKind::ProvisionCheck) => "Vérifier le provisionnement",
            Self::Diagnose(DiagnosticKind::PsidRevertDryRun) => {
                "Prévisualiser la réinitialisation PSID"
            }
            Self::Provision(ProvisionStep::TakeOwnership) => "Définir le mot de passe SID",
            Self::Provision(ProvisionStep::ActivateLockingSp) => "Activer le Locking SP",
            Self::RevertPsid => "Réinitialiser par PSID et effacer le disque",
            Self::Change(Lr0Operation::EnableLocking, _) => "Activer les verrous LR0",
            Self::Change(Lr0Operation::Lock, true) => "Verrouiller et démonter",
            Self::Change(Lr0Operation::Lock, false) => "Verrouiller LR0",
            Self::Change(Lr0Operation::Unlock, true) => "Déverrouiller et remonter",
            Self::Change(Lr0Operation::Unlock, false) => "Déverrouiller LR0",
        }
    }

    pub fn error_detail(self, error: &str) -> String {
        if matches!(self, Self::ReadLr0(false) | Self::ReadRanges(_, false))
            && error == "StartSession: INVALID_PARAMETER (0x0c)"
        {
            format!(
                "Le disque a rejeté cette ouverture de session en lecture seule. Activez le mode lecture/écriture compatible et relancez la lecture. {error}"
            )
        } else if error == "StartSession: NOT_AUTHORIZED (0x01)"
            && matches!(
                self,
                Self::ReadLr0(_)
                    | Self::ReadRanges(..)
                    | Self::Change(..)
                    | Self::Provision(ProvisionStep::ActivateLockingSp)
            )
        {
            format!(
                "Authentification refusée. Vérifiez le mot de passe et le profil utilisé lors du provisionnement. {error}"
            )
        } else {
            error.to_owned()
        }
    }

    pub fn changes_state(self) -> bool {
        matches!(
            self,
            Self::Change(..) | Self::Provision(_) | Self::RevertPsid
        )
    }

    pub fn needs_password(self) -> bool {
        matches!(
            self,
            Self::ReadLr0(_)
                | Self::ReadRanges(..)
                | Self::Change(..)
                | Self::Provision(_)
                | Self::RevertPsid
        )
    }
}

pub enum Request {
    Scan,
    Run {
        target: Target,
        operation: Operation,
        profile: CredentialProfile,
        password: Option<Zeroizing<String>>,
    },
    Save(PathBuf, Value),
}

pub enum Output {
    Inspection(DiskInfo),
    Lr0(AuthenticatedReport),
    Ranges(LockingReport),
    Diagnostic(DiagnosticReport),
    Provision(ProvisionReport),
    Reverted(PsidRevertReport),
    Transition(SetLr0Report),
}

impl Output {
    pub fn json(&self) -> serde_json::Result<Value> {
        match self {
            Self::Inspection(report) => serde_json::to_value(report),
            Self::Lr0(report) => serde_json::to_value(report),
            Self::Ranges(report) => serde_json::to_value(report),
            Self::Diagnostic(report) => serde_json::to_value(report),
            Self::Provision(report) => serde_json::to_value(report),
            Self::Reverted(report) => serde_json::to_value(report),
            Self::Transition(report) => serde_json::to_value(report),
        }
    }
}

pub enum Reply {
    Scanned(Result<Inventory, String>),
    Worked(Target, Operation, Result<Box<Output>, String>),
    Saved(Result<PathBuf, String>),
}

pub fn start(ctx: egui::Context) -> (Sender<Request>, Receiver<Reply>) {
    let (to_worker, requests) = mpsc::channel();
    let (replies, from_worker) = mpsc::channel();
    thread::spawn(move || {
        for request in requests {
            let reply = match request {
                Request::Scan => Reply::Scanned(windows::list_disks().map_err(|e| e.to_string())),
                Request::Run {
                    target,
                    operation,
                    profile,
                    password,
                } => {
                    let result = run(&target, operation, profile, password)
                        .map(Box::new)
                        .map_err(|e| e.to_string());
                    Reply::Worked(target, operation, result)
                }
                Request::Save(path, report) => Reply::Saved(
                    serde_json::to_vec_pretty(&report)
                        .map_err(|e| e.to_string())
                        .and_then(|bytes| std::fs::write(&path, bytes).map_err(|e| e.to_string()))
                        .map(|()| path),
                ),
            };
            if replies.send(reply).is_err() {
                break;
            }
            ctx.request_repaint();
        }
    });
    (to_worker, from_worker)
}

fn run(
    target: &Target,
    operation: Operation,
    profile: CredentialProfile,
    password: Option<Zeroizing<String>>,
) -> windows::Result<Output> {
    let address = &target.address;
    let serial = || -> windows::Result<&str> {
        target
            .serial
            .as_deref()
            .filter(|value| !value.is_empty())
            .ok_or_else(|| "disk serial number unavailable".into())
    };
    let password = || password.ok_or_else(|| "Opal password unavailable".into());
    match operation {
        Operation::Inspect => {
            windows::inspect_disk(address, target.serial.as_deref()).map(Output::Inspection)
        }
        Operation::ReadLr0(rw) => {
            windows::inspect_lr0(address, serial()?, profile, rw, password).map(Output::Lr0)
        }
        Operation::ReadRanges(range, rw) => {
            windows::inspect_locking(address, serial()?, profile, rw, range, password)
                .map(Output::Ranges)
        }
        Operation::Diagnose(kind) => {
            windows::diagnose(address, serial()?, kind).map(Output::Diagnostic)
        }
        Operation::Provision(step) => {
            windows::provision(address, serial()?, step, profile, password).map(Output::Provision)
        }
        Operation::RevertPsid => {
            windows::revert_psid(address, serial()?, password).map(Output::Reverted)
        }
        Operation::Change(operation, manage_mount) => windows::set_lr0(
            address,
            serial()?,
            profile,
            operation,
            manage_mount,
            password,
        )
        .map(Output::Transition),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn compatibility_hint_only_applies_to_a_rejected_read_only_start() {
        let rejected = "StartSession: INVALID_PARAMETER (0x0c)";
        assert!(
            Operation::ReadLr0(false)
                .error_detail(rejected)
                .contains("lecture/écriture")
        );
        assert!(
            Operation::ReadRanges(None, false)
                .error_detail(rejected)
                .contains(rejected)
        );
        assert_eq!(Operation::ReadLr0(true).error_detail(rejected), rejected);
        let invalid_read = "GET LR0: INVALID_PARAMETER (0x0c)";
        assert_eq!(
            Operation::ReadLr0(false).error_detail(invalid_read),
            invalid_read
        );
    }
}
