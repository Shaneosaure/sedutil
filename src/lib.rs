// SPDX-License-Identifier: GPL-3.0-or-later
#![deny(unsafe_code)]

pub mod discovery;
pub mod inquiry;

#[cfg(any(test, all(windows, target_arch = "x86_64")))]
mod credentials;
#[cfg(any(test, all(windows, target_arch = "x86_64")))]
mod diagnostics;
#[cfg(any(test, all(windows, target_arch = "x86_64")))]
mod opal;
#[cfg(all(windows, target_arch = "x86_64"))]
pub mod windows;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DiagnosticKind {
    ProvisionCheck,
    PsidRevertDryRun,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Lr0Operation {
    EnableLocking,
    Lock,
    Unlock,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, serde::Serialize)]
#[serde(rename_all = "kebab-case")]
pub enum CredentialProfile {
    #[default]
    DeviceSerialV1,
    LegacyScsiSalt,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, serde::Serialize)]
#[serde(rename_all = "kebab-case")]
pub enum ProvisionStep {
    TakeOwnership,
    ActivateLockingSp,
}
