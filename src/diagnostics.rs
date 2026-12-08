// SPDX-License-Identifier: GPL-3.0-or-later
#![forbid(unsafe_code)]

use sedutil_rs::discovery::Discovery;
use serde::Serialize;

use crate::DiagnosticKind;

#[derive(Debug, Serialize)]
#[serde(tag = "operation", rename_all = "kebab-case")]
pub(super) enum Diagnostic {
    ProvisionCheck {
        discovery_checks_pass: bool,
        blockers: Vec<&'static str>,
    },
    PsidRevert {
        dry_run: bool,
        destructive_if_executed: bool,
        psid_verified: bool,
        discovery_checks_pass: bool,
        blockers: Vec<&'static str>,
    },
}

pub(super) fn opal_com_id(discovery: &Discovery) -> Option<u16> {
    discovery
        .opal_v2
        .as_ref()
        .filter(|opal| opal.base_com_id >= 0x1000 && opal.number_of_com_ids > 0)
        .map(|opal| opal.base_com_id)
}

pub(super) fn evaluate(discovery: &Discovery, kind: DiagnosticKind) -> Diagnostic {
    let locking = discovery.locking.as_ref();
    let mut blockers: Vec<_> = [
        (
            discovery.tper.as_ref().is_some_and(|tper| tper.sync),
            "synchronous_tper_unavailable",
        ),
        (
            opal_com_id(discovery).is_some(),
            "usable_opal_v2_com_id_unavailable",
        ),
        (
            locking.is_some_and(|state| state.locking_supported),
            "opal_locking_unavailable",
        ),
    ]
    .into_iter()
    .filter_map(|(ok, reason)| (!ok).then_some(reason))
    .collect();

    match kind {
        DiagnosticKind::ProvisionCheck => {
            if let Some(state) = locking {
                if state.locking_enabled {
                    blockers.push("locking_sp_already_active");
                }
                if state.locked {
                    blockers.push("device_reports_a_locked_range");
                }
            }
            match discovery.block_sid.as_ref() {
                Some(state) => {
                    if !state.sid_matches_msid {
                        blockers.push("sid_differs_from_msid");
                    }
                    if state.sid_authentication_blocked {
                        blockers.push("sid_authentication_blocked");
                    }
                }
                None => blockers.push("block_sid_state_unavailable"),
            }
            Diagnostic::ProvisionCheck {
                discovery_checks_pass: blockers.is_empty(),
                blockers,
            }
        }
        DiagnosticKind::PsidRevertDryRun => Diagnostic::PsidRevert {
            dry_run: true,
            destructive_if_executed: true,
            psid_verified: false,
            discovery_checks_pass: blockers.is_empty(),
            blockers,
        },
    }
}

#[cfg(test)]
mod tests {
    use sedutil_rs::discovery::BlockSid;

    use super::*;

    fn preprovision_discovery() -> Discovery {
        let mut discovery =
            Discovery::parse(include_bytes!("../tests/fixtures/discovery.bin")).unwrap();
        discovery.locking.as_mut().unwrap().locking_enabled = false;
        discovery.block_sid = Some(BlockSid {
            descriptor_version: 1,
            sid_matches_msid: true,
            sid_authentication_blocked: false,
            hardware_reset_can_clear_block: false,
        });
        discovery
    }

    #[test]
    fn passes_discovery_checks_for_the_preprovisioned_state() {
        let discovery = preprovision_discovery();
        assert_eq!(
            serde_json::to_value(evaluate(&discovery, DiagnosticKind::ProvisionCheck)).unwrap(),
            serde_json::json!({
                "operation": "provision-check",
                "discovery_checks_pass": true,
                "blockers": [],
            }),
        );
    }

    #[test]
    fn reports_active_locking_sp_and_blocked_sid() {
        let mut discovery = preprovision_discovery();
        discovery.locking.as_mut().unwrap().locking_enabled = true;
        let sid = discovery.block_sid.as_mut().unwrap();
        sid.sid_matches_msid = false;
        sid.sid_authentication_blocked = true;
        discovery.opal_v2.as_mut().unwrap().number_of_com_ids = 0;
        let Diagnostic::ProvisionCheck {
            discovery_checks_pass,
            blockers,
        } = evaluate(&discovery, DiagnosticKind::ProvisionCheck)
        else {
            panic!("expected provisioning diagnostic");
        };
        assert!(!discovery_checks_pass);
        assert_eq!(
            blockers,
            [
                "usable_opal_v2_com_id_unavailable",
                "locking_sp_already_active",
                "sid_differs_from_msid",
                "sid_authentication_blocked",
            ]
        );
    }

    #[test]
    fn missing_block_sid_never_implies_provisioning_readiness() {
        let mut discovery = preprovision_discovery();
        discovery.block_sid = None;
        assert!(matches!(
            evaluate(&discovery, DiagnosticKind::ProvisionCheck),
            Diagnostic::ProvisionCheck {
                discovery_checks_pass: false,
                blockers,
            } if blockers == ["block_sid_state_unavailable"]
        ));
    }

    #[test]
    fn psid_dry_run_does_not_claim_credential_verification() {
        let mut discovery = preprovision_discovery();
        discovery.locking.as_mut().unwrap().locking_enabled = true;
        assert_eq!(
            serde_json::to_value(evaluate(&discovery, DiagnosticKind::PsidRevertDryRun)).unwrap(),
            serde_json::json!({
                "operation": "psid-revert",
                "dry_run": true,
                "destructive_if_executed": true,
                "psid_verified": false,
                "discovery_checks_pass": true,
                "blockers": [],
            })
        );
    }
}
