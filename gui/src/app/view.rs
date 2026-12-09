// SPDX-License-Identifier: GPL-3.0-or-later

use super::{App, Details, Job, Prompt, Tab};
use crate::worker::{Operation, Request, Target};
use eframe::egui::{
    self, Color32, CornerRadius, FontId, Frame, Margin, RichText, Stroke, Ui, Vec2,
};
use sedutil_rs::windows::{Diagnostic, DiskInfo, LockingRange, ProbeStatus, Report};
use sedutil_rs::{CredentialProfile, DiagnosticKind, Lr0Operation, ProvisionStep};

const BACKGROUND: Color32 = Color32::from_rgb(15, 20, 29);
const RAIL: Color32 = Color32::from_rgb(20, 29, 42);
const PANEL: Color32 = Color32::from_rgb(25, 36, 51);
const BORDER: Color32 = Color32::from_rgb(53, 69, 90);
const TEXT: Color32 = Color32::from_rgb(238, 242, 249);
const MUTED: Color32 = Color32::from_rgb(168, 183, 205);
const ACCENT: Color32 = Color32::from_rgb(125, 172, 255);
const PRIMARY: Color32 = Color32::from_rgb(34, 86, 165);
const GREEN: Color32 = Color32::from_rgb(129, 223, 162);
const AMBER: Color32 = Color32::from_rgb(250, 203, 115);

pub(super) fn configure(ctx: &egui::Context) {
    ctx.set_theme(egui::Theme::Dark);
    ctx.style_mut_of(egui::Theme::Dark, |style| {
        style.spacing.item_spacing = Vec2::new(10.0, 9.0);
        style.spacing.button_padding = Vec2::new(11.0, 8.0);
        style.spacing.interact_size.y = 31.0;
        style.visuals.panel_fill = BACKGROUND;
        style.visuals.window_fill = PANEL;
        style.visuals.extreme_bg_color = BACKGROUND;
        style.visuals.faint_bg_color = RAIL;
        style.visuals.selection.bg_fill = Color32::from_rgb(38, 65, 103);
        style.visuals.selection.stroke = Stroke::new(1.0, ACCENT);
        style.visuals.widgets.inactive.bg_fill = PANEL;
        style.visuals.widgets.inactive.weak_bg_fill = PANEL;
        style.visuals.widgets.inactive.bg_stroke = Stroke::new(1.0, BORDER);
        style.visuals.widgets.hovered.bg_fill = Color32::from_rgb(36, 52, 73);
        style.visuals.widgets.hovered.weak_bg_fill = style.visuals.widgets.hovered.bg_fill;
        style.visuals.widgets.hovered.bg_stroke = Stroke::new(1.0, ACCENT);
        style.visuals.widgets.active.bg_fill = PRIMARY;
        style.visuals.override_text_color = Some(TEXT);
    });
}

enum Intent {
    Device(Operation),
    Export,
}

impl App {
    pub(super) fn show(&mut self, ui: &mut Ui, frame: &eframe::Frame) {
        egui::Panel::left("disks")
            .exact_size(270.0)
            .resizable(false)
            .frame(Frame::new().fill(RAIL).inner_margin(Margin::same(16)))
            .show(ui, |ui| self.sidebar(ui));
        let intent = egui::CentralPanel::default()
            .frame(Frame::new().fill(BACKGROUND).inner_margin(Margin::same(20)))
            .show(ui, |ui| self.main_panel(ui))
            .inner;
        match intent {
            Some(Intent::Device(operation)) => self.start_operation(operation),
            Some(Intent::Export) => self.export(frame),
            None => {}
        }
        self.show_prompt(ui.ctx());
        if self.about {
            let modal = egui::Modal::new(egui::Id::unique("about")).show(ui.ctx(), |ui| {
                ui.heading("SEDUtil");
                ui.label(format!(
                    "Version {} · Windows x64",
                    env!("CARGO_PKG_VERSION")
                ));
                ui.label("Gestion des disques TCG Opal sur USB / SCSI.");
                ui.button("Fermer").clicked()
            });
            if modal.inner || modal.should_close() {
                self.about = false;
            }
        }
    }

    fn sidebar(&mut self, ui: &mut Ui) {
        ui.horizontal(|ui| {
            ui.label(RichText::new("Disques").size(23.0).strong());
            ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                if ui
                    .add_enabled(self.busy.is_none(), egui::Button::new("Actualiser"))
                    .clicked()
                {
                    self.prompt = None;
                    self.show_serial = false;
                    self.details.invalidate_observations();
                    self.feedback = None;
                    self.refresh_at = None;
                    self.submit(Request::Scan, Job::Scan);
                }
            });
        });
        ui.add_space(9.0);
        let mut selection = None;
        egui::ScrollArea::vertical()
            .id_salt("disk-list")
            .max_height((ui.available_height() - 115.0).max(100.0))
            .show(ui, |ui| {
                if let Some(inventory) = &self.inventory {
                    for disk in &inventory.disks {
                        let selected = self
                            .selected
                            .as_ref()
                            .is_some_and(|target| target.matches(disk));
                        if disk_button(ui, disk, selected) {
                            selection = Some(Target::from(disk));
                        }
                    }
                    if inventory.disks.is_empty() {
                        ui.label(RichText::new("Aucun disque visible.").color(MUTED));
                    }
                    if inventory.unavailable_interfaces > 0 {
                        ui.colored_label(
                            AMBER,
                            format!(
                                "{} interface(s) disque indisponible(s)",
                                inventory.unavailable_interfaces
                            ),
                        );
                    }
                }
            });
        if selection.is_some() {
            self.select(selection);
            self.tab = Tab::Overview;
        }
        ui.with_layout(egui::Layout::bottom_up(egui::Align::Min), |ui| {
            if ui.button("À propos").clicked() {
                self.about = true;
            }
            if self.watcher.is_none() {
                ui.colored_label(AMBER, "Actualisation manuelle");
            }
            if let Some(job) = &self.busy {
                ui.horizontal(|ui| {
                    ui.spinner();
                    ui.label(job.label());
                });
            }
        });
    }

    fn main_panel(&mut self, ui: &mut Ui) -> Option<Intent> {
        if let Some(error) = &self.inventory_error {
            ui.colored_label(AMBER, format!("Inventaire Windows. {error}"));
        } else if self.notice.is_some() {
            ui.colored_label(GREEN, "Disque détecté");
        }
        if self.tab != Tab::Journal
            && let Some(message) = &self.feedback
        {
            ui.colored_label(if message.error { AMBER } else { GREEN }, &message.text);
        }
        let ready = self.ready();
        let disk = self.selected.as_ref().and_then(|target| {
            self.inventory
                .as_ref()?
                .disks
                .iter()
                .find(|disk| target.matches(disk))
        });
        if let Some(disk) = disk {
            ui.label(RichText::new(disk_name(disk)).size(29.0).strong());
            disk_summary(ui, disk, &mut self.show_serial);
        }
        ui.add_space(6.0);
        ui.horizontal_wrapped(|ui| {
            ui.selectable_value(&mut self.tab, Tab::Overview, "Vue d’ensemble");
            ui.selectable_value(&mut self.tab, Tab::Inspection, "Inspection");
            ui.selectable_value(&mut self.tab, Tab::Ranges, "Plages Opal");
            ui.selectable_value(&mut self.tab, Tab::Journal, "Journal");
        });
        ui.separator();

        egui::ScrollArea::vertical()
            .id_salt("main-content")
            .show(ui, |ui| {
                if self.tab == Tab::Journal {
                    for message in &self.journal {
                        ui.colored_label(if message.error { AMBER } else { TEXT }, &message.text);
                        ui.separator();
                    }
                    if self.journal.is_empty() {
                        ui.label("Aucune opération.");
                    }
                    return None;
                }
                let Some(disk) = disk else {
                    if self.busy.is_none() && self.inventory_error.is_none() {
                        ui.heading("Branchez un disque pour commencer");
                    }
                    return None;
                };
                match self.tab {
                    Tab::Overview => {
                        overview(ui, disk, &self.details, &mut self.manage_mount, ready)
                    }
                    Tab::Inspection => inspection(ui, disk, &mut self.show_serial, ready),
                    Tab::Ranges => ranges(ui, disk, &mut self.details, ready),
                    Tab::Journal => None,
                }
            })
            .inner
    }

    fn show_prompt(&mut self, ctx: &egui::Context) {
        let Some(mut prompt) = self.prompt.take() else {
            return;
        };
        let Some(disk) = self
            .selected_disk()
            .filter(|disk| prompt.target.matches(disk))
        else {
            return;
        };
        let modal = egui::Modal::new(egui::Id::unique("admin1-operation"))
            .backdrop_color(Color32::from_black_alpha(154))
            .frame(card())
            .show(ctx, |ui| credential_dialog(ui, disk, &mut prompt));
        let (confirm, cancel) = modal.inner;
        if confirm {
            self.confirm_password(prompt);
        } else if !cancel && !modal.should_close() {
            self.prompt = Some(prompt);
        }
    }
}

fn disk_button(ui: &mut Ui, disk: &DiskInfo, selected: bool) -> bool {
    let (label, color) = probe_status(&disk.probe);
    let mut text = egui::text::LayoutJob::default();
    text.append(
        disk_name(disk),
        0.0,
        egui::TextFormat {
            font_id: FontId::proportional(16.0),
            color: TEXT,
            ..Default::default()
        },
    );
    text.append(
        &format!("\n{} · {label}", disk.bus),
        0.0,
        egui::TextFormat {
            font_id: FontId::proportional(13.0),
            color,
            ..Default::default()
        },
    );
    let button = egui::Button::new(text)
        .min_size(Vec2::new(ui.available_width(), 58.0))
        .selected(selected);
    ui.add(button).clicked()
}

fn disk_name(disk: &DiskInfo) -> &str {
    disk.probe
        .report()
        .and_then(|report| (!report.product_id.is_empty()).then_some(report.product_id.as_str()))
        .unwrap_or(&disk.model)
}

fn disk_summary(ui: &mut Ui, disk: &DiskInfo, show_serial: &mut bool) {
    let size = disk.size_bytes.map_or_else(
        || "Capacité indisponible".to_owned(),
        |bytes| {
            if bytes >= 1_000_000_000_000 {
                format!("{:.1} To", bytes as f64 / 1e12)
            } else {
                format!("{:.1} Go", bytes as f64 / 1e9)
            }
        },
    );
    ui.horizontal_wrapped(|ui| {
        ui.label(
            RichText::new(format!(
                "Disque {} · {size} · {}",
                disk.address.number(),
                disk.bus
            ))
            .color(MUTED),
        );
        if let Some(serial) = disk.serial_number.as_deref() {
            let shown = if *show_serial {
                serial.to_owned()
            } else {
                let count = serial.chars().count();
                let masked = count.saturating_sub(6).max(1);
                let tail = serial
                    .char_indices()
                    .nth(masked)
                    .map_or("", |(start, _)| &serial[start..]);
                format!("…{tail}")
            };
            ui.label(RichText::new(format!("· Série Windows {shown}")).color(MUTED));
            visibility_button(ui, show_serial, "le numéro de série Windows");
        } else {
            ui.label(RichText::new("· Série Windows indisponible").color(MUTED));
        }
    });
}

fn probe_status(probe: &ProbeStatus) -> (&'static str, Color32) {
    match probe {
        ProbeStatus::OpalV2 { .. } => ("Opal 2.0", GREEN),
        ProbeStatus::OpalV1 { .. } => ("Opal 1.0", AMBER),
        ProbeStatus::OpalNotAdvertised { .. } => ("Opal non annoncé", MUTED),
        ProbeStatus::ProbeUnavailable { .. } => ("Sonde indisponible", AMBER),
        ProbeStatus::TransportUnsupported => ("Transport non pris en charge", MUTED),
    }
}

fn card() -> Frame {
    Frame::new()
        .fill(PANEL)
        .stroke(Stroke::new(1.0, BORDER))
        .corner_radius(CornerRadius::same(8))
        .inner_margin(Margin::same(14))
}

fn status_card(ui: &mut Ui, label: &str, value: &str, color: Color32) {
    card().show(ui, |ui| {
        ui.set_min_width(ui.available_width());
        ui.label(RichText::new(label).color(MUTED));
        ui.label(RichText::new(value).size(20.0).strong().color(color));
    });
}

fn last_lr0_state(lr0: Option<LockingRange>) -> (&'static str, Color32) {
    match lr0 {
        Some(state) if state.read_locked && state.write_locked => ("Verrouillée", AMBER),
        Some(state) if state.read_locked => ("Lecture verrouillée", AMBER),
        Some(state) if state.write_locked => ("Écriture verrouillée", AMBER),
        Some(state) if state.read_lock_enabled && state.write_lock_enabled => {
            ("Déverrouillée", GREEN)
        }
        Some(_) => ("Verrous à activer", AMBER),
        None => ("À lire", MUTED),
    }
}

fn authentication_blocker(disk: &DiskInfo) -> Option<&'static str> {
    if let Some(reason) = transport_blocker(disk) {
        Some(reason)
    } else if disk.serial_number.is_none() {
        Some("Le numéro de série du disque est indisponible.")
    } else if !disk
        .probe
        .report()
        .is_some_and(|report| report.admin1_available())
    {
        Some("Cette action requiert Opal 2.0, un TPer synchrone et un Locking SP actif.")
    } else {
        None
    }
}

fn transport_blocker(disk: &DiskInfo) -> Option<&'static str> {
    match disk.bus {
        "USB" => None,
        "NVMe" => Some("NVMe : détection Opal uniquement."),
        _ => Some("Les opérations Opal utilisent USB / SCSI."),
    }
}

fn action(ui: &mut Ui, label: &str, reason: Option<&str>, prominent: bool) -> bool {
    let mut button = egui::Button::new(RichText::new(label).size(14.0))
        .min_size(Vec2::new(ui.available_width(), 39.0));
    if prominent {
        button = button.fill(PRIMARY);
    }
    ui.add_enabled(reason.is_none(), button)
        .on_disabled_hover_text(reason.unwrap_or_default())
        .clicked()
}

fn overview(
    ui: &mut Ui,
    disk: &DiskInfo,
    details: &Details,
    manage_mount: &mut bool,
    ready: bool,
) -> Option<Intent> {
    let (win_state, win_color) = match disk.windows_offline {
        Some(false) => ("En ligne", GREEN),
        Some(true) => ("Hors ligne", AMBER),
        None => ("Indisponible", MUTED),
    };
    let (lr0_state, lr0_color) = last_lr0_state(details.lr0);
    ui.columns(2, |columns| {
        status_card(&mut columns[0], "État Windows", win_state, win_color);
        status_card(
            &mut columns[1],
            "LR0 · dernière lecture",
            lr0_state,
            lr0_color,
        );
    });
    if let ProbeStatus::ProbeUnavailable { error } = &disk.probe {
        ui.colored_label(AMBER, error);
    }
    if let Some(report) = disk.probe.report() {
        let mut summary = probe_status(&disk.probe).0.to_owned();
        if !report.firmware_revision.is_empty() {
            summary.push_str(&format!(" · Firmware {}", report.firmware_revision));
        }
        if let Some(locking) = &report.discovery.locking {
            summary.push_str(if locking.locking_enabled {
                " · Locking SP actif"
            } else {
                " · Locking SP inactif"
            });
        }
        ui.label(RichText::new(summary).color(MUTED));
        if let Some(step) = provisioning_hint(report, details.lr0) {
            ui.label(RichText::new(step).color(ACCENT));
        }
    }
    if let Some(diagnostic) = &details.diagnostic {
        show_diagnostic(ui, diagnostic);
    }
    if disk.bus == "NVMe" {
        ui.label(RichText::new("NVMe · Détection Opal uniquement").color(MUTED));
    }
    if matches!(disk.probe, ProbeStatus::TransportUnsupported) {
        ui.label(RichText::new("Les actions Opal sont disponibles sur USB / SCSI. Le bouton Inspecter affiche les informations Windows de ce disque.").color(MUTED));
    }
    ui.add_space(5.0);
    ui.heading("Actions");
    ui.checkbox(
        manage_mount,
        "Gérer automatiquement le montage et le démontage",
    );
    let busy = (!ready).then_some("Une actualisation ou une opération est en cours.");
    let diagnostic = busy.or_else(|| transport_blocker(disk)).or_else(|| {
        disk.serial_number
            .is_none()
            .then_some("Numéro de série requis.")
    });
    let authenticate = busy.or_else(|| authentication_blocker(disk));
    let locking = authenticate
        .or_else(|| {
            (!*manage_mount && disk.windows_offline == Some(false))
                .then_some("Mettez le disque hors ligne ou activez le démontage automatique.")
        })
        .or_else(|| {
            details
                .lr0
                .is_some_and(|state| !state.read_lock_enabled || !state.write_lock_enabled)
                .then_some("Activez d’abord les deux verrous LR0.")
        });
    let unlocking = authenticate.or_else(|| {
        (disk.windows_offline == Some(false)
            && details
                .lr0
                .is_some_and(|state| !state.read_locked && !state.write_locked))
        .then_some("Le disque est déjà en ligne et LR0 est déverrouillée.")
    });
    let activate = authenticate.or_else(|| {
        details.lr0.and_then(|state| {
            if state.read_locked || state.write_locked {
                Some("Déverrouillez LR0 avant d’activer ses verrous.")
            } else if state.read_lock_enabled && state.write_lock_enabled {
                Some("Les deux verrous LR0 sont déjà activés.")
            } else {
                None
            }
        })
    });
    let lock = Operation::Change(Lr0Operation::Lock, *manage_mount);
    let unlock = Operation::Change(Lr0Operation::Unlock, *manage_mount);
    let enable = Operation::Change(Lr0Operation::EnableLocking, false);
    let provision = Operation::Diagnose(DiagnosticKind::ProvisionCheck);
    let mut intent = None;
    ui.columns(2, |columns| {
        if action(
            &mut columns[0],
            unlock.label(),
            unlocking,
            locking.is_some(),
        ) {
            intent = Some(Intent::Device(unlock));
        }
        if action(&mut columns[0], Operation::Inspect.label(), busy, false) {
            intent = Some(Intent::Device(Operation::Inspect));
        }
        if action(&mut columns[0], enable.label(), activate, false) {
            intent = Some(Intent::Device(enable));
        }
        if action(&mut columns[1], lock.label(), locking, true) {
            intent = Some(Intent::Device(lock));
        }
        if action(&mut columns[1], provision.label(), diagnostic, false) {
            intent = Some(Intent::Device(provision));
        }
        if action(&mut columns[1], "Exporter le diagnostic", busy, false) {
            intent = Some(Intent::Export);
        }
    });
    if disk.bus == "USB" {
        egui::CollapsingHeader::new("Provisionnement Opal").show(ui, |ui| {
            for step in [
                ProvisionStep::TakeOwnership,
                ProvisionStep::ActivateLockingSp,
            ] {
                let operation = Operation::Provision(step);
                let reason = diagnostic.or_else(|| {
                    let eligible = disk
                        .probe
                        .report()
                        .is_some_and(|report| report.provision_available(step));
                    (!eligible).then_some(match step {
                        ProvisionStep::TakeOwnership => {
                            "Exige un SID d’usine utilisable et un Locking SP inactif."
                        }
                        ProvisionStep::ActivateLockingSp => {
                            "Exige un SID déjà configuré et un Locking SP inactif."
                        }
                    })
                });
                if action(ui, operation.label(), reason, false) {
                    intent = Some(Intent::Device(operation));
                }
            }
        });
    }
    egui::CollapsingHeader::new("Récupération").show(ui, |ui| {
        let preview = Operation::Diagnose(DiagnosticKind::PsidRevertDryRun);
        if action(ui, preview.label(), diagnostic, false) {
            intent = Some(Intent::Device(preview));
        }
        let revert = Operation::RevertPsid;
        let blocked = diagnostic
            .or_else(|| {
                (!disk
                    .probe
                    .report()
                    .is_some_and(Report::psid_revert_available))
                .then_some("Les contrôles Discovery 0 doivent réussir.")
            })
            .or_else(|| {
                (disk.windows_offline != Some(true)).then_some(
                    "Mettez ce disque hors ligne dans Windows avant la réinitialisation.",
                )
            });
        if action(ui, revert.label(), blocked, false) {
            intent = Some(Intent::Device(revert));
        }
    });
    intent
}

fn provisioning_hint(report: &Report, lr0: Option<LockingRange>) -> Option<&'static str> {
    if report.provision_available(ProvisionStep::TakeOwnership) {
        Some("Étape 1 sur 3 · Dans Provisionnement Opal, définissez le mot de passe SID.")
    } else if report.provision_available(ProvisionStep::ActivateLockingSp) {
        Some("Étape 2 sur 3 · Activez le Locking SP avec le mot de passe SID actuel.")
    } else if report.admin1_available() {
        match lr0 {
            Some(state) if !state.read_lock_enabled || !state.write_lock_enabled => Some(
                "Étape 3 sur 3 · Activez les verrous LR0. Le premier mot de passe Admin1 est celui du SID à l’activation.",
            ),
            None => Some("Dans Plages Opal, lisez LR0 pour vérifier si ses verrous sont activés."),
            _ => None,
        }
    } else {
        None
    }
}

fn inspection(ui: &mut Ui, disk: &DiskInfo, show_serial: &mut bool, ready: bool) -> Option<Intent> {
    let (status, color) = probe_status(&disk.probe);
    let mut intent = None;
    card().show(ui, |ui| {
        ui.heading("Informations du disque");
        ui.monospace(&disk.device);
        disk_summary(ui, disk, show_serial);
        ui.colored_label(color, status);
        match &disk.probe {
            ProbeStatus::ProbeUnavailable { error } => {
                ui.colored_label(AMBER, error);
            }
            ProbeStatus::TransportUnsupported => {
                ui.label("Métadonnées Windows disponibles. La gestion Opal utilise USB / SCSI.");
            }
            _ => {}
        }
        if let Some(report) = disk.probe.report() {
            ui.separator();
            ui.heading("Discovery 0");
            discovery_details(ui, report);
        }
    });
    ui.horizontal_wrapped(|ui| {
        if ui
            .add_enabled(ready, egui::Button::new("Relancer l’inspection"))
            .clicked()
        {
            intent = Some(Intent::Device(Operation::Inspect));
        }
        if ui
            .add_enabled(ready, egui::Button::new("Exporter le diagnostic"))
            .clicked()
        {
            intent = Some(Intent::Export);
        }
    });
    intent
}

fn discovery_details(ui: &mut Ui, report: &Report) {
    let discovery = &report.discovery;
    egui::Grid::new("discovery-details")
        .spacing([18.0, 6.0])
        .show(ui, |ui| {
            ui.label("Firmware");
            ui.monospace(&report.firmware_revision);
            ui.end_row();
            if let Some(opal) = &discovery.opal_v2 {
                ui.label("ComID Opal 2.0");
                ui.monospace(format!(
                    "{:#06x} · {} disponible(s)",
                    opal.base_com_id, opal.number_of_com_ids
                ));
                ui.end_row();
                ui.label("Autorités de verrouillage");
                ui.label(format!(
                    "{} admin · {} utilisateur",
                    opal.locking_admin_authorities, opal.locking_user_authorities
                ));
                ui.end_row();
            }
            if let Some(tper) = &discovery.tper {
                ui.label("TPer synchrone");
                ui.label(yes_no(tper.sync));
                ui.end_row();
            }
            if let Some(geometry) = &discovery.geometry {
                ui.label("Bloc logique");
                ui.label(format!("{} octets", geometry.logical_block_size));
                ui.end_row();
                ui.label("Alignement des plages");
                ui.label(if geometry.alignment_required {
                    format!(
                        "{} blocs · premier LBA {}",
                        geometry.alignment_granularity, geometry.lowest_aligned_lba
                    )
                } else {
                    "Libre".to_owned()
                });
                ui.end_row();
            }
            if let Some(datastore) = &discovery.datastore {
                ui.label("DataStore");
                ui.label(format!(
                    "{} tables · {} octets au total",
                    datastore.max_tables, datastore.max_total_table_size
                ));
                ui.end_row();
            }
            if let Some(locking) = &discovery.locking {
                ui.label("Chiffrement matériel annoncé");
                ui.label(yes_no(locking.media_encryption));
                ui.end_row();
                ui.label("Verrouillage du disque");
                ui.label(if locking.locked {
                    "Une plage verrouillée"
                } else {
                    "Plages ouvertes"
                });
                ui.end_row();
            }
            if let Some(block_sid) = &discovery.block_sid {
                ui.label("Authentification SID bloquée");
                ui.label(yes_no(block_sid.sid_authentication_blocked));
                ui.end_row();
                ui.label("SID identique au MSID");
                ui.label(yes_no(block_sid.sid_matches_msid));
                ui.end_row();
            }
        });
}

fn yes_no(value: bool) -> &'static str {
    if value { "Oui" } else { "Non" }
}

fn show_diagnostic(ui: &mut Ui, diagnostic: &Diagnostic) {
    let (title, pass, blockers) = match diagnostic {
        Diagnostic::ProvisionCheck {
            discovery_checks_pass,
            blockers,
        } => (
            "Vérification du provisionnement",
            discovery_checks_pass,
            blockers,
        ),
        Diagnostic::PsidRevert {
            discovery_checks_pass,
            blockers,
            ..
        } => (
            "Aperçu de la réinitialisation PSID",
            discovery_checks_pass,
            blockers,
        ),
    };
    card().show(ui, |ui| {
        ui.heading(title);
        if matches!(diagnostic, Diagnostic::PsidRevert { .. }) {
            ui.colored_label(AMBER, "Une réinitialisation PSID réelle efface les données. Aperçu Discovery 0 uniquement.");
        }
        if *pass {
            ui.colored_label(GREEN, "Contrôles Discovery 0 réussis.");
        }
        for &blocker in blockers {
            let text = match blocker {
                "synchronous_tper_unavailable" => "TPer synchrone indisponible.",
                "usable_opal_v2_com_id_unavailable" => "ComID Opal 2.0 utilisable indisponible.",
                "opal_locking_unavailable" => "Verrouillage Opal indisponible.",
                "locking_sp_already_active" => "Locking SP déjà actif.",
                "device_reports_a_locked_range" => "Le disque signale une plage verrouillée.",
                "sid_differs_from_msid" => "Le SID diffère du MSID.",
                "sid_authentication_blocked" => "Authentification SID bloquée.",
                "block_sid_state_unavailable" => "État Block SID indisponible.",
                "initial_sid_pin_vendor_specific" => "Le PIN SID initial est propre au fabricant.",
                other => other,
            };
            ui.colored_label(AMBER, text);
        }
    });
}

fn ranges(ui: &mut Ui, disk: &DiskInfo, details: &mut Details, ready: bool) -> Option<Intent> {
    let mut intent = None;
    let reason = (!ready)
        .then_some("Une opération est en cours.")
        .or_else(|| authentication_blocker(disk));
    let max_range = details.ranges.as_ref().map(|listing| listing.max_ranges);
    if let Some(maximum) = max_range {
        ui.label(RichText::new(format!("MaxRanges {maximum}")).strong());
        details.selected_range = details.selected_range.min(maximum);
    }
    ui.checkbox(
        &mut details.compat_rw,
        "Ouvrir une session lecture/écriture (compatibilité)",
    )
    .on_hover_text(
        "Les boutons de lecture utilisent uniquement des commandes GET dans les deux modes.",
    );
    ui.horizontal_wrapped(|ui| {
        for operation in [
            Operation::ReadLr0(details.compat_rw),
            Operation::ReadRanges(None, details.compat_rw),
        ] {
            if ui
                .add_enabled(reason.is_none(), egui::Button::new(operation.label()))
                .on_disabled_hover_text(reason.unwrap_or_default())
                .clicked()
            {
                intent = Some(Intent::Device(operation));
            }
        }
        ui.add(
            egui::DragValue::new(&mut details.selected_range)
                .range(0..=max_range.unwrap_or(u16::MAX))
                .prefix("LR"),
        );
        let operation = Operation::ReadRanges(Some(details.selected_range), details.compat_rw);
        if ui
            .add_enabled(reason.is_none(), egui::Button::new(operation.label()))
            .on_disabled_hover_text(reason.unwrap_or_default())
            .clicked()
        {
            intent = Some(Intent::Device(operation));
        }
    });
    if let Some(reason) = reason.filter(|_| ready) {
        ui.label(RichText::new(reason).color(MUTED));
    }
    if details.ranges.is_some() || details.lr0.is_some() {
        egui::ScrollArea::horizontal()
            .id_salt("range-table")
            .show(ui, |ui| {
                egui::Grid::new("ranges")
                    .striped(true)
                    .spacing([18.0, 8.0])
                    .show(ui, |ui| {
                        for header in [
                            "Plage",
                            "Début (LBA)",
                            "Longueur (LBA)",
                            "Verrou lecture",
                            "Verrou écriture",
                        ] {
                            ui.label(RichText::new(header).strong());
                        }
                        ui.end_row();
                        if let Some(listing) = &details.ranges {
                            for range in &listing.ranges {
                                range_row(ui, range.index, range.state);
                            }
                        } else if let Some(state) = details.lr0 {
                            range_row(ui, 0, state);
                        }
                    });
            });
    } else if reason.is_none() {
        ui.label(RichText::new("Lisez LR0 ou une plage pour afficher son état.").color(MUTED));
    }
    if let Some((mode, profile)) = details.session {
        let mode = if mode == "read-write" {
            "lecture/écriture"
        } else {
            "lecture seule"
        };
        ui.label(
            RichText::new(format!(
                "Dernière session · {mode} · {}",
                credential_profile_label(profile)
            ))
            .color(MUTED),
        );
    }
    if ui
        .add_enabled(ready, egui::Button::new("Exporter le diagnostic"))
        .clicked()
    {
        intent = Some(Intent::Export);
    }
    intent
}

fn range_row(ui: &mut Ui, index: u16, state: LockingRange) {
    ui.label(if index == 0 {
        "LR0 (globale)".to_owned()
    } else {
        format!("LR{index}")
    });
    ui.monospace(state.range_start.to_string());
    ui.monospace(state.range_length.to_string());
    for (enabled, locked) in [
        (state.read_lock_enabled, state.read_locked),
        (state.write_lock_enabled, state.write_locked),
    ] {
        if locked {
            ui.colored_label(AMBER, "Verrouillé");
        } else if enabled {
            ui.colored_label(GREEN, "Ouvert");
        } else {
            ui.colored_label(MUTED, "Désactivé");
        }
    }
    ui.end_row();
}

fn credential_dialog(ui: &mut Ui, disk: &DiskInfo, prompt: &mut Prompt) -> (bool, bool) {
    ui.set_width(450.0);
    ui.heading(prompt.operation.label());
    ui.label(RichText::new(disk_name(disk)).size(17.0).strong());
    disk_summary(ui, disk, &mut prompt.show_serial);
    if matches!(prompt.operation, Operation::Change(Lr0Operation::Lock, _)) {
        ui.colored_label(AMBER, "Fermez les fichiers ouverts sur ce disque.");
    }
    let revert = prompt.operation == Operation::RevertPsid;
    if revert {
        ui.colored_label(
            AMBER,
            "Cette opération efface les données du disque de façon irréversible.",
        );
        let label = ui.label("Saisissez le numéro de série Windows complet");
        ui.label(RichText::new("L’œil ci-dessus affiche le numéro à recopier. L’ordre des caractères peut différer sur l’étiquette.").color(MUTED));
        ui.add(egui::TextEdit::singleline(&mut prompt.serial_confirmation).char_limit(256))
            .labelled_by(label.id);
    } else if prompt.operation == Operation::Provision(ProvisionStep::TakeOwnership) {
        ui.label(RichText::new("Profil d’authentification · Série du disque (v1)").color(MUTED));
    } else {
        egui::ComboBox::from_label("Profil d’authentification")
            .selected_text(credential_profile_label(prompt.profile))
            .show_ui(ui, |ui| {
                for profile in [
                    CredentialProfile::DeviceSerialV1,
                    CredentialProfile::LegacyScsiSalt,
                ] {
                    ui.selectable_value(
                        &mut prompt.profile,
                        profile,
                        credential_profile_label(profile),
                    );
                }
            });
    }
    let label = match prompt.operation {
        Operation::Provision(ProvisionStep::TakeOwnership) => "Nouveau mot de passe SID",
        Operation::Provision(ProvisionStep::ActivateLockingSp) => "Mot de passe SID actuel",
        Operation::RevertPsid => "PSID imprimé sur le disque",
        _ => "Mot de passe Admin1",
    };
    let response = password_field(ui, label, &mut prompt.password, &mut prompt.show_password);
    if prompt.focus_password {
        response.request_focus();
        prompt.focus_password = false;
    }
    let valid = if revert {
        (1..=64).contains(&prompt.password.len())
            && prompt.password.bytes().all(|byte| byte.is_ascii_graphic())
    } else {
        !prompt.password.is_empty()
            && prompt.password.len() <= 256
            && !prompt.password.as_bytes().contains(&0)
    };
    if !valid && !prompt.password.is_empty() {
        ui.colored_label(
            AMBER,
            if revert {
                "Saisissez le PSID sans espaces."
            } else {
                "Le mot de passe doit tenir dans 256 octets UTF-8."
            },
        );
    }
    let confirmed = if prompt.operation == Operation::Provision(ProvisionStep::TakeOwnership) {
        password_field(
            ui,
            "Confirmer le nouveau mot de passe SID",
            &mut prompt.password_confirmation,
            &mut prompt.show_confirmation,
        );
        if !prompt.password_confirmation.is_empty()
            && prompt.password != prompt.password_confirmation
        {
            ui.colored_label(AMBER, "Les deux mots de passe diffèrent.");
        }
        prompt.password == prompt.password_confirmation
    } else {
        true
    };
    let serial_confirmed =
        !revert || prompt.target.serial.as_deref() == Some(prompt.serial_confirmation.as_str());
    if !serial_confirmed && !prompt.serial_confirmation.is_empty() {
        ui.colored_label(AMBER, "Le numéro saisi diffère du numéro de série Windows.");
    }
    ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
        let confirm = ui
            .add_enabled(
                valid && confirmed && serial_confirmed,
                egui::Button::new(prompt.operation.label()).fill(PRIMARY),
            )
            .clicked();
        (confirm, ui.button("Annuler").clicked())
    })
    .inner
}

fn credential_profile_label(profile: CredentialProfile) -> &'static str {
    match profile {
        CredentialProfile::DeviceSerialV1 => "Série du disque (v1)",
        CredentialProfile::LegacyScsiSalt => "SCSI historique",
    }
}

fn password_field(
    ui: &mut Ui,
    label: &str,
    password: &mut String,
    visible: &mut bool,
) -> egui::Response {
    let label_id = ui.label(label).id;
    ui.horizontal(|ui| {
        let text_width = ui.available_width() - VISIBILITY_WIDTH - ui.spacing().item_spacing.x;
        let mut edit = egui::TextEdit::singleline(password)
            .password(!*visible)
            .desired_width(text_width.max(0.0))
            .char_limit(256)
            .show(ui);
        // TextEdit saves text in its undo state even in password mode.
        edit.state.clear_undoer();
        if visibility_button(ui, visible, label) {
            edit.response.response.request_focus();
        }
        edit.response.response.labelled_by(label_id)
    })
    .inner
}

const VISIBILITY_WIDTH: f32 = 34.0;

fn visibility_button(ui: &mut Ui, visible: &mut bool, field: &str) -> bool {
    let label = format!(
        "{} · {field}",
        if *visible { "Masquer" } else { "Afficher" }
    );
    let response = ui.add_sized(
        Vec2::new(VISIBILITY_WIDTH, ui.spacing().interact_size.y),
        egui::Button::new("").selected(*visible),
    );
    response.widget_info(|| egui::WidgetInfo::labeled(egui::Role::Button, ui.is_enabled(), &label));
    let color = ui.style().interact(&response).fg_stroke.color;
    let stroke = Stroke::new(1.4, color);
    let center = response.rect.center();
    let left = center - Vec2::new(8.0, 0.0);
    let right = center + Vec2::new(8.0, 0.0);
    for height in [-9.0, 9.0] {
        ui.painter()
            .add(egui::epaint::QuadraticBezierShape::from_points_stroke(
                [left, center + Vec2::new(0.0, height), right],
                false,
                Color32::TRANSPARENT,
                stroke,
            ));
    }
    ui.painter().circle_stroke(center, 2.2, stroke);
    if *visible {
        let line = [center + Vec2::new(-8.0, 7.0), center + Vec2::new(8.0, -7.0)];
        ui.painter().line_segment(
            line,
            Stroke::new(4.0, ui.style().interact(&response).weak_bg_fill),
        );
        ui.painter().line_segment(line, stroke);
    }
    let clicked = response.on_hover_text(label).clicked();
    if clicked {
        *visible = !*visible;
        ui.ctx().request_repaint();
    }
    clicked
}
