// SPDX-License-Identifier: GPL-3.0-or-later

use std::collections::VecDeque;
use std::sync::mpsc::{self, Receiver, Sender, TryRecvError};
use std::time::{Duration, Instant};

use eframe::egui;
use sedutil_rs::windows::{
    self, Diagnostic, DiskInfo, DiskNotifications, Inventory, LockingInspection, LockingRange,
    ProbeStatus,
};
use sedutil_rs::{CredentialProfile, ProvisionStep};
use serde_json::Value;
use zeroize::Zeroizing;

use crate::worker::{self, Operation, Output, Reply, Request, Target};

mod view;

#[derive(Clone, Copy, PartialEq, Eq)]
enum Tab {
    Overview,
    Inspection,
    Ranges,
    Journal,
}

enum Job {
    Scan,
    Device(Operation),
    Save,
}

impl Job {
    fn label(&self) -> &'static str {
        match self {
            Self::Scan => "Recherche des disques…",
            Self::Device(operation) => operation.label(),
            Self::Save => "Export du diagnostic…",
        }
    }
}

struct Prompt {
    target: Target,
    operation: Operation,
    profile: CredentialProfile,
    password: Zeroizing<String>,
    password_confirmation: Zeroizing<String>,
    show_password: bool,
    show_confirmation: bool,
    show_serial: bool,
    serial_confirmation: String,
    focus_password: bool,
}

struct Details {
    lr0: Option<LockingRange>,
    ranges: Option<LockingInspection>,
    session: Option<(&'static str, CredentialProfile)>,
    diagnostic: Option<Diagnostic>,
    last_json: Option<Value>,
    selected_range: u16,
    compat_rw: bool,
}

impl Default for Details {
    fn default() -> Self {
        Self {
            lr0: None,
            ranges: None,
            session: None,
            diagnostic: None,
            last_json: None,
            selected_range: 0,
            compat_rw: true,
        }
    }
}

impl Details {
    fn invalidate_observations(&mut self) {
        self.lr0 = None;
        self.ranges = None;
        self.session = None;
        self.diagnostic = None;
        self.last_json = None;
    }
}

struct Message {
    text: String,
    error: bool,
}

pub struct App {
    requests: Sender<Request>,
    replies: Receiver<Reply>,
    notifications: Receiver<()>,
    watcher: Option<DiskNotifications>,
    refresh_at: Option<Instant>,
    inventory: Option<Inventory>,
    inventory_error: Option<String>,
    selected: Option<Target>,
    credential_profile: CredentialProfile,
    show_serial: bool,
    details: Details,
    tab: Tab,
    manage_mount: bool,
    busy: Option<Job>,
    prompt: Option<Prompt>,
    journal: VecDeque<Message>,
    feedback: Option<Message>,
    notice: Option<Instant>,
    about: bool,
}

impl App {
    pub fn new(cc: &eframe::CreationContext<'_>) -> Self {
        view::configure(&cc.egui_ctx);
        let (requests, replies) = worker::start(cc.egui_ctx.clone());
        let (notify, notifications) = mpsc::sync_channel(1);
        let watcher = windows::watch_disks(notify);
        let mut journal = VecDeque::new();
        if let Err(error) = &watcher {
            journal.push_front(Message {
                text: format!("Détection automatique indisponible. {error}"),
                error: true,
            });
        }
        let mut app = Self {
            requests,
            replies,
            notifications,
            watcher: watcher.ok(),
            refresh_at: None,
            inventory: None,
            inventory_error: None,
            selected: None,
            credential_profile: CredentialProfile::default(),
            show_serial: false,
            details: Details::default(),
            tab: Tab::Overview,
            manage_mount: true,
            busy: None,
            prompt: None,
            journal,
            feedback: None,
            notice: None,
            about: false,
        };
        app.submit(Request::Scan, Job::Scan);
        app
    }

    fn submit(&mut self, request: Request, job: Job) {
        if self.requests.send(request).is_ok() {
            self.busy = Some(job);
        } else {
            self.log(
                "Le traitement en arrière-plan est indisponible.".into(),
                true,
            );
        }
    }

    fn log(&mut self, text: String, error: bool) {
        self.journal.push_front(Message { text, error });
        self.journal.truncate(80);
    }

    fn feedback(&mut self, text: String, error: bool) {
        self.feedback = Some(Message {
            text: text.clone(),
            error,
        });
        self.log(text, error);
    }

    fn selected_disk(&self) -> Option<&DiskInfo> {
        let target = self.selected.as_ref()?;
        self.inventory
            .as_ref()?
            .disks
            .iter()
            .find(|disk| target.matches(disk))
    }

    fn select(&mut self, target: Option<Target>) {
        if target != self.selected {
            self.selected = target;
            self.credential_profile = CredentialProfile::default();
            self.show_serial = false;
            self.details = Details::default();
            self.manage_mount = true;
            self.feedback = None;
            self.prompt = None;
        }
    }

    fn ready(&self) -> bool {
        self.busy.is_none() && self.refresh_at.is_none() && self.inventory_error.is_none()
    }

    fn start_operation(&mut self, operation: Operation) {
        if !self.ready() || self.prompt.is_some() {
            return;
        }
        let Some(target) = self.selected.clone() else {
            return;
        };
        self.feedback = None;
        if operation.needs_password() {
            self.prompt = Some(Prompt {
                target,
                operation,
                profile: if operation == Operation::Provision(ProvisionStep::TakeOwnership) {
                    CredentialProfile::DeviceSerialV1
                } else {
                    self.credential_profile
                },
                password: Zeroizing::new(String::new()),
                password_confirmation: Zeroizing::new(String::new()),
                show_password: false,
                show_confirmation: false,
                show_serial: false,
                serial_confirmation: String::new(),
                focus_password: true,
            });
        } else {
            self.submit(
                Request::Run {
                    target,
                    operation,
                    profile: self.credential_profile,
                    password: None,
                },
                Job::Device(operation),
            );
        }
    }

    fn confirm_password(&mut self, prompt: Prompt) {
        if self.ready() && self.selected.as_ref() == Some(&prompt.target) {
            if prompt.operation != Operation::RevertPsid {
                self.credential_profile = prompt.profile;
            }
            self.submit(
                Request::Run {
                    target: prompt.target,
                    operation: prompt.operation,
                    profile: prompt.profile,
                    password: Some(prompt.password),
                },
                Job::Device(prompt.operation),
            );
        }
    }

    fn export(&mut self, frame: &eframe::Frame) {
        if !self.ready() {
            return;
        }
        let Some(disk) = self.selected_disk() else {
            return;
        };
        let data = match (&self.details.last_json, self.tab) {
            (Some(report), Tab::Overview | Tab::Ranges) => Ok(report.clone()),
            _ => serde_json::to_value(disk),
        };
        let Ok(mut data) = data else {
            self.log(
                "Le diagnostic ne peut pas être encodé en JSON.".into(),
                true,
            );
            return;
        };
        redact_serials(&mut data);
        if let Some(path) = rfd::FileDialog::new()
            .set_parent(frame)
            .set_title("Exporter le diagnostic")
            .set_file_name("sedutil-diagnostic.json")
            .add_filter("Diagnostic JSON", &["json"])
            .save_file()
        {
            self.submit(Request::Save(path, data), Job::Save);
        }
    }

    fn tick(&mut self, ctx: &egui::Context) {
        if self.notifications.try_recv().is_ok() {
            self.refresh_at = Some(Instant::now() + Duration::from_millis(300));
            self.prompt = None;
            self.show_serial = false;
            self.details.invalidate_observations();
        }
        loop {
            match self.replies.try_recv() {
                Ok(reply) => {
                    self.busy = None;
                    self.apply_reply(reply);
                }
                Err(TryRecvError::Disconnected) if self.busy.take().is_some() => {
                    self.log(
                        "Le traitement en arrière-plan a été interrompu.".into(),
                        true,
                    );
                    break;
                }
                Err(_) => break,
            }
        }
        if self.busy.is_none() && self.refresh_at.is_some_and(|at| Instant::now() >= at) {
            self.refresh_at = None;
            self.submit(Request::Scan, Job::Scan);
        }
        // The Windows callback only signals a bounded channel. A short repaint
        // interval drains it on the UI thread without polling the disks.
        if self.watcher.is_some() || self.refresh_at.is_some() || self.notice.is_some() {
            ctx.request_repaint_after(Duration::from_millis(250));
        }
        if self.notice.is_some_and(|until| Instant::now() >= until) {
            self.notice = None;
        }
        if matches!(self.busy, Some(Job::Device(operation)) if operation.changes_state())
            && ctx.input(|input| input.viewport().close_requested())
        {
            ctx.send_viewport_cmd(egui::ViewportCommand::CancelClose);
        }
    }

    fn apply_reply(&mut self, reply: Reply) {
        match reply {
            Reply::Scanned(Ok(inventory)) => self.install_inventory(inventory),
            Reply::Scanned(Err(error)) => {
                self.inventory_error = Some(error.clone());
                self.log(format!("Inventaire Windows. {error}"), true);
            }
            Reply::Worked(target, operation, result) => {
                let selected = self.selected.as_ref() == Some(&target);
                let description =
                    format!("{} · Disque {}", operation.label(), target.address.number());
                match result {
                    Ok(output) => {
                        if selected && (operation.changes_state() || self.refresh_at.is_none()) {
                            let (outcome, warning) = match output.as_ref() {
                                Output::Inspection(disk) => match &disk.probe {
                                    ProbeStatus::ProbeUnavailable { .. } => {
                                        ("Sonde Opal indisponible".to_owned(), true)
                                    }
                                    ProbeStatus::TransportUnsupported => {
                                        ("Informations Windows actualisées".to_owned(), false)
                                    }
                                    _ => ("Discovery 0 actualisé".to_owned(), false),
                                },
                                Output::Lr0(_) => ("Lecture LR0 terminée".to_owned(), false),
                                Output::Ranges(report) => (
                                    format!("{} plage(s) lue(s)", report.locking.ranges.len()),
                                    false,
                                ),
                                Output::Diagnostic(_) => {
                                    ("Diagnostic disponible".to_owned(), false)
                                }
                                Output::Provision(_) => ("État Opal vérifié".to_owned(), false),
                                Output::Reverted(_) => (
                                    "État d’usine Opal vérifié · disque hors ligne".to_owned(),
                                    false,
                                ),
                                Output::Transition(report) if !report.transition.changed => {
                                    ("LR0 était déjà dans l’état demandé".to_owned(), false)
                                }
                                Output::Transition(_) => ("État LR0 vérifié".to_owned(), false),
                            };
                            self.apply_output(&target, *output);
                            self.feedback(format!("{description} · {outcome}"), warning);
                        } else {
                            self.log(description, false);
                        }
                    }
                    Err(error) => {
                        if selected && operation.changes_state() {
                            self.details.invalidate_observations();
                        }
                        let text = format!("{description}. {}", operation.error_detail(&error));
                        if selected {
                            self.feedback(text, true);
                        } else {
                            self.log(text, true);
                        }
                    }
                }
                if operation.changes_state() {
                    self.refresh_at = Some(Instant::now());
                }
            }
            Reply::Saved(Ok(path)) => {
                self.feedback(format!("Diagnostic exporté · {}", path.display()), false)
            }
            Reply::Saved(Err(error)) => {
                self.feedback(format!("Export du diagnostic. {error}"), true)
            }
        }
    }

    fn install_inventory(&mut self, inventory: Inventory) {
        self.inventory_error = None;
        if let Some(previous) = &self.inventory
            && inventory.disks.iter().any(|disk| {
                let target = Target::from(disk);
                previous
                    .disks
                    .iter()
                    .find(|old| target.matches(old))
                    .is_none_or(|old| probe_found(disk) && !probe_found(old))
            })
        {
            self.notice = Some(Instant::now() + Duration::from_secs(5));
        }
        if !self
            .selected
            .as_ref()
            .is_some_and(|target| inventory.disks.iter().any(|disk| target.matches(disk)))
        {
            let first = inventory
                .disks
                .iter()
                .find(|disk| probe_found(disk))
                .or(inventory.disks.first());
            self.select(first.map(Target::from));
        }
        self.inventory = Some(inventory);
    }

    fn apply_output(&mut self, target: &Target, output: Output) {
        let json = output.json().ok();
        match output {
            Output::Inspection(refreshed) => {
                if let Some(disk) = self.inventory.as_mut().and_then(|inventory| {
                    inventory.disks.iter_mut().find(|disk| target.matches(disk))
                }) {
                    if disk.probe.report().map(|report| &report.discovery)
                        != refreshed.probe.report().map(|report| &report.discovery)
                    {
                        self.details.invalidate_observations();
                    }
                    *disk = refreshed;
                }
                self.tab = Tab::Inspection;
            }
            Output::Lr0(report) => {
                self.details.lr0 = Some(report.lr0);
                self.details.ranges = None;
                self.details.session = Some((report.session_mode, report.credential_profile));
                self.tab = Tab::Ranges;
            }
            Output::Ranges(report) => {
                if let Some(row) = report.locking.ranges.iter().find(|range| range.index == 0) {
                    self.details.lr0 = Some(row.state);
                }
                self.details.ranges = Some(report.locking);
                self.details.session = Some((report.session_mode, report.credential_profile));
                self.tab = Tab::Ranges;
            }
            Output::Diagnostic(report) => {
                self.details.diagnostic = Some(report.diagnostic);
                self.tab = Tab::Overview;
            }
            Output::Provision(_) | Output::Reverted(_) => {
                self.details.invalidate_observations();
                self.tab = Tab::Overview;
            }
            Output::Transition(report) => {
                self.details.lr0 = Some(report.transition.lr0);
                self.details.ranges = None;
                self.details.session = Some(("read-write", report.credential_profile));
                self.details.diagnostic = None;
            }
        }
        self.details.last_json = json;
    }
}

impl eframe::App for App {
    fn ui(&mut self, ui: &mut egui::Ui, frame: &mut eframe::Frame) {
        self.tick(ui.ctx());
        self.show(ui, frame);
    }
}

fn probe_found(disk: &DiskInfo) -> bool {
    matches!(
        disk.probe,
        ProbeStatus::OpalV1 { .. } | ProbeStatus::OpalV2 { .. }
    )
}

fn redact_serials(value: &mut Value) {
    match value {
        Value::Object(object) => {
            if let Some(serial) = object.get_mut("serial_number")
                && serial.is_string()
            {
                *serial = Value::String("<masqué>".into());
            }
            for value in object.values_mut() {
                redact_serials(value);
            }
        }
        Value::Array(values) => values.iter_mut().for_each(redact_serials),
        _ => {}
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn new_disk_defaults_to_a_compatible_session_for_reads() {
        assert!(Details::default().compat_rw);
    }

    #[test]
    fn export_redacts_serial_numbers_in_all_report_shapes() {
        let mut report = serde_json::json!({
            "disks": [{
                "serial_number": "LAB-1",
                "report": {"serial_number": "LAB-1", "product_id": "Lab SSD"}
            }, {"serial_number": null}]
        });
        redact_serials(&mut report);
        assert_eq!(report["disks"][0]["serial_number"], "<masqué>");
        assert_eq!(report["disks"][0]["report"]["serial_number"], "<masqué>");
        assert_eq!(report["disks"][0]["report"]["product_id"], "Lab SSD");
        assert!(report["disks"][1]["serial_number"].is_null());
    }
}
