// SPDX-License-Identifier: GPL-3.0-or-later
#![cfg_attr(all(windows, target_arch = "x86_64"), windows_subsystem = "windows")]

#[cfg(all(windows, target_arch = "x86_64"))]
mod app;
#[cfg(all(windows, target_arch = "x86_64"))]
mod worker;

#[cfg(all(windows, target_arch = "x86_64"))]
fn main() -> std::process::ExitCode {
    let options = eframe::NativeOptions {
        viewport: eframe::egui::ViewportBuilder::default()
            .with_inner_size([1160.0, 780.0])
            .with_min_inner_size([860.0, 580.0]),
        system_font_fallback: false,
        ..Default::default()
    };
    match eframe::run_native(
        "SEDUtil",
        options,
        Box::new(|cc| Ok(Box::new(app::App::new(cc)))),
    ) {
        Ok(()) => std::process::ExitCode::SUCCESS,
        Err(error) => {
            rfd::MessageDialog::new()
                .set_title("SEDUtil")
                .set_level(rfd::MessageLevel::Error)
                .set_description(format!("Impossible d’ouvrir l’interface. {error}"))
                .show();
            std::process::ExitCode::FAILURE
        }
    }
}

#[cfg(not(all(windows, target_arch = "x86_64")))]
fn main() -> std::process::ExitCode {
    eprintln!("sedutil-gui requires Windows x64");
    std::process::ExitCode::FAILURE
}
