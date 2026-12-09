// SPDX-License-Identifier: GPL-3.0-or-later

fn main() {
    if std::env::var("TARGET").as_deref() == Ok("x86_64-pc-windows-msvc")
        && std::env::var("PROFILE").as_deref() == Ok("release")
    {
        println!("cargo:rustc-link-arg-bin=sedutil-gui=/MANIFEST:EMBED");
        println!(
            "cargo:rustc-link-arg-bin=sedutil-gui=/MANIFESTUAC:level='requireAdministrator' uiAccess='false'"
        );
    }
}
