//! WinVPNPLAP.dll links the Visual C++ runtime statically and the Universal CRT dynamically, as the WinVPN Service
//! does (`crates/helper/build.rs`): Windows ships the UCRT, but not `vcruntime140.dll`, so on a machine without the
//! Visual C++ Redistributable LogonUI could not load a dynamically linked provider. The same linker arguments, for
//! the DLL (`cdylib`) only; no effect on any other target. `scripts/build-msi.sh` pins the DLL's imports (no
//! `vcruntime140.dll`).
fn main() {
    println!("cargo:rerun-if-changed=build.rs");
    if std::env::var("CARGO_CFG_TARGET_ENV").as_deref() != Ok("msvc") {
        return;
    }
    for lib in [
        "libvcruntimed.lib",
        "vcruntime.lib",
        "vcruntimed.lib",
        "libcmtd.lib",
        "msvcrt.lib",
        "msvcrtd.lib",
        "libucrt.lib",
        "libucrtd.lib",
    ] {
        println!("cargo:rustc-link-arg-cdylib=/NODEFAULTLIB:{lib}");
    }
    for lib in ["libcmt.lib", "libvcruntime.lib", "ucrt.lib"] {
        println!("cargo:rustc-link-arg-cdylib=/DEFAULTLIB:{lib}");
    }
}
