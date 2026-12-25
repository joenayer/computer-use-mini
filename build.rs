fn main() {
    println!("cargo:rerun-if-changed=build.rs");
    println!("cargo:rerun-if-changed=docs/assets/icon.ico");
    println!("cargo:rerun-if-changed=win/mini-mcpd.exe.manifest");

    #[cfg(windows)]
    compile_windows_resources();

    // Also support cross-compiling to Windows from Linux/macOS (e.g. cargo-xwin)
    #[cfg(not(windows))]
    if std::env::var("CARGO_CFG_TARGET_OS").as_deref() == Ok("windows") {
        compile_windows_resources_cross();
    }
}

#[cfg(windows)]
fn compile_windows_resources() {
    let mut res = winresource::WindowsResource::new();
    apply_windows_metadata(&mut res);
    if let Err(err) = res.compile() {
        panic!("failed to compile Windows PE resources: {err}");
    }
}

#[cfg(not(windows))]
fn compile_windows_resources_cross() {
    let mut res = winresource::WindowsResource::new();
    if std::env::var("CARGO_CFG_TARGET_ENV").as_deref() == Ok("msvc") {
        // When cross-compiling with cargo-xwin on Linux, llvm-rc can compile .rc -> .res
        // if toolkit path isn't set to rc.exe. Let winresource discover rc/llvm-rc/windres.
        if std::path::Path::new("/usr/bin/x86_64-w64-mingw32-windres").exists() {
            res.set_windres_path("/usr/bin/x86_64-w64-mingw32-windres");
        }
    }
    apply_windows_metadata(&mut res);
    if let Err(err) = res.compile() {
        panic!("failed to compile Windows PE resources (cross): {err}");
    }
}

fn apply_windows_metadata(res: &mut winresource::WindowsResource) {
    let pkg_version = env!("CARGO_PKG_VERSION");
    res.set("ProductName", "computer-use-mini");
    res.set(
        "FileDescription",
        "computer-use-mini MCP Server (mini-mcpd)",
    );
    res.set("CompanyName", "Joel Nayer (joenayer)");
    res.set("FileVersion", pkg_version);
    res.set("ProductVersion", pkg_version);
    res.set(
        "LegalCopyright",
        "Copyright (c) 2026 Joel Nayer. Dual-licensed under MIT OR Apache-2.0.",
    );
    res.set("OriginalFilename", "mini-mcpd.exe");
    res.set("InternalName", "mini-mcpd");

    if std::path::Path::new("docs/assets/icon.ico").exists() {
        res.set_icon("docs/assets/icon.ico");
    }
    if std::path::Path::new("win/mini-mcpd.exe.manifest").exists() {
        res.set_manifest_file("win/mini-mcpd.exe.manifest");
    }
}
