//! Clippy over the Windows target from a Linux host, where MSVC is absent. Clippy links
//! nothing, but build scripts still compile ring's C and the app's resource file: clang-cl,
//! llvm-lib and llvm-rc stand in for MSVC, and `xtask/winshim` declares the few C runtime
//! headers ring includes. On Windows the real toolchain is used as is.

use std::ffi::OsString;
use std::path::{Path, PathBuf};
use std::process::Command;

use crate::{repo_root, Result};

const TARGET: &str = "x86_64-pc-windows-msvc";

pub fn clippy(release: bool) -> Result<()> {
    let root = repo_root();
    let mut cargo = Command::new(std::env::var_os("CARGO").unwrap_or("cargo".into()));
    cargo.current_dir(&root).args([
        "clippy",
        "--locked",
        "--workspace",
        "--all-targets",
        "--target",
        TARGET,
    ]);
    if release {
        cargo.arg("--release");
    }
    cargo.args(["--", "-D", "warnings"]);
    if !cfg!(windows) {
        let target = TARGET.replace('-', "_");
        let shim = root.join("xtask").join("winshim");
        cargo
            .env(format!("CC_{target}"), tool("clang-cl")?)
            .env(format!("AR_{target}"), tool("llvm-lib")?)
            .env(format!("RC_{target}"), tool("llvm-rc")?)
            .env(
                format!("CFLAGS_{target}"),
                format!("-imsvc {}", shim.display()),
            );
    }
    let status = cargo.status()?;
    if !status.success() {
        return Err(format!("clippy for {TARGET} ended with {status}").into());
    }
    Ok(())
}

/// `name` on PATH, or else its newest versioned copy (`llvm-rc-22`), as distributions install.
fn tool(name: &str) -> Result<PathBuf> {
    let dirs: Vec<PathBuf> =
        std::env::split_paths(&std::env::var_os("PATH").unwrap_or_default()).collect();
    if let Some(found) = dirs.iter().map(|d| d.join(name)).find(|p| p.is_file()) {
        return Ok(found);
    }
    let prefix = format!("{name}-");
    let versioned = |dir: &Path| -> Vec<(u32, PathBuf)> {
        let Ok(entries) = std::fs::read_dir(dir) else {
            return Vec::new();
        };
        entries
            .filter_map(|e| e.ok())
            .filter_map(|e| {
                let file: OsString = e.file_name();
                let version = file.to_str()?.strip_prefix(&prefix)?.parse().ok()?;
                Some((version, e.path()))
            })
            .collect()
    };
    dirs.iter()
        .flat_map(|d| versioned(d))
        .max_by_key(|(version, _)| *version)
        .map(|(_, path)| path)
        .ok_or_else(|| format!("{name} is not installed (the LLVM tools stand in for MSVC)").into())
}
