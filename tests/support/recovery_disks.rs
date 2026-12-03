use std::fs::{self, File};
use std::io::{self, Write};
use std::os::windows::ffi::OsStrExt;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicUsize, Ordering};

use windows_sys::Win32::Foundation::{
    GetLastError, ERROR_NO_MORE_FILES, ERROR_WRITE_PROTECT, INVALID_HANDLE_VALUE,
};
use windows_sys::Win32::Storage::FileSystem::{
    FindFirstVolumeW, FindNextVolumeW, FindVolumeClose, GetDriveTypeW, GetLogicalDrives,
    GetVolumePathNameW,
};

use super::disks_of_path;

const OVERRIDE: &str = "DIAGTOOL_DISK_FIXTURE_DIR";
const REQUIRED: &str = "DIAGTOOL_REQUIRE_DISK_FIXTURES";
const DRIVE_FIXED: u32 = 3;
static SKIPPED: AtomicUsize = AtomicUsize::new(0);
static NEXT_DIR: AtomicUsize = AtomicUsize::new(0);

pub(super) struct Scratch(pub PathBuf);

/// A synthetic source number outside every destination extent, including spanned volumes.
pub(super) fn disk_not_in(disks: &[u32]) -> u32 {
    let bound = u32::try_from(disks.len()).expect("fixture extent count fits a disk number");
    (0..=bound)
        .find(|disk| !disks.contains(disk))
        .expect("n extents cannot occupy n + 1 distinct numbers")
}

#[test]
fn synthetic_source_disk_is_outside_all_destination_extents() {
    for disks in [&[][..], &[1, 2], &[0, 1], &[u32::MAX], &[0, 0, 1, 1]] {
        assert!(!disks.contains(&disk_not_in(disks)));
    }
}

impl Scratch {
    fn create(base: &Path) -> io::Result<Self> {
        for _ in 0..64 {
            let id = NEXT_DIR.fetch_add(1, Ordering::Relaxed);
            let path = base.join(format!("diagtool-fixture-{}-{id}", std::process::id()));
            match fs::create_dir(&path) {
                Ok(()) => return Ok(Self(path)),
                Err(e) if e.kind() == io::ErrorKind::AlreadyExists => continue,
                Err(e) => return Err(e),
            }
        }
        Err(io::Error::new(
            io::ErrorKind::AlreadyExists,
            "could not allocate a unique disk fixture directory",
        ))
    }
}

impl Drop for Scratch {
    fn drop(&mut self) {
        if let Err(e) = fs::remove_dir_all(&self.0) {
            eprintln!("Could not remove disk fixture {}: {e}", self.0.display());
        }
    }
}

pub(super) fn other_disk(test: &str) -> Option<(Scratch, Scratch, u32)> {
    let build = Path::new(option_env!("CARGO_TARGET_TMPDIR").unwrap_or(env!("OUT_DIR")));
    let checkout = Path::new(env!("CARGO_MANIFEST_DIR"));
    let build_disks = path_disks(build).expect("locate the build directory's disks");
    let mut excluded = build_disks.clone();
    excluded.extend(path_disks(checkout).expect("locate the checkout's disks"));
    excluded.sort_unstable();
    excluded.dedup();

    let reason =
        format!("no writable fixed volume is separate from build and checkout disks {excluded:?}");
    let destination = fixture(test, Some(std::env::temp_dir()), &reason, |disks| {
        disks
            .iter()
            .all(|disk| !excluded.contains(disk))
            .then_some(())
    });
    let (destination, ()) = match destination {
        Ok(found) => found,
        Err(why) => return missing(test, &why),
    };
    let source = Scratch::create(build).expect("create source scratch on the build disk");
    Some((source, destination, build_disks[0]))
}

/// The override gets first choice. A disk that cannot be inspected is never evidence
/// that a fixture is absent.
pub(super) fn fixture<T>(
    test: &str,
    preferred: Option<PathBuf>,
    reason: &str,
    mut matches: impl FnMut(&[u32]) -> Option<T>,
) -> Result<(Scratch, T), String> {
    let override_dir = std::env::var_os(OVERRIDE).map(PathBuf::from);
    let mut unknown = Vec::new();
    let mut read_only = Vec::new();
    let mut try_path = |path: &Path| {
        let disks = match path_disks(path) {
            Ok(disks) => disks,
            Err(e) => {
                unknown.push(format!("{}: {e}", path.display()));
                return None;
            }
        };
        let value = matches(&disks)?;
        match writable_scratch(path) {
            Ok(scratch) => {
                eprintln!(
                    "{test}: disk fixture at {} on disks {disks:?}",
                    scratch.0.display()
                );
                Some((scratch, value))
            }
            Err(e) if e.raw_os_error() == Some(ERROR_WRITE_PROTECT as i32) => {
                read_only.push(path.display().to_string());
                None
            }
            Err(e) => {
                unknown.push(format!("{}: the write probe failed: {e}", path.display()));
                None
            }
        }
    };

    if let Some(path) = override_dir {
        assert!(
            path.is_absolute(),
            "{OVERRIDE} must be an absolute directory"
        );
        let is_fixed = is_fixed_volume(&path);
        assert!(
            path.is_dir() && is_fixed,
            "{OVERRIDE} must name an existing directory on a fixed volume: {}",
            path.display()
        );
        if let Some(chosen) = try_path(&path) {
            return Ok(chosen);
        }
    }
    if let Some(path) = preferred.filter(|path| is_fixed_volume(path)) {
        if let Some(chosen) = try_path(&path) {
            return Ok(chosen);
        }
    }
    for path in
        fixed_volumes().unwrap_or_else(|e| panic!("{test}: could not enumerate volumes: {e}"))
    {
        if let Some(chosen) = try_path(&path) {
            return Ok(chosen);
        }
    }
    assert!(
        unknown.is_empty(),
        "{test}: could not establish fixture availability: {}",
        unknown.join("; ")
    );
    let reason = if read_only.is_empty() {
        reason.to_string()
    } else {
        format!(
            "{reason}. Write-protected volumes: {}",
            read_only.join(", ")
        )
    };
    Err(reason)
}

pub(super) fn missing<T>(test: &str, reason: &str) -> Option<T> {
    let count = SKIPPED.fetch_add(1, Ordering::Relaxed) + 1;
    // Write through stderr so libtest also shows skips without --show-output.
    writeln!(
        io::stderr().lock(),
        "Skipped disk fixture #{count} for {test}: {reason}"
    )
    .expect("report the skipped disk fixture");
    assert!(
        std::env::var_os(REQUIRED).as_deref() != Some(std::ffi::OsStr::new("1")),
        "{test}: {REQUIRED}=1: {reason}"
    );
    None
}

fn writable_scratch(path: &Path) -> io::Result<Scratch> {
    let scratch = Scratch::create(path)?;
    File::create_new(scratch.0.join("probe"))?.write_all(b"fixture")?;
    fs::remove_file(scratch.0.join("probe"))?;
    Ok(scratch)
}

fn path_disks(path: &Path) -> Result<Vec<u32>, String> {
    let disks = disks_of_path(path)?;
    if disks.is_empty() {
        return Err("the volume has no disk extents".into());
    }
    Ok(disks)
}

fn is_fixed_volume(path: &Path) -> bool {
    let mut root = vec![0u16; 32768];
    let name: Vec<_> = path.as_os_str().encode_wide().chain([0]).collect();
    // SAFETY: name is NUL-terminated and root is writable for its stated length.
    unsafe {
        GetVolumePathNameW(name.as_ptr(), root.as_mut_ptr(), root.len() as u32) != 0
            && GetDriveTypeW(root.as_ptr()) == DRIVE_FIXED
    }
}

fn fixed_volumes() -> io::Result<Vec<PathBuf>> {
    // Prefer letter paths for tests that pass a fixture path to cmd. GUID paths also cover
    // fixed volumes mounted in a folder or with no mount point.
    // SAFETY: this query has no arguments.
    let mask = unsafe { GetLogicalDrives() };
    let mut paths: Vec<_> = ('A'..='Z')
        .enumerate()
        .filter(|(index, _)| mask & (1 << index) != 0)
        .map(|(_, letter)| PathBuf::from(format!("{letter}:\\")))
        .filter(|path| is_fixed_volume(path))
        .collect();
    let mut name = [0u16; 64];
    // SAFETY: the name buffer is writable for the stated length.
    let search = unsafe { FindFirstVolumeW(name.as_mut_ptr(), name.len() as u32) };
    if search == INVALID_HANDLE_VALUE {
        return Err(io::Error::last_os_error());
    }
    let ended = loop {
        // SAFETY: the enumerator returned a NUL-terminated root in name.
        if unsafe { GetDriveTypeW(name.as_ptr()) } == DRIVE_FIXED {
            let end = name.iter().position(|&c| c == 0).unwrap();
            paths.push(PathBuf::from(String::from_utf16_lossy(&name[..end])));
        }
        // SAFETY: search is live and the name buffer is writable for the stated length.
        if unsafe { FindNextVolumeW(search, name.as_mut_ptr(), name.len() as u32) } == 0 {
            break unsafe { GetLastError() };
        }
    };
    // SAFETY: search came from FindFirstVolumeW and is closed once.
    unsafe { FindVolumeClose(search) };
    if ended != ERROR_NO_MORE_FILES {
        return Err(io::Error::from_raw_os_error(ended as i32));
    }
    Ok(paths)
}
