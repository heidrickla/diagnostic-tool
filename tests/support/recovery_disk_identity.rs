use std::io;

use windows_sys::Win32::Foundation::ERROR_INSUFFICIENT_BUFFER;
use windows_sys::Win32::Storage::FileSystem::QueryDosDeviceW;

use super::restore::DiskInfo;
use super::target::identity_of;
use super::test_disks::{fixture, missing, Scratch};

pub(super) fn disk_with_serial(
    test: &str,
    needs_partition_id: bool,
) -> Option<(Scratch, DiskInfo)> {
    let mut available = Vec::new();
    let mut unreadable = Vec::new();
    let mut numbers = physical_disks().expect("enumerate physical disks for recovery fixtures");
    numbers.sort_unstable();
    numbers.dedup();
    let need = if needs_partition_id {
        "a serial number and a partition table ID"
    } else {
        "a serial number"
    };
    for &number in &numbers {
        match identity_of(number) {
            Ok(disk)
                if !disk.serial.trim().is_empty()
                    && (!needs_partition_id || !disk.disk_id.trim().is_empty()) =>
            {
                available.push(disk);
            }
            Ok(_) => {}
            Err(e) => unreadable.push(format!("disk {number}: {e}")),
        }
    }
    if available.is_empty() {
        assert!(
            unreadable.is_empty(),
            "{test}: could not determine whether any disk has {need}: {}",
            unreadable.join("; ")
        );
        return missing(
            test,
            &format!("none of the physical disks {numbers:?} reports {need}"),
        );
    }

    let reason = format!(
        "disks {:?} report {need}, but none has a writable fixed volume for the guard",
        available.iter().map(|disk| disk.number).collect::<Vec<_>>()
    );
    let found = fixture(test, Some(std::env::temp_dir()), &reason, |disks| {
        available
            .iter()
            .find(|disk| disks.contains(&disk.number))
            .cloned()
    });
    Some(found.unwrap_or_else(|why| panic!("{test}: {why}")))
}

fn physical_disks() -> io::Result<Vec<u32>> {
    let mut names = vec![0u16; 4096];
    loop {
        // SAFETY: a null name requests all DOS device names and the buffer is writable.
        let len =
            unsafe { QueryDosDeviceW(std::ptr::null(), names.as_mut_ptr(), names.len() as u32) };
        if len != 0 {
            return Ok(names[..len as usize]
                .split(|&letter| letter == 0)
                .filter_map(|name| {
                    String::from_utf16_lossy(name)
                        .strip_prefix("PhysicalDrive")?
                        .parse()
                        .ok()
                })
                .collect());
        }
        let error = io::Error::last_os_error();
        if error.raw_os_error() != Some(ERROR_INSUFFICIENT_BUFFER as i32) {
            return Err(error);
        }
        names.resize(names.len() * 2, 0);
    }
}
