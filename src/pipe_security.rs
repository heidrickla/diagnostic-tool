//! Shared local named-pipe creation and process identity checks.
use std::ffi::OsString;
use std::fs::{File, OpenOptions};
use std::io::{self, Write};
use std::os::windows::ffi::OsStringExt;
use std::os::windows::fs::OpenOptionsExt;
use std::os::windows::io::{AsRawHandle, FromRawHandle, OwnedHandle};
use std::ptr::null_mut;

use windows_sys::Win32::Foundation::{LocalFree, HANDLE, INVALID_HANDLE_VALUE};
use windows_sys::Win32::Security::Authorization::ConvertStringSecurityDescriptorToSecurityDescriptorW;
use windows_sys::Win32::Security::SECURITY_ATTRIBUTES;
use windows_sys::Win32::Storage::FileSystem::{
    FILE_FLAG_FIRST_PIPE_INSTANCE, PIPE_ACCESS_DUPLEX, SECURITY_IDENTIFICATION,
    SECURITY_SQOS_PRESENT,
};
use windows_sys::Win32::System::Pipes::{
    CreateNamedPipeW, GetNamedPipeClientProcessId, GetNamedPipeServerProcessId,
    PIPE_REJECT_REMOTE_CLIENTS,
};
use windows_sys::Win32::System::Threading::{
    GetProcessId, OpenProcess, QueryFullProcessImageNameW, PROCESS_QUERY_LIMITED_INFORMATION,
};

// FILE_GENERIC_READ | FILE_GENERIC_WRITE without FILE_CREATE_PIPE_INSTANCE.
pub const CLIENT_ACCESS: u32 = 0x0012019B;

/// The in and out buffer of every pipe `Descriptor::pipe` makes.
pub const PIPE_BUFFER: usize = 8192;

#[derive(Default)]
pub struct Descriptor(*mut core::ffi::c_void);

impl Descriptor {
    pub fn new(text: &str) -> io::Result<Self> {
        let text: Vec<_> = text.encode_utf16().chain([0]).collect();
        let mut descriptor = null_mut();
        if unsafe {
            ConvertStringSecurityDescriptorToSecurityDescriptorW(
                text.as_ptr(),
                1,
                &mut descriptor,
                null_mut(),
            )
        } == 0
        {
            return Err(io::Error::last_os_error());
        }
        Ok(Self(descriptor))
    }

    pub fn pipe(&self, name: &str, first: bool, mode: u32, instances: u32) -> io::Result<File> {
        let name: Vec<_> = name.encode_utf16().chain([0]).collect();
        let attributes = SECURITY_ATTRIBUTES {
            nLength: std::mem::size_of::<SECURITY_ATTRIBUTES>() as u32,
            lpSecurityDescriptor: self.as_ptr(),
            bInheritHandle: 0,
        };
        let mut flags = PIPE_ACCESS_DUPLEX;
        if first {
            flags |= FILE_FLAG_FIRST_PIPE_INSTANCE;
        }
        let pipe = unsafe {
            CreateNamedPipeW(
                name.as_ptr(),
                flags,
                mode | PIPE_REJECT_REMOTE_CLIENTS,
                instances,
                PIPE_BUFFER as u32,
                PIPE_BUFFER as u32,
                0,
                &attributes,
            )
        };
        if pipe == INVALID_HANDLE_VALUE {
            return Err(io::Error::last_os_error());
        }
        Ok(unsafe { File::from_raw_handle(pipe) })
    }

    pub fn as_ptr(&self) -> *mut core::ffi::c_void {
        self.0
    }
}

impl Drop for Descriptor {
    fn drop(&mut self) {
        unsafe { LocalFree(self.0) };
    }
}

/// Writes what a nonblocking byte pipe takes now. Such a pipe takes a write whole or not at all,
/// so a write longer than its buffer would never be taken; one write is at most one buffer.
pub fn write_nonblocking(pipe: &mut File, bytes: &[u8]) -> io::Result<usize> {
    pipe.write(&bytes[..bytes.len().min(PIPE_BUFFER)])
}

pub fn open(name: &str) -> io::Result<File> {
    OpenOptions::new()
        .access_mode(CLIENT_ACCESS)
        .share_mode(0)
        // A pipe impersonator cannot use the caller's token to act as the caller.
        .security_qos_flags(SECURITY_SQOS_PRESENT | SECURITY_IDENTIFICATION)
        .open(name)
}

#[derive(Clone, Copy)]
pub enum Peer {
    Server,
    Client,
}

pub fn peer_pid(pipe: &File, peer: Peer) -> io::Result<u32> {
    let query = match peer {
        Peer::Server => GetNamedPipeServerProcessId,
        Peer::Client => GetNamedPipeClientProcessId,
    };
    let mut pid = 0;
    if unsafe { query(pipe.as_raw_handle(), &mut pid) } == 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(pid)
}

pub fn open_process(pid: u32, access: u32) -> io::Result<OwnedHandle> {
    let handle = unsafe { OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION | access, 0, pid) };
    if handle.is_null() {
        return Err(io::Error::last_os_error());
    }
    Ok(unsafe { OwnedHandle::from_raw_handle(handle) })
}

fn image_is_ours(handle: HANDLE) -> io::Result<bool> {
    let mut path = vec![0u16; 32768];
    let mut len = path.len() as u32;
    if unsafe { QueryFullProcessImageNameW(handle, 0, path.as_mut_ptr(), &mut len) } == 0 {
        return Err(io::Error::last_os_error());
    }
    let image = OsString::from_wide(&path[..len as usize]);
    Ok(std::fs::canonicalize(image)? == std::fs::canonicalize(std::env::current_exe()?)?)
}

pub fn checked_peer(pipe: &File, peer: Peer, process: &OwnedHandle) -> io::Result<()> {
    let pid = unsafe { GetProcessId(process.as_raw_handle()) };
    if pid == 0 || peer_pid(pipe, peer)? != pid || !image_is_ours(process.as_raw_handle())? {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "pipe peer identity mismatch",
        ));
    }
    Ok(())
}
