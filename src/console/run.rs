//! The app's revocable permit, and the console's run channel that offers the shell one script
//! block at a time.
use std::fs::File;
use std::io;
use std::os::windows::io::{AsRawHandle, FromRawHandle, OwnedHandle};
use std::ptr::null;

use ring::digest::{Context, SHA256};
use serde::{Deserialize, Serialize};
use windows_sys::Win32::Foundation::{
    GetLastError, SetLastError, ERROR_ALREADY_EXISTS, ERROR_PIPE_NOT_CONNECTED, WAIT_TIMEOUT,
};
use windows_sys::Win32::System::Pipes::{DisconnectNamedPipe, PIPE_NOWAIT, PIPE_TYPE_BYTE};
use windows_sys::Win32::System::Threading::{
    CreateEventW, OpenEventW, SetEvent, WaitForSingleObject,
};

use super::{
    link::{connected, hex, read_available, SYNCHRONIZE},
    native::Job,
    ScriptBlock,
};
use crate::pipe_security::{peer_pid, write_nonblocking, Descriptor, Peer};
use crate::support_client::RunAuthorization;

const RUN_PREFIX: &str = r"\\.\pipe\DiagnosticTool.Run.";
/// The shell's request to start the block it read, followed by its execution id in hex.
const START: u8 = 1;
/// The helper's one answer that lets the shell run the block.
const GO: u8 = 1;

#[derive(Clone, Copy, Serialize, Deserialize)]
pub(crate) struct PermitId([u8; 16]);

impl PermitId {
    fn name(self, run: &RunAuthorization) -> String {
        let mut hash = Context::new(&SHA256);
        hash.update(&self.0);
        hash.update(&run.session_id.0);
        hash.update(&run.machine.0);
        hash.update(&run.console.id.0);
        hash.update(&run.console.epoch.to_le_bytes());
        hash.update(&run.script_id.0);
        hash.update(&run.version.to_le_bytes());
        hash.update(&run.deadline_ms.to_le_bytes());
        hash.update(&run.exec_id.0);
        format!(
            "Local\\DiagnosticTool.RunPermit.{}",
            hex(hash.finish().as_ref())
        )
    }

    fn event_name(self, run: &RunAuthorization) -> Vec<u16> {
        self.name(run).encode_utf16().chain([0]).collect()
    }
}

pub(crate) struct RunPermit {
    id: PermitId,
    event: OwnedHandle,
}

impl RunPermit {
    pub(crate) fn new(run: &RunAuthorization) -> io::Result<Self> {
        let id = PermitId(rand::random());
        let name = id.event_name(run);
        let handle = unsafe {
            SetLastError(0);
            CreateEventW(null(), 1, 0, name.as_ptr())
        };
        if handle.is_null() {
            return Err(io::Error::last_os_error());
        }
        let existing = unsafe { GetLastError() } == ERROR_ALREADY_EXISTS;
        let event = unsafe { OwnedHandle::from_raw_handle(handle) };
        if existing {
            return Err(io::ErrorKind::AlreadyExists.into());
        }
        Ok(Self { id, event })
    }

    pub(crate) fn id(&self) -> PermitId {
        self.id
    }

    pub(crate) fn revoke(&self) {
        let set = unsafe { SetEvent(self.event.as_raw_handle()) };
        debug_assert_ne!(set, 0, "the app owns a valid revocation event");
    }
}

impl Drop for RunPermit {
    fn drop(&mut self) {
        self.revoke();
    }
}

pub(crate) struct RunGate(OwnedHandle);

impl RunGate {
    pub(crate) fn open(permit: PermitId, run: &RunAuthorization) -> io::Result<Self> {
        let name = permit.event_name(run);
        let handle = unsafe { OpenEventW(SYNCHRONIZE, 0, name.as_ptr()) };
        if handle.is_null() {
            return Err(io::Error::last_os_error());
        }
        Ok(Self(unsafe { OwnedHandle::from_raw_handle(handle) }))
    }

    pub(crate) fn current(&self) -> bool {
        unsafe { WaitForSingleObject(self.0.as_raw_handle(), 0) == WAIT_TIMEOUT }
    }
}

/// The console's run channel: the one instance of a named pipe the helper creates before it
/// starts PowerShell and holds until that process exits, so no other process can own or add
/// an instance of the name while the shell may connect. The instance accepts a connection
/// only while a run is offered; otherwise it is disconnected and a client's open fails.
pub(super) struct RunChannel {
    pipe: File,
    offer: Option<Offer>,
}

struct Offer {
    payload: Vec<u8>,
    expected: Vec<u8>,
    sent: usize,
    admitted: bool,
    request: Vec<u8>,
    answered: bool,
}

/// What an offered run waits for.
#[derive(Debug, PartialEq, Eq)]
pub(super) enum Offered {
    /// The shell has not connected, read the block or asked to start it yet.
    Waiting,
    /// The shell read the block and asks to start this run: the helper answers once.
    StartRequested,
}

impl RunChannel {
    pub(super) fn create(tag: &str) -> io::Result<Self> {
        let pipe = Descriptor::new("D:P(A;;GA;;;BA)(A;;GA;;;SY)")?.pipe(
            &format!("{RUN_PREFIX}{tag}"),
            true,
            PIPE_TYPE_BYTE | PIPE_NOWAIT,
            1,
        )?;
        let mut channel = Self { pipe, offer: None };
        // A new instance listens; no client may open it before a run is offered.
        channel.disconnect()?;
        Ok(channel)
    }

    /// Offers `block` to the shell: the instance listens until the shell connects.
    pub(super) fn offer(&mut self, block: &ScriptBlock) -> io::Result<()> {
        let body = serde_json::to_vec(block)?;
        let length = u32::try_from(body.len()).map_err(io::Error::other)?;
        let mut payload = length.to_le_bytes().to_vec();
        payload.extend_from_slice(&body);
        let mut expected = vec![START];
        expected.extend_from_slice(hex(&block.authorization.exec_id.0).as_bytes());
        self.disconnect()?;
        self.offer = Some(Offer {
            payload,
            expected,
            sent: 0,
            admitted: false,
            request: Vec::new(),
            answered: false,
        });
        // Nonblocking listen: it starts listening and returns at once.
        let _ = connected(&self.pipe)?;
        Ok(())
    }

    /// Advances the offer: admits only the console's own PowerShell process, writes the
    /// block, and reads the shell's request to start that exact run.
    pub(super) fn poll(&mut self, job: &Job, shell_pid: u32) -> io::Result<Offered> {
        let Some(offer) = self.offer.as_mut() else {
            return Err(io::ErrorKind::NotFound.into());
        };
        if offer.answered {
            return Err(io::ErrorKind::InvalidInput.into());
        }
        if !offer.admitted {
            if !connected(&self.pipe)? {
                return Ok(Offered::Waiting);
            }
            let pid = peer_pid(&self.pipe, Peer::Client)?;
            if pid != shell_pid || !job.contains(pid)? {
                // Drop the stranger and keep listening for the shell.
                self.disconnect()?;
                let _ = connected(&self.pipe)?;
                return Ok(Offered::Waiting);
            }
            offer.admitted = true;
        }
        while offer.sent < offer.payload.len() {
            let count = write_nonblocking(&mut self.pipe, &offer.payload[offer.sent..])?;
            if count == 0 {
                return Ok(Offered::Waiting);
            }
            offer.sent += count;
        }
        while offer.request.len() < offer.expected.len() {
            let mut chunk = [0; 64];
            let wanted = offer.expected.len() - offer.request.len();
            let count = read_available(&mut self.pipe, &mut chunk[..wanted])?;
            if count == 0 {
                return Ok(Offered::Waiting);
            }
            offer.request.extend_from_slice(&chunk[..count]);
        }
        if offer.request != offer.expected {
            return Err(io::ErrorKind::InvalidData.into());
        }
        Ok(Offered::StartRequested)
    }

    /// Answers the start request: go writes one byte and keeps the connection until the
    /// shell closes it; refusing closes the connection, which the shell reads as no.
    pub(super) fn answer_go(&mut self) -> io::Result<bool> {
        let Some(offer) = self.offer.as_mut() else {
            return Err(io::ErrorKind::NotFound.into());
        };
        if offer.answered || offer.request != offer.expected {
            return Err(io::ErrorKind::InvalidInput.into());
        }
        if write_nonblocking(&mut self.pipe, &[GO])? != 1 {
            return Ok(false);
        }
        offer.answered = true;
        Ok(true)
    }

    /// Whether the shell has connected for the offered run and may be holding the editor.
    pub(super) fn owns_editor(&self) -> bool {
        self.offer.as_ref().is_some_and(|offer| offer.admitted)
    }

    /// Ends the offer, answered or not: the instance stops accepting connections.
    pub(super) fn withdraw(&mut self) -> io::Result<()> {
        self.offer = None;
        self.disconnect()
    }

    fn disconnect(&mut self) -> io::Result<()> {
        if unsafe { DisconnectNamedPipe(self.pipe.as_raw_handle()) } == 0 {
            let error = io::Error::last_os_error();
            if error.raw_os_error() != Some(ERROR_PIPE_NOT_CONNECTED as i32) {
                return Err(error);
            }
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Read;

    #[test]
    fn a_permit_binds_all_run_authorization_fields() {
        let run = super::super::fixture_block(1, 0, 1, "Write-Output permit-fixture").authorization;
        let permit = RunPermit::new(&run).unwrap();
        assert!(RunGate::open(permit.id(), &run).unwrap().current());
        for changed in [
            RunAuthorization {
                session_id: support_wire::ids::SessionId([4; 16]),
                ..run
            },
            RunAuthorization {
                machine: support_wire::ids::Fingerprint([5; 32]),
                ..run
            },
            RunAuthorization {
                console: support_wire::request::ScriptConsole {
                    epoch: 1,
                    ..run.console
                },
                ..run
            },
            RunAuthorization {
                console: support_wire::request::ScriptConsole {
                    id: support_wire::ids::ConsoleId([8; 16]),
                    ..run.console
                },
                ..run
            },
            RunAuthorization {
                script_id: support_wire::ids::ScriptId([6; 16]),
                ..run
            },
            RunAuthorization { version: 2, ..run },
            RunAuthorization {
                deadline_ms: run.deadline_ms + 1,
                ..run
            },
            RunAuthorization {
                exec_id: support_wire::ids::ExecId([7; 16]),
                ..run
            },
        ] {
            assert!(
                RunGate::open(permit.id(), &changed).is_err(),
                "a changed run binding must never open another run's permit: {changed:?}"
            );
        }
    }

    #[test]
    #[ignore = "needs an elevated test process, since the run channel admits only administrators"]
    fn elevated_run_channel_holds_its_name_and_admits_only_the_console_shell() {
        let block = super::super::fixture_block(1, 0, 1, "Write-Output channel-fixture");
        let tag = hex(&rand::random::<[u8; 16]>());
        let name = format!("{RUN_PREFIX}{tag}");
        let mut channel = RunChannel::create(&tag).unwrap();
        let descriptor = Descriptor::new("D:P(A;;GA;;;WD)").unwrap();
        for first in [true, false] {
            assert!(
                descriptor
                    .pipe(&name, first, PIPE_TYPE_BYTE | PIPE_NOWAIT, 1)
                    .is_err(),
                "another server created an instance of a held run channel (first: {first})"
            );
        }
        assert!(
            crate::pipe_security::open(&name).is_err(),
            "a client opened the run channel while no run was offered"
        );
        channel.offer(&block).unwrap();
        let mut outsider = crate::pipe_security::open(&name)
            .expect("an elevated process passes the channel's DACL while a run is offered");
        assert_eq!(
            channel
                .poll(&Job::new().unwrap(), std::process::id())
                .unwrap(),
            Offered::Waiting
        );
        assert!(
            !channel.owns_editor(),
            "a process outside the job was admitted"
        );
        assert!(outsider.read(&mut [0; 16]).is_err());
        channel.withdraw().unwrap();
        assert!(
            crate::pipe_security::open(&name).is_err(),
            "a client opened the run channel after its offer was withdrawn"
        );
    }
}
