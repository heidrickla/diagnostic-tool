use std::collections::VecDeque;
use std::fs::File;
use std::io::{self, Read, Write};
use std::os::windows::ffi::OsStrExt;
use std::os::windows::io::{AsRawHandle, FromRawHandle, OwnedHandle};
use std::ptr::null_mut;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{mpsc, Arc};
use std::thread;
use std::time::{Duration, Instant};

use ring::hmac;
use serde::{de::DeserializeOwned, Serialize};
use support_wire::console::{ConsoleState, ConsoleStatus};
use support_wire::ids::ExecId;
use support_wire::limits;
use support_wire::session::ConsoleSignal;
use windows_sys::Win32::Foundation::{
    ERROR_CANCELLED, ERROR_PIPE_CONNECTED, ERROR_PIPE_LISTENING, WAIT_TIMEOUT,
};
use windows_sys::Win32::Security::{
    GetTokenInformation, TokenElevation, TOKEN_ELEVATION, TOKEN_QUERY,
};
use windows_sys::Win32::System::Com::{CoInitializeEx, CoUninitialize, COINIT_APARTMENTTHREADED};
use windows_sys::Win32::System::Pipes::{
    ConnectNamedPipe, PeekNamedPipe, SetNamedPipeHandleState, PIPE_NOWAIT, PIPE_TYPE_BYTE,
};
use windows_sys::Win32::System::Threading::{
    GetCurrentProcess, GetProcessId, OpenProcessToken, WaitForSingleObject,
};
use windows_sys::Win32::UI::Shell::{
    ShellExecuteExW, SEE_MASK_NOASYNC, SEE_MASK_NOCLOSEPROCESS, SHELLEXECUTEINFOW,
};
use windows_sys::Win32::UI::WindowsAndMessaging::SW_HIDE;
use zeroize::Zeroizing;

use super::{
    engine::Engine,
    token::{Eligibility, Facts, NOT_ADMINISTRATOR, TOKEN_UNAVAILABLE},
    Event, Request,
};
use crate::pipe_security::{self, Descriptor, Peer, CLIENT_ACCESS};

const LINK_PREFIX: &str = r"\\.\pipe\DiagnosticTool.Helper.";
const POLL: Duration = Duration::from_millis(5);
const AUTH_TIMEOUT: Duration = Duration::from_secs(5);
const STOP_TIMEOUT: Duration = Duration::from_secs(3);
pub(super) const SYNCHRONIZE: u32 = 0x0010_0000;
const PIPE_QUEUE: usize = 64;
const INTERRUPT_QUEUE: usize = 8;
const EVENT_QUEUE: usize = 1024;

pub struct LaunchArgs {
    parent: u32,
    link: String,
    nonce: Zeroizing<[u8; 32]>,
}

impl LaunchArgs {
    pub fn parse(args: &[String]) -> Result<Self, String> {
        let invalid = || "The elevated helper needs one parent, link and nonce.".to_owned();
        if args.len() != 7 || args[0] != "--elevated-helper" {
            return Err(invalid());
        }
        let mut values = [None; 3];
        for [flag, value] in args[1..].as_chunks::<2>().0 {
            let slot = match flag.as_str() {
                "--parent" => &mut values[0],
                "--link" => &mut values[1],
                "--nonce" => &mut values[2],
                _ => return Err(invalid()),
            };
            if slot.replace(value.as_str()).is_some() {
                return Err(invalid());
            }
        }
        let [Some(parent), Some(link), Some(nonce)] = values else {
            return Err(invalid());
        };
        let parent = parent
            .parse()
            .ok()
            .filter(|pid| *pid != 0)
            .ok_or_else(invalid)?;
        if !link
            .strip_prefix(LINK_PREFIX)
            .is_some_and(|name| is_hex(name, 32))
            || !is_hex(nonce, 64)
        {
            return Err(invalid());
        }
        let mut key = Zeroizing::new([0; 32]);
        for (i, byte) in key.iter_mut().enumerate() {
            *byte = u8::from_str_radix(&nonce[i * 2..i * 2 + 2], 16).map_err(|_| invalid())?;
        }
        Ok(Self {
            parent,
            link: link.into(),
            nonce: key,
        })
    }
}

fn is_hex(text: &str, len: usize) -> bool {
    text.len() == len && text.bytes().all(|byte| byte.is_ascii_hexdigit())
}

pub(super) fn hex(bytes: &[u8]) -> String {
    use std::fmt::Write;
    let mut text = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        write!(text, "{byte:02x}").expect("writing to a String");
    }
    text
}

fn refusal(words: &'static str) -> io::Error {
    io::Error::new(io::ErrorKind::PermissionDenied, words)
}

fn timed_out() -> io::Error {
    io::Error::new(io::ErrorKind::TimedOut, "helper link deadline expired")
}

fn server(link: &str, principal: &str) -> io::Result<File> {
    Descriptor::new(&format!("D:P(A;;0x{CLIENT_ACCESS:08x};;;{principal})"))?.pipe(
        link,
        true,
        PIPE_TYPE_BYTE | PIPE_NOWAIT,
        1,
    )
}

fn nonblocking(pipe: &File) -> io::Result<()> {
    if unsafe {
        SetNamedPipeHandleState(pipe.as_raw_handle(), &PIPE_NOWAIT, null_mut(), null_mut())
    } == 0
    {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

pub(super) fn connected(pipe: &File) -> io::Result<bool> {
    if unsafe { ConnectNamedPipe(pipe.as_raw_handle(), null_mut()) } != 0 {
        return Ok(pipe_security::peer_pid(pipe, Peer::Client).is_ok());
    }
    match io::Error::last_os_error()
        .raw_os_error()
        .map(|code| code as u32)
    {
        Some(ERROR_PIPE_CONNECTED) => Ok(true),
        Some(ERROR_PIPE_LISTENING) => Ok(false),
        _ => Err(io::Error::last_os_error()),
    }
}

pub(super) fn read_available(pipe: &mut File, buffer: &mut [u8]) -> io::Result<usize> {
    // A nonblocking pipe can report a zero-byte read while still connected.
    let mut available = 0;
    if unsafe {
        PeekNamedPipe(
            pipe.as_raw_handle(),
            null_mut(),
            0,
            null_mut(),
            &mut available,
            null_mut(),
        )
    } == 0
    {
        return Err(io::Error::last_os_error());
    }
    if available == 0 {
        return Ok(0);
    }
    let len = buffer.len().min(available as usize);
    match pipe.read(&mut buffer[..len]) {
        Ok(0) => Err(io::Error::from(io::ErrorKind::UnexpectedEof)),
        other => other,
    }
}

fn exchange(
    pipe: &mut File,
    nonce: &[u8; 32],
    parent: u32,
    helper: u32,
    role: Peer,
) -> io::Result<()> {
    let key = hmac::Key::new(hmac::HMAC_SHA256, nonce);
    let mut context = *b"DiagnosticTool helper v1\0\0\0\0\0\0\0\0\0";
    let end = context.len();
    context[end - 9..end - 5].copy_from_slice(&parent.to_le_bytes());
    context[end - 5..end - 1].copy_from_slice(&helper.to_le_bytes());
    let (send, receive) = match role {
        Peer::Server => (b'A', b'H'),
        Peer::Client => (b'H', b'A'),
    };
    let until = Instant::now() + AUTH_TIMEOUT;
    let read = |pipe: &mut File| -> io::Result<()> {
        let mut proof = [0u8; 32];
        let mut read = 0;
        while read != proof.len() {
            if Instant::now() >= until {
                return Err(timed_out());
            }
            let count = read_available(pipe, &mut proof[read..])?;
            if count == 0 {
                thread::sleep(POLL);
            }
            read += count;
        }
        let mut signed = context;
        signed[end - 1] = receive;
        hmac::verify(&key, &signed, &proof).map_err(|_| refusal("helper proof refused"))
    };
    let write = |pipe: &mut File| -> io::Result<()> {
        let mut signed = context;
        signed[end - 1] = send;
        let proof = hmac::sign(&key, &signed);
        let mut sent = 0;
        while sent != proof.as_ref().len() {
            if Instant::now() >= until {
                return Err(timed_out());
            }
            let count = pipe.write(&proof.as_ref()[sent..])?;
            if count == 0 {
                thread::sleep(POLL);
            }
            sent += count;
        }
        Ok(())
    };
    match role {
        Peer::Server => read(pipe).and_then(|()| write(pipe)),
        Peer::Client => write(pipe).and_then(|()| read(pipe)),
    }
}

struct Wire {
    pipe: File,
    input: Vec<u8>,
    output: VecDeque<Frame>,
    queued_bytes: usize,
    sent: usize,
}

struct Frame {
    bytes: Vec<u8>,
    priority: bool,
}

impl Wire {
    fn new(pipe: File) -> Self {
        Self {
            pipe,
            input: Vec::new(),
            output: VecDeque::new(),
            queued_bytes: 0,
            sent: 0,
        }
    }

    fn queue(&mut self, value: &impl Serialize) -> io::Result<()> {
        self.queue_frame(value, false)
    }

    fn queue_priority(&mut self, value: &Request) -> io::Result<()> {
        self.queue_frame(value, true)
    }

    fn queue_stop(&mut self) -> io::Result<()> {
        self.discard_unsent();
        self.queue_priority(&Request::Stop)
    }

    fn discard_unsent(&mut self) {
        let keep = usize::from(self.sent != 0);
        for frame in self.output.drain(keep..) {
            self.queued_bytes -= frame.bytes.len();
        }
    }

    fn queue_frame(&mut self, value: &impl Serialize, priority: bool) -> io::Result<()> {
        let encoded = serde_json::to_vec(value)?;
        if encoded.len() > limits::MESSAGE_MAX
            || self.queued_bytes + encoded.len() + 4 > limits::LIVE_QUEUE_MAX
        {
            return Err(io::Error::other("helper link queue is full"));
        }
        let mut frame = Vec::with_capacity(encoded.len() + 4);
        frame.extend_from_slice(&(encoded.len() as u32).to_le_bytes());
        frame.extend_from_slice(&encoded);
        self.queued_bytes += frame.len();
        let frame = Frame {
            bytes: frame,
            priority,
        };
        if priority {
            // A partially written frame must finish to keep the pipe framed.
            self.output.insert(usize::from(self.sent != 0), frame);
        } else {
            self.output.push_back(frame);
        }
        Ok(())
    }

    fn flush(&mut self) -> io::Result<()> {
        while let Some(frame) = self.output.front() {
            let count =
                pipe_security::write_nonblocking(&mut self.pipe, &frame.bytes[self.sent..])?;
            self.sent += count;
            if self.sent < frame.bytes.len() {
                break;
            }
            let priority = frame.priority;
            self.queued_bytes -= frame.bytes.len();
            self.output.pop_front();
            self.sent = 0;
            if priority {
                break;
            }
        }
        Ok(())
    }

    fn receive<T: DeserializeOwned>(&mut self) -> io::Result<Vec<T>> {
        let mut chunk = [0u8; 8192];
        let count = read_available(&mut self.pipe, &mut chunk)?;
        self.input.extend_from_slice(&chunk[..count]);
        let mut rest = self.input.as_slice();
        let mut messages = Vec::new();
        while let Some(len) = rest.get(..4) {
            let len = u32::from_le_bytes(len.try_into().expect("four length bytes")) as usize;
            if len > limits::MESSAGE_MAX {
                return Err(io::Error::other("helper link frame exceeds limit"));
            }
            let Some(body) = rest.get(4..4 + len) else {
                break;
            };
            messages.push(serde_json::from_slice(body)?);
            rest = &rest[4 + len..];
        }
        let consumed = self.input.len() - rest.len();
        self.input.drain(..consumed);
        Ok(messages)
    }
}

struct Com;

impl Com {
    fn enter() -> io::Result<Self> {
        if unsafe { CoInitializeEx(null_mut(), COINIT_APARTMENTTHREADED as u32) } < 0 {
            return Err(io::Error::other(
                "shell activation could not initialize COM",
            ));
        }
        Ok(Self)
    }
}

impl Drop for Com {
    fn drop(&mut self) {
        unsafe { CoUninitialize() };
    }
}

fn elevate(launch: &LaunchArgs) -> io::Result<OwnedHandle> {
    let _com = Com::enter()?;
    let program: Vec<_> = std::env::current_exe()?
        .as_os_str()
        .encode_wide()
        .chain([0])
        .collect();
    let verb: Vec<_> = "runas".encode_utf16().chain([0]).collect();
    let nonce_text = Zeroizing::new(hex(launch.nonce.as_slice()));
    let parameters = Zeroizing::new(format!(
        "--elevated-helper --parent {} --link {} --nonce {}",
        launch.parent,
        launch.link,
        nonce_text.as_str(),
    ));
    let parameters = Zeroizing::new(parameters.encode_utf16().chain([0]).collect::<Vec<_>>());
    let mut execute = SHELLEXECUTEINFOW {
        cbSize: std::mem::size_of::<SHELLEXECUTEINFOW>() as u32,
        fMask: SEE_MASK_NOASYNC | SEE_MASK_NOCLOSEPROCESS,
        lpVerb: verb.as_ptr(),
        lpFile: program.as_ptr(),
        lpParameters: parameters.as_ptr(),
        nShow: SW_HIDE,
        ..unsafe { std::mem::zeroed() }
    };
    if unsafe { ShellExecuteExW(&mut execute) } == 0 {
        return Err(io::Error::last_os_error());
    }
    if execute.hProcess.is_null() {
        return Err(refusal("Windows returned no helper process"));
    }
    Ok(unsafe { OwnedHandle::from_raw_handle(execute.hProcess) })
}

fn process_alive(process: &OwnedHandle) -> bool {
    unsafe { WaitForSingleObject(process.as_raw_handle(), 0) == WAIT_TIMEOUT }
}

fn app_link(stopping: &AtomicBool) -> io::Result<Wire> {
    let launch = LaunchArgs {
        parent: std::process::id(),
        link: format!("{LINK_PREFIX}{}", hex(&rand::random::<[u8; 16]>())),
        nonce: Zeroizing::new(rand::random()),
    };
    let mut pipe = server(&launch.link, "BA")?;
    if stopping.load(Ordering::Acquire) {
        return Err(io::Error::from(io::ErrorKind::Interrupted));
    }
    let child = elevate(&launch)?;
    let until = Instant::now() + AUTH_TIMEOUT;
    while !connected(&pipe)? {
        if stopping.load(Ordering::Acquire) || !process_alive(&child) || Instant::now() >= until {
            return Err(timed_out());
        }
        thread::sleep(POLL);
    }
    pipe_security::checked_peer(&pipe, Peer::Client, &child)?;
    let pid = unsafe { GetProcessId(child.as_raw_handle()) };
    exchange(&mut pipe, &launch.nonce, launch.parent, pid, Peer::Server)?;
    Ok(Wire::new(pipe))
}

fn elevated() -> io::Result<bool> {
    let mut token = null_mut();
    if unsafe { OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut token) } == 0 {
        return Err(io::Error::last_os_error());
    }
    let token = unsafe { OwnedHandle::from_raw_handle(token) };
    let mut elevation = TOKEN_ELEVATION::default();
    let mut needed = 0;
    if unsafe {
        GetTokenInformation(
            token.as_raw_handle(),
            TokenElevation,
            (&mut elevation as *mut TOKEN_ELEVATION).cast(),
            std::mem::size_of::<TOKEN_ELEVATION>() as u32,
            &mut needed,
        )
    } == 0
    {
        return Err(io::Error::last_os_error());
    }
    Ok(elevation.TokenIsElevated != 0)
}

pub fn run_helper(launch: LaunchArgs) -> io::Result<()> {
    if !elevated()? {
        return Err(refusal("the helper requires elevation"));
    }
    let parent = pipe_security::open_process(launch.parent, SYNCHRONIZE)?;
    let mut pipe = pipe_security::open(&launch.link)?;
    nonblocking(&pipe)?;
    pipe_security::checked_peer(&pipe, Peer::Server, &parent)?;
    exchange(
        &mut pipe,
        &launch.nonce,
        launch.parent,
        std::process::id(),
        Peer::Client,
    )?;
    drop(launch);
    serve(Wire::new(pipe), &parent)
}

fn serve(mut wire: Wire, parent: &OwnedHandle) -> io::Result<()> {
    let mut engine = Engine::new();
    let mut events = Vec::new();
    let mut stop_at = None;
    let mut discarded = 0usize;
    while process_alive(parent) {
        if stop_at.is_none() {
            let mut requests = wire.receive()?;
            requests.sort_by_key(|request| match request {
                Request::RevokeRun(_) => 0,
                Request::Stop => 1,
                Request::Interrupt(_) => 2,
                _ => 3,
            });
            for request in requests {
                if engine.request(request, &mut events)? {
                    stop_at = Some(Instant::now() + STOP_TIMEOUT);
                    break;
                }
            }
            if stop_at.is_none() {
                engine.poll(&mut events)?;
            }
            for event in events.drain(..) {
                // Leave capacity for action and interrupt results when the app stalls.
                if let Event::Output(bytes) = &event {
                    if wire.queued_bytes >= limits::LIVE_QUEUE_MAX / 2 {
                        discarded = discarded.saturating_add(bytes.len());
                        continue;
                    }
                }
                if wire.queued_bytes < limits::LIVE_QUEUE_MAX / 2 && discarded != 0 {
                    wire.queue(&Event::Output(
                        format!("\r\n[console link output discarded: {discarded} bytes]\r\n")
                            .into_bytes(),
                    ))?;
                    discarded = 0;
                }
                wire.queue(&event)?;
            }
        }
        wire.flush()?;
        if stop_at.is_some_and(|until| wire.queued_bytes == 0 || Instant::now() >= until) {
            return Ok(());
        }
        thread::sleep(POLL);
    }
    Ok(())
}

pub(crate) struct Session {
    requests: mpsc::SyncSender<Request>,
    interrupts: mpsc::SyncSender<ConsoleSignal>,
    revocations: mpsc::Sender<ExecId>,
    events: mpsc::Receiver<Event>,
    stopping: Arc<AtomicBool>,
    finished: Arc<AtomicBool>,
}

fn elevate_if_eligible<T>(
    token: io::Result<Facts>,
    launch: impl FnOnce() -> io::Result<T>,
) -> Result<io::Result<T>, &'static str> {
    match Eligibility::from(token) {
        Eligibility::Eligible => Ok(launch()),
        Eligibility::Standard => Err(NOT_ADMINISTRATOR),
        Eligibility::Unavailable => Err(TOKEN_UNAVAILABLE),
    }
}

impl Session {
    pub fn launch() -> Self {
        let (requests, pending) = mpsc::sync_channel(PIPE_QUEUE);
        let (interrupts, signals) = mpsc::sync_channel(INTERRUPT_QUEUE);
        let (revocations, revoking) = mpsc::channel();
        let (updates, events) = mpsc::sync_channel(EVENT_QUEUE);
        let stopping = Arc::new(AtomicBool::new(false));
        let worker_stop = Arc::clone(&stopping);
        let finished = Arc::new(AtomicBool::new(false));
        let worker_finished = Arc::clone(&finished);
        thread::spawn(move || {
            let unavailable = |reason: &str| {
                let _ = updates.try_send(Event::State(ConsoleState {
                    console_id: None,
                    epoch: 0,
                    running_action_id: None,
                    status: ConsoleStatus::Unavailable {
                        reason: reason.into(),
                    },
                    held_back: 0,
                }));
            };
            let result = elevate_if_eligible(Facts::read(), || {
                app_link(&worker_stop).and_then(|wire| {
                    updates
                        .try_send(Event::State(ConsoleState {
                            console_id: None,
                            epoch: 0,
                            running_action_id: None,
                            status: ConsoleStatus::Closed { exit_code: None },
                            held_back: 0,
                        }))
                        .map_err(io::Error::other)?;
                    pump(wire, pending, signals, revoking, &updates, &worker_stop)
                })
            });
            match result {
                Err(reason) => unavailable(reason),
                Ok(Err(error)) => {
                    unavailable(if error.raw_os_error() == Some(ERROR_CANCELLED as i32) {
                        "Console unavailable: the administrator prompt was declined"
                    } else {
                        "Console unavailable: helper link refused or closed"
                    });
                }
                Ok(Ok(())) => {}
            }
            worker_finished.store(true, Ordering::Release);
        });
        Self {
            requests,
            interrupts,
            revocations,
            events,
            stopping,
            finished,
        }
    }

    /// A session whose helper end is held by the test instead of an elevated process.
    #[cfg(all(test, debug_assertions))]
    pub(crate) fn fixture() -> (Self, HelperFixture) {
        let (requests, pending) = mpsc::sync_channel(PIPE_QUEUE);
        let (interrupts, signals) = mpsc::sync_channel(INTERRUPT_QUEUE);
        let (revocations, revoking) = mpsc::channel();
        let (updates, events) = mpsc::sync_channel(EVENT_QUEUE);
        let session = Self {
            requests,
            interrupts,
            revocations,
            events,
            stopping: Arc::default(),
            finished: Arc::default(),
        };
        (
            session,
            HelperFixture {
                requests: pending,
                interrupts: signals,
                revocations: revoking,
                events: updates,
            },
        )
    }

    pub fn request(&self, request: Request) -> bool {
        if self.stopping.load(Ordering::Acquire) {
            return false;
        }
        match request {
            Request::RevokeRun(id) => self.revocations.send(id).is_ok(),
            Request::Interrupt(signal) => {
                if self.interrupts.try_send(signal).is_ok() {
                    true
                } else {
                    self.stop();
                    false
                }
            }
            request => self.requests.try_send(request).is_ok(),
        }
    }

    pub fn next_event(&self) -> Option<Event> {
        self.events.try_recv().ok()
    }

    pub fn stop(&self) {
        self.stopping.store(true, Ordering::Release);
    }

    pub fn is_finished(&self) -> bool {
        self.finished.load(Ordering::Acquire)
    }
}

#[cfg(all(test, debug_assertions))]
pub(crate) struct HelperFixture {
    pub(crate) requests: mpsc::Receiver<Request>,
    pub(crate) interrupts: mpsc::Receiver<ConsoleSignal>,
    pub(crate) revocations: mpsc::Receiver<ExecId>,
    pub(crate) events: mpsc::SyncSender<Event>,
}

impl Drop for Session {
    fn drop(&mut self) {
        self.stop();
    }
}

fn stage_request(
    wire: &mut Wire,
    pending: &mpsc::Receiver<Request>,
    interrupts: &mpsc::Receiver<ConsoleSignal>,
    revocations: &mpsc::Receiver<ExecId>,
) -> io::Result<()> {
    if !wire.output.iter().any(|frame| frame.priority) {
        if let Ok(id) = revocations.try_recv() {
            return wire.queue_priority(&Request::RevokeRun(id));
        }
        if let Ok(signal) = interrupts.try_recv() {
            return wire.queue_priority(&Request::Interrupt(signal));
        }
    }
    if wire.output.is_empty() {
        if let Ok(request) = pending.try_recv() {
            wire.queue(&request)?;
        }
    }
    Ok(())
}

fn pump(
    mut wire: Wire,
    pending: mpsc::Receiver<Request>,
    interrupts: mpsc::Receiver<ConsoleSignal>,
    revocations: mpsc::Receiver<ExecId>,
    updates: &mpsc::SyncSender<Event>,
    stopping: &AtomicBool,
) -> io::Result<()> {
    let mut stop_at = None;
    let mut stop_queued = false;
    loop {
        if stop_at.is_none() && stopping.load(Ordering::Acquire) {
            stop_at = Some(Instant::now() + STOP_TIMEOUT);
        }
        if stop_at.is_none() {
            stage_request(&mut wire, &pending, &interrupts, &revocations)?;
        } else if !stop_queued && !wire.output.iter().any(|frame| frame.priority) {
            if let Ok(id) = revocations.try_recv() {
                wire.discard_unsent();
                wire.queue_priority(&Request::RevokeRun(id))?;
            } else {
                wire.queue_stop()?;
                stop_queued = true;
            }
        }
        wire.flush()?;
        for event in wire.receive()? {
            let teardown = matches!(event, Event::Stopped { .. });
            match updates.try_send(event) {
                Ok(()) => {}
                Err(mpsc::TrySendError::Disconnected(_)) if stop_at.is_some() => {}
                Err(_) => return Err(io::Error::other("helper event queue is unavailable")),
            }
            if teardown && stop_at.is_some() {
                return Ok(());
            }
        }
        if stop_at.is_some_and(|until| Instant::now() >= until) {
            return Err(timed_out());
        }
        thread::sleep(POLL);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::process::{Command, Stdio};
    use support_wire::{
        console::ConsoleInput,
        ids::{ActionId, ExecId},
        session::Signal,
    };

    #[test]
    fn interrupt_is_admitted_while_the_one_slot_input_queue_is_full() {
        let (requests, pending) = mpsc::sync_channel(1);
        let (interrupts, signals) = mpsc::sync_channel(1);
        let (revocations, revoking) = mpsc::channel();
        let (_, events) = mpsc::sync_channel(1);
        let session = Session {
            requests,
            interrupts,
            revocations,
            events,
            stopping: Arc::new(AtomicBool::new(false)),
            finished: Arc::new(AtomicBool::new(false)),
        };
        let input = || {
            Request::Input(ConsoleInput {
                epoch: 0,
                offset: 0,
                data: "Get-Date\r".into(),
            })
        };
        let interrupt = || {
            Request::Interrupt(ConsoleSignal {
                exec_id: ExecId([1; 16]),
                epoch: 0,
                target_action_id: ActionId([2; 16]),
                signal: Signal::Interrupt,
            })
        };
        assert!(session.request(input()));
        assert!(!session.request(input()));
        assert!(
            session.request(interrupt()),
            "full input queue refused the interrupt"
        );
        let (sender, receiver) = pair();
        let mut sender = Wire::new(sender);
        let mut receiver = Wire::new(receiver);
        stage_request(&mut sender, &pending, &signals, &revoking).unwrap();
        assert!(
            !session.request(input()),
            "input was dequeued before the interrupt"
        );
        sender.flush().unwrap();
        assert!(matches!(
            receiver.receive::<Request>().unwrap().as_slice(),
            [Request::Interrupt(_)]
        ));

        // A signal can also pass an input frame staged for the pipe.
        stage_request(&mut sender, &pending, &signals, &revoking).unwrap();
        assert!(session.request(interrupt()));
        stage_request(&mut sender, &pending, &signals, &revoking).unwrap();
        sender.flush().unwrap();
        assert!(matches!(
            receiver.receive::<Request>().unwrap().as_slice(),
            [Request::Interrupt(_)]
        ));
        assert!(session.request(interrupt()));
        assert!(!session.request(interrupt()));
        assert!(session.stopping.load(Ordering::Acquire));
        sender.queue_stop().unwrap();
        sender.flush().unwrap();
        assert!(matches!(
            receiver.receive::<Request>().unwrap().as_slice(),
            [Request::Stop]
        ));
    }

    #[test]
    fn a_frame_longer_than_the_pipe_buffer_crosses_the_link() {
        // A 100-line paste is one input frame of about 12 KiB, over the 8 KiB pipe buffer.
        let (sender, receiver) = pair();
        let mut sender = Wire::new(sender);
        let mut receiver = Wire::new(receiver);
        let data = "x".repeat(12 * 1024);
        for _ in 0..2 {
            sender
                .queue(&Request::Input(ConsoleInput {
                    epoch: 0,
                    offset: 0,
                    data: data.as_str().into(),
                }))
                .unwrap();
        }
        let until = Instant::now() + Duration::from_secs(5);
        let mut frames = Vec::new();
        while frames.len() < 2 && Instant::now() < until {
            sender.flush().unwrap();
            frames.extend(receiver.receive::<Request>().unwrap());
            thread::sleep(POLL);
        }
        assert!(
            matches!(frames.as_slice(), [Request::Input(first), Request::Input(_)] if first.data.as_str() == data),
            "{} of two 12 KiB frames crossed the link; {} bytes still queued",
            frames.len(),
            sender.queued_bytes
        );
    }

    fn name() -> String {
        format!("{LINK_PREFIX}{}", hex(&rand::random::<[u8; 16]>()))
    }

    fn pair() -> (File, File) {
        let name = name();
        // Only the test substitutes Everyone, so it can exercise the link unelevated.
        let server = server(&name, "WD").unwrap();
        let client = pipe_security::open(&name).unwrap();
        nonblocking(&client).unwrap();
        assert!(connected(&server).unwrap());
        (server, client)
    }

    #[test]
    fn helper_link_checks_both_peer_pids_and_images() {
        let (server, client) = pair();
        let this = pipe_security::open_process(std::process::id(), 0).unwrap();
        for (pipe, side) in [(&client, Peer::Server), (&server, Peer::Client)] {
            pipe_security::checked_peer(pipe, side, &this).unwrap();
        }
        let cmd = crate::runner::powershell_path().unwrap();
        let mut child = Command::new(cmd)
            .args([
                "-NoProfile",
                "-NonInteractive",
                "-Command",
                "Start-Sleep -Seconds 15",
            ])
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .unwrap();
        let different = pipe_security::open_process(child.id(), 0).unwrap();
        let rejection = [
            pipe_security::checked_peer(&client, Peer::Server, &different),
            pipe_security::checked_peer(&server, Peer::Client, &different),
        ];
        let _ = child.kill();
        child.wait().unwrap();
        assert!(rejection.iter().all(Result::is_err));
    }

    #[test]
    fn helper_pipe_has_one_local_instance_and_admits_only_elevated_admins() {
        let name = name();
        let _first = server(&name, "BA").unwrap();
        assert!(server(&name, "BA").is_err());
        let client = pipe_security::open(&name);
        if elevated().unwrap() {
            assert!(client.is_ok());
        } else {
            assert_eq!(client.unwrap_err().kind(), io::ErrorKind::PermissionDenied);
            eprintln!("elevated ACL admission skipped: the test token is unelevated");
        }
    }

    #[test]
    fn helper_link_detects_lost_endpoints_without_waiting_for_input() {
        let (app, mut helper) = pair();
        assert_eq!(read_available(&mut helper, &mut [0; 1]).unwrap(), 0);
        drop(app);
        assert!(read_available(&mut helper, &mut [0; 1]).is_err());
    }

    #[test]
    fn helper_link_refuses_the_right_pid_with_the_wrong_image() {
        let name = name();
        let app = Descriptor::new("D:P(A;;GA;;;WD)")
            .unwrap()
            .pipe(&name, true, PIPE_TYPE_BYTE | PIPE_NOWAIT, 1)
            .unwrap();
        let short = name.strip_prefix(r"\\.\pipe\").unwrap();
        let script = format!(
            "$p = [IO.Pipes.NamedPipeClientStream]::new('.', '{short}', [IO.Pipes.PipeDirection]::InOut); $p.Connect(5000); Start-Sleep -Seconds 15"
        );
        let mut child = Command::new(crate::runner::powershell_path().unwrap())
            .args(["-NoProfile", "-NonInteractive", "-Command", &script])
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .unwrap();
        let proof = (|| -> io::Result<_> {
            let until = Instant::now() + AUTH_TIMEOUT;
            while !connected(&app)? {
                if Instant::now() >= until {
                    return Err(timed_out());
                }
                thread::sleep(POLL);
            }
            let process = pipe_security::open_process(child.id(), 0)?;
            Ok((
                pipe_security::peer_pid(&app, Peer::Client)?,
                pipe_security::checked_peer(&app, Peer::Client, &process),
            ))
        })();
        let _ = child.kill();
        child.wait().unwrap();
        let (peer, result) = proof.unwrap();
        assert_eq!(peer, child.id());
        assert_eq!(result.unwrap_err().kind(), io::ErrorKind::PermissionDenied);
    }

    fn authenticate_pair(helper_nonce: [u8; 32]) -> (io::Result<()>, io::Result<()>) {
        let (mut app, mut helper) = pair();
        let client =
            thread::spawn(move || exchange(&mut helper, &helper_nonce, 41, 73, Peer::Client));
        let result = exchange(&mut app, &[7; 32], 41, 73, Peer::Server);
        drop(app);
        (result, client.join().unwrap())
    }

    #[test]
    fn helper_link_requires_the_nonce_before_any_frame() {
        let (app, helper) = authenticate_pair([7; 32]);
        app.unwrap();
        helper.unwrap();
        let (app, helper) = authenticate_pair([8; 32]);
        assert_eq!(app.unwrap_err().kind(), io::ErrorKind::PermissionDenied);
        assert!(helper.is_err());
    }

    /// Exchanges frames with a served helper until `done` holds, keeping every event.
    fn drive_until(wire: &mut Wire, events: &mut Vec<Event>, done: impl Fn(&[Event]) -> bool) {
        let until = Instant::now() + Duration::from_secs(30);
        while !done(events) {
            assert!(Instant::now() < until, "the helper stalled: {events:?}");
            wire.flush().unwrap();
            events.extend(wire.receive::<Event>().unwrap());
            thread::sleep(POLL);
        }
    }

    fn finished(events: &[Event], id: support_wire::ids::ActionId) -> Option<Option<&str>> {
        events.iter().find_map(|event| match event {
            Event::LineFinished { action_id, failure } if *action_id == id => {
                Some(failure.as_deref())
            }
            _ => None,
        })
    }

    fn output(events: &[Event]) -> String {
        let bytes = events
            .iter()
            .filter_map(|event| match event {
                Event::Output(bytes) => Some(bytes.as_slice()),
                _ => None,
            })
            .flatten()
            .copied()
            .collect::<Vec<_>>();
        String::from_utf8_lossy(&bytes).into_owned()
    }

    fn enter_test_input(wire: &mut Wire, events: &mut Vec<Event>, offset: &mut u64, data: &str) {
        wire.queue(&Request::Input(ConsoleInput {
            epoch: 0,
            offset: *offset,
            data: data.into(),
        }))
        .unwrap();
        *offset += data.len() as u64;
        drive_until(wire, events, |events| {
            events
                .iter()
                .any(|event| matches!(event, Event::Written(written) if written.offset == *offset))
        });
    }

    #[test]
    #[ignore = "needs an elevated test process, since the run pipe admits only administrators"]
    fn elevated_helper_runs_a_script_block_through_its_run_pipe() {
        use crate::console::{fixture_block, RunPermit};
        use support_wire::exec::ExecState;

        assert!(elevated().unwrap(), "this test must run elevated");
        let name = name();
        let app = server(&name, "BA").unwrap();
        let helper = pipe_security::open(&name).unwrap();
        nonblocking(&helper).unwrap();
        assert!(connected(&app).unwrap());
        let pid = std::process::id();
        let served = thread::spawn(move || -> io::Result<()> {
            let parent = pipe_security::open_process(pid, SYNCHRONIZE)?;
            serve(Wire::new(helper), &parent)
        });
        let mut wire = Wire::new(app);
        let mut events = Vec::new();
        let open = ExecId([1; 16]);
        wire.queue(&Request::Open(
            open,
            crate::support_client::Deadline(u64::MAX),
        ))
        .unwrap();
        drive_until(&mut wire, &mut events, |events| {
            events.iter().any(|event| {
                matches!(event, Event::Reply { exec_id, state: ExecState::Done } if *exec_id == open)
            })
        });

        // Runs name the console the engine made at this open, as an issuer reads it.
        let console = events
            .iter()
            .rev()
            .find_map(|event| match event {
                Event::State(state) => state.console_id,
                _ => None,
            })
            .expect("the opened console reports its id");
        let run = |exec: u8, body: &str| {
            let mut block = fixture_block(exec, 0, 1, body);
            block.authorization.console.id = console;
            block.params.insert("Name".into(), "world".into());
            let permit = RunPermit::new(&block.authorization).unwrap();
            (Request::Run(block, permit.id()), permit)
        };
        let good = ActionId([2; 16]);
        // A block over the run pipe's 8 KiB buffer still reaches `__dt_run` whole.
        let body = format!(
            "param($Name)\n# {}\n$t13kept = \"kept $Name\"\nWrite-Output \"script says $Name\"",
            "x".repeat(12 * 1024)
        );
        let mut offset = 0;
        enter_test_input(
            &mut wire,
            &mut events,
            &mut offset,
            "Write-Output ('edit' + '-fixture'); # ",
        );
        let (request, _permit) = run(2, &body);
        let edit_events = events.len();
        wire.queue(&request).unwrap();
        let stayed_idle = Instant::now() + Duration::from_millis(900);
        drive_until(&mut wire, &mut events, |_| Instant::now() >= stayed_idle);
        assert!(
            !events[edit_events..].iter().any(|event| matches!(
                event,
                Event::LineStarted { .. } | Event::ScriptStarted { .. }
            )),
            "a pending edit must not be submitted or acknowledge a script: {}",
            output(&events[edit_events..])
        );
        enter_test_input(&mut wire, &mut events, &mut offset, "\r");
        drive_until(&mut wire, &mut events, |events| {
            finished(events, good).is_some()
                || events.iter().any(|event| {
                    matches!(event, Event::Reply { exec_id, .. } if *exec_id == ExecId([2; 16]))
                })
        });
        assert_eq!(
            finished(&events, good),
            Some(None),
            "the script did not finish as done: {}",
            output(&events)
        );
        assert!(events.iter().any(|event| matches!(event,
            Event::ScriptStarted { exec_id } if *exec_id == ExecId([2; 16]))));
        assert!(
            output(&events).contains("edit-fixture"),
            "the operator's edit should run on Enter"
        );
        assert!(
            output(&events).contains("script says world"),
            "{}",
            output(&events)
        );

        // The block ran in the console's global scope, so the next typed command sees it.
        enter_test_input(
            &mut wire,
            &mut events,
            &mut offset,
            "Write-Output \"again $t13kept\"\r",
        );
        drive_until(&mut wire, &mut events, |events| {
            output(events).contains("again kept world")
        });

        let failing = ActionId([3; 16]);
        enter_test_input(&mut wire, &mut events, &mut offset, "if ($true) {\r");
        drive_until(&mut wire, &mut events, |events| {
            output(events).contains(">> ")
        });
        let (request, _permit) = run(3, "cmd /c exit 4");
        let continuation_events = events.len();
        wire.queue(&request).unwrap();
        let stayed_idle = Instant::now() + Duration::from_millis(900);
        drive_until(&mut wire, &mut events, |_| Instant::now() >= stayed_idle);
        let continued = &events[continuation_events..];
        assert!(
            !continued.iter().any(|event| matches!(
                event,
                Event::LineStarted { .. } | Event::ScriptStarted { .. }
            )) && !output(continued).contains("__dt_run"),
            "a continuation prompt must leave the queued script untouched: {}",
            output(continued)
        );
        enter_test_input(&mut wire, &mut events, &mut offset, "}\r");
        drive_until(&mut wire, &mut events, |events| {
            finished(events, failing).is_some()
        });
        assert_eq!(
            finished(&events, failing),
            Some(Some("PowerShell command exited with code 4"))
        );

        wire.queue(&Request::Stop).unwrap();
        drive_until(&mut wire, &mut events, |events| {
            events
                .iter()
                .any(|event| matches!(event, Event::Stopped { .. }))
        });
        assert!(events.iter().any(|event| matches!(
            event,
            Event::Stopped {
                active_processes: 0
            }
        )));
        served.join().unwrap().unwrap();
    }

    #[test]
    fn authenticated_helper_runs_a_console_and_reports_zero_on_stop() {
        use support_wire::exec::ExecState;
        use support_wire::ids::ExecId;

        let (mut app, mut helper) = pair();
        let pid = std::process::id();
        let helper = thread::spawn(move || -> io::Result<()> {
            let parent = pipe_security::open_process(pid, SYNCHRONIZE)?;
            pipe_security::checked_peer(&helper, Peer::Server, &parent)?;
            exchange(&mut helper, &[7; 32], pid, pid, Peer::Client)?;
            serve(Wire::new(helper), &parent)
        });
        let run = (|| -> io::Result<()> {
            let process = pipe_security::open_process(pid, 0)?;
            pipe_security::checked_peer(&app, Peer::Client, &process)?;
            exchange(&mut app, &[7; 32], pid, pid, Peer::Server)?;
            let mut wire = Wire::new(app);
            let id = ExecId([1; 16]);
            wire.queue(&Request::Open(
                id,
                crate::support_client::Deadline(u64::MAX),
            ))?;
            let mut opened = false;
            let until = Instant::now() + Duration::from_secs(15);
            while Instant::now() < until {
                wire.flush()?;
                for event in wire.receive::<Event>()? {
                    match event {
                        Event::Reply {
                            exec_id,
                            state: ExecState::Done,
                        } if exec_id == id => {
                            opened = true;
                            wire.queue(&Request::Stop)?;
                        }
                        Event::Reply { exec_id, state } if exec_id == id => {
                            return Err(io::Error::other(format!(
                                "console open returned {state:?}"
                            )));
                        }
                        Event::Stopped {
                            active_processes: 0,
                        } if opened => return Ok(()),
                        Event::Stopped { active_processes } => {
                            return Err(io::Error::other(format!(
                                "unexpected stop count {active_processes}"
                            )));
                        }
                        _ => {}
                    }
                }
                thread::sleep(POLL);
            }
            Err(timed_out())
        })();
        let served = helper.join().unwrap();
        run.unwrap();
        served.unwrap();
    }

    #[test]
    fn regression_token_inspection_failure_never_launches_the_helper() {
        let calls = std::cell::Cell::new(0);
        let result =
            elevate_if_eligible(Err(io::Error::other("fixture token read failed")), || {
                calls.set(calls.get() + 1);
                Ok(())
            });
        assert_eq!(
            calls.get(),
            0,
            "token inspection failure must not launch the helper"
        );
        assert_eq!(
            result.unwrap_err(),
            "Console unavailable: Windows token inspection failed"
        );
    }
    #[test]
    fn regression_unknown_elevation_type_never_launches_the_helper() {
        let calls = std::cell::Cell::new(0);
        let token = super::super::token::Kind::from_raw(42).map(|kind| Facts {
            kind,
            administrator: true,
            linked: false,
        });
        let result = elevate_if_eligible(token, || {
            calls.set(calls.get() + 1);
            Ok(())
        });
        assert_eq!(
            calls.get(),
            0,
            "an unsupported elevation type must never launch the helper"
        );
        assert_eq!(
            result.unwrap_err(),
            "Console unavailable: Windows token inspection failed"
        );
    }
}
