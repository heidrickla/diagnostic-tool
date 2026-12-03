//! A same-user command channel for the elevated recovery copy.
use std::fs::{File, OpenOptions};
use std::io::{Read, Write};
use std::os::windows::fs::OpenOptionsExt;
use std::os::windows::io::AsRawHandle;
use std::path::Path;
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Condvar, Mutex};
use std::time::{Duration, Instant};

use diagnostics::pipe_security::{self, Descriptor, Peer, CLIENT_ACCESS};
use serde::Deserialize;
use serde_json::{json, Value};
use support_wire::recovery::RecoveryCommand;
use support_wire::text::Filtered;
use windows_sys::Win32::Foundation::{
    CloseHandle, GetLastError, LocalFree, ERROR_PIPE_BUSY, ERROR_PIPE_CONNECTED, HANDLE, HWND,
    LPARAM,
};
use windows_sys::Win32::Security::Authorization::ConvertSidToStringSidW;
use windows_sys::Win32::Security::{
    GetTokenInformation, RevertToSelf, TokenElevation, TokenSessionId, TokenUser, TOKEN_ELEVATION,
    TOKEN_QUERY, TOKEN_USER,
};
use windows_sys::Win32::Storage::FileSystem::{
    DELETE, FILE_FLAG_BACKUP_SEMANTICS, FILE_FLAG_DELETE_ON_CLOSE, FILE_SHARE_READ,
    FILE_SHARE_WRITE, FILE_WRITE_DATA,
};
use windows_sys::Win32::System::Pipes::{
    ConnectNamedPipe, GetNamedPipeClientSessionId, ImpersonateNamedPipeClient, PeekNamedPipe,
    SetNamedPipeHandleState, WaitNamedPipeW, PIPE_NOWAIT, PIPE_TYPE_MESSAGE,
    PIPE_UNLIMITED_INSTANCES,
};
use windows_sys::Win32::System::Threading::{
    GetCurrentProcess, GetCurrentThread, OpenProcessToken, OpenThreadToken,
};
use windows_sys::Win32::UI::WindowsAndMessaging::{PostMessageW, WM_APP};

pub const DISPATCH: u32 = WM_APP + 71;
const MAX_REQUEST: usize = 4096;
const MAX_REPLY: usize = 1024 * 1024;
const CLIENT_RIGHTS: &str = "0x0012019B";
static PROBE: AtomicU64 = AtomicU64::new(1);
static HANDLERS: AtomicUsize = AtomicUsize::new(0);
static WATCHERS: AtomicUsize = AtomicUsize::new(0);
const MAX_HANDLERS: usize = 16;
const MAX_WATCHERS: usize = 4;
enum ReplyState {
    Pending,
    Running,
    Done(Value),
}

#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Request {
    pub v: u32,
    pub id: Value,
    pub verb: String,
    #[serde(default)]
    pub window: Option<u64>,
    #[serde(default)]
    pub to: Option<String>,
    #[serde(skip)]
    pub folder_proof: Option<diagnostics::recovery::dest::FolderProof>,
    #[serde(skip)]
    pub effective_folder: Option<String>,
}

fn refusal(id: Value, code: &str, words: impl Into<String>) -> Value {
    json!({"v":1,"id":id,"result":"refused","code":code,"words":words.into()})
}

pub(crate) fn parse(line: &[u8]) -> Result<Request, Value> {
    if line.len() > MAX_REQUEST {
        return Err(refusal(
            Value::Null,
            "too_large",
            "The command is longer than 4 KiB.",
        ));
    }
    let mut request: Request = serde_json::from_slice(line).map_err(|_| {
        refusal(
            Value::Null,
            "invalid_request",
            "The command is not a JSON request.",
        )
    })?;
    let invalid_id = request.id.is_null() || request.id.is_array() || request.id.is_object();
    if invalid_id {
        request.id = Value::Null;
    } else if let Some(id) = request.id.as_str() {
        request.id = json!(Filtered::new(id));
    }
    if request.v != 1 {
        return Err(refusal(
            request.id,
            "version",
            "This command version is not supported.",
        ));
    }
    if invalid_id {
        return Err(refusal(
            request.id,
            "invalid_id",
            "The command needs a scalar request id.",
        ));
    }
    if RecoveryCommand::parse(&request.verb).is_none() {
        return Err(refusal(
            request.id,
            "unknown_verb",
            "The recovery window does not know that command.",
        ));
    }
    if request.to.is_some() && request.verb != "start" {
        return Err(refusal(
            request.id,
            "invalid_destination",
            "Only Start takes --to FOLDER.",
        ));
    }
    if request.to.as_deref().is_some_and(str::is_empty) {
        return Err(refusal(
            request.id,
            "invalid_destination",
            "Choose a destination folder.",
        ));
    }
    if request
        .to
        .as_ref()
        .is_some_and(|p| !Path::new(p).is_absolute())
    {
        return Err(refusal(
            request.id,
            "invalid_destination",
            "The destination folder must be absolute.",
        ));
    }
    Ok(request)
}

fn sddl(sid: &str) -> String {
    format!("D:P(A;;GA;;;SY)(A;;GA;;;BA)(A;;{CLIENT_RIGHTS};;;{sid})S:(ML;;NW;;;ME)")
}

struct OwnedHandle(HANDLE);
impl Drop for OwnedHandle {
    fn drop(&mut self) {
        unsafe {
            CloseHandle(self.0);
        }
    }
}

fn token_info<T: Copy>(token: HANDLE, class: i32) -> Result<T, String> {
    let mut result = std::mem::MaybeUninit::<T>::uninit();
    let mut needed = 0;
    if unsafe {
        GetTokenInformation(
            token,
            class,
            result.as_mut_ptr().cast(),
            std::mem::size_of::<T>() as u32,
            &mut needed,
        )
    } == 0
    {
        return Err(format!(
            "Token information could not be read ({}).",
            unsafe { GetLastError() }
        ));
    }
    Ok(unsafe { result.assume_init() })
}

fn sid_of(token: HANDLE) -> Result<String, String> {
    let mut needed = 0u32;
    unsafe {
        GetTokenInformation(token, TokenUser, std::ptr::null_mut(), 0, &mut needed);
    }
    if needed == 0 {
        return Err("The user SID could not be read.".into());
    }
    let mut buffer = vec![0usize; (needed as usize).div_ceil(std::mem::size_of::<usize>())];
    if unsafe {
        GetTokenInformation(
            token,
            TokenUser,
            buffer.as_mut_ptr().cast(),
            needed,
            &mut needed,
        )
    } == 0
    {
        return Err("The user SID could not be read.".into());
    }
    let user = unsafe { &*(buffer.as_ptr().cast::<TOKEN_USER>()) };
    let mut text = std::ptr::null_mut();
    if unsafe { ConvertSidToStringSidW(user.User.Sid, &mut text) } == 0 {
        return Err("The user SID could not be converted.".into());
    }
    let len = unsafe { (0..256).find(|i| *text.add(*i) == 0).unwrap_or(256) };
    let sid = String::from_utf16_lossy(unsafe { std::slice::from_raw_parts(text, len) });
    unsafe {
        LocalFree(text.cast());
    }
    Ok(sid)
}

fn process_token() -> Result<OwnedHandle, String> {
    let mut token = std::ptr::null_mut();
    if unsafe { OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut token) } == 0 {
        return Err("The recovery copy's token could not be read.".into());
    }
    Ok(OwnedHandle(token))
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct Identity {
    sid: String,
    session: u32,
}

fn identity_of(token: HANDLE) -> Result<(Identity, String), String> {
    let sid = sid_of(token)?;
    let session: u32 = token_info(token, TokenSessionId)?;
    let name = format!(r"\\.\pipe\DiagnosticTool.Recovery.{sid}.{session:08X}");
    Ok((Identity { sid, session }, name))
}

fn current_identity() -> Result<(Identity, String), String> {
    diagnostics::live::reading("the recovery command identity");
    identity_of(process_token()?.0)
}

fn client_identity(pipe: HANDLE) -> Result<Identity, String> {
    let mut session = 0u32;
    if unsafe { GetNamedPipeClientSessionId(pipe, &mut session) } == 0 {
        return Err("The client's session could not be read.".into());
    }
    let mut token = std::ptr::null_mut();
    if unsafe { OpenThreadToken(GetCurrentThread(), TOKEN_QUERY, 1, &mut token) } == 0 {
        return Err("The client's identity could not be read.".into());
    }
    let token = OwnedHandle(token);
    Ok(Identity {
        sid: sid_of(token.0)?,
        session,
    })
}

fn same_identity(server: &Identity, client: &Identity) -> bool {
    server == client
}

struct Impersonation(bool);
impl Impersonation {
    fn revert(mut self) -> bool {
        if unsafe { RevertToSelf() } == 0 {
            return false;
        }
        self.0 = false;
        true
    }
}
impl Drop for Impersonation {
    fn drop(&mut self) {
        if self.0 {
            unsafe {
                RevertToSelf();
            }
        }
    }
}

fn check_to(folder: &str) -> Result<(File, diagnostics::recovery::dest::FolderProof), String> {
    diagnostics::live::reading("the command destination folder");
    let path = Path::new(folder);
    if !path.is_absolute() || !path.is_dir() || is_reparse(path).unwrap_or(true) {
        return Err("The destination folder is not available to this command.".into());
    }
    let held = OpenOptions::new()
        .read(true)
        .share_mode(FILE_SHARE_READ | FILE_SHARE_WRITE)
        .custom_flags(FILE_FLAG_BACKUP_SEMANTICS)
        .open(path)
        .map_err(|_| "The destination folder is not available to this command.".to_string())?;
    let proof = diagnostics::recovery::dest::folder_proof(&held)
        .map_err(|_| "The destination folder is not available to this command.".to_string())?;
    for entry in std::fs::read_dir(path)
        .map_err(|_| "The destination folder cannot be listed.".to_string())?
    {
        let entry = entry.map_err(|_| "The destination folder cannot be listed.".to_string())?;
        if entry
            .path()
            .extension()
            .and_then(|e| e.to_str())
            .is_some_and(|e| e.eq_ignore_ascii_case("map") || e.eq_ignore_ascii_case("img"))
            && is_reparse(&entry.path()).unwrap_or(true)
        {
            return Err("The destination contains a linked image or map.".into());
        }
    }
    let name = format!(
        ".diagnostic-tool-command-{}-{}",
        std::process::id(),
        PROBE.fetch_add(1, Ordering::Relaxed)
    );
    let probe = path.join(name);
    let file = OpenOptions::new()
        .write(true)
        .create_new(true)
        .access_mode(FILE_WRITE_DATA | DELETE)
        .custom_flags(FILE_FLAG_DELETE_ON_CLOSE)
        .open(&probe)
        .map_err(|_| "This command cannot create a file in that destination folder.".to_string())?;
    drop(file);
    if probe.exists() {
        return Err("The destination check file could not be removed.".into());
    }
    Ok((held, proof))
}

fn is_reparse(path: &Path) -> std::io::Result<bool> {
    use std::os::windows::fs::MetadataExt;
    Ok(std::fs::symlink_metadata(path)?.file_attributes() & 0x400 != 0)
}

enum Operation {
    Status,
    Folder(Request),
    Command(Request),
}
struct Pending {
    operation: Operation,
    state: Arc<(Mutex<ReplyState>, Condvar)>,
}

fn on_window_thread(hwnd: HWND, operation: Operation) -> Value {
    let id = match &operation {
        Operation::Command(request) | Operation::Folder(request) => request.id.clone(),
        Operation::Status => Value::Null,
    };
    let state = Arc::new((Mutex::new(ReplyState::Pending), Condvar::new()));
    let pending = Box::new(Pending {
        operation,
        state: state.clone(),
    });
    let pointer = Box::into_raw(pending);
    if unsafe { PostMessageW(hwnd, DISPATCH, 0, pointer as LPARAM) } == 0 {
        unsafe {
            drop(Box::from_raw(pointer));
        }
        return refusal(
            id,
            "dispatch",
            "The recovery window could not take the command.",
        );
    }
    let (lock, wake) = &*state;
    let guard = lock.lock().unwrap();
    let (mut guard, _) = wake
        .wait_timeout_while(guard, Duration::from_secs(10), |state| {
            !matches!(state, ReplyState::Done(_))
        })
        .unwrap();
    timeout_reply(id, &mut guard)
}

fn timeout_reply(id: Value, state: &mut ReplyState) -> Value {
    match state {
        ReplyState::Pending => {
            let reply = refusal(id, "timeout", "The recovery window did not answer in time.");
            *state = ReplyState::Done(reply.clone());
            reply
        }
        ReplyState::Running => {
            json!({"v":1,"id":id,"result":"unknown","code":"timeout","words":"The command may have run. Read status before retrying."})
        }
        ReplyState::Done(reply) => reply.clone(),
    }
}

pub fn dispatch(pointer: LPARAM) {
    let pending = unsafe { Box::from_raw(pointer as *mut Pending) };
    {
        let mut state = pending.state.0.lock().unwrap();
        if !matches!(*state, ReplyState::Pending) {
            return;
        }
        *state = ReplyState::Running;
    }
    let result = match pending.operation {
        Operation::Status => crate::toolwin::channel_status(),
        Operation::Folder(ref request) => crate::toolwin::channel_folder(request),
        Operation::Command(ref request) => match crate::toolwin::channel_command(request) {
            Ok(mut result) => {
                result["v"] = json!(1);
                result["id"] = request.id.clone();
                result
            }
            Err(words) => {
                let code = if words == "That window is busy." {
                    "busy"
                } else {
                    "window_refused"
                };
                refusal(request.id.clone(), code, words)
            }
        },
    };
    *pending.state.0.lock().unwrap() = ReplyState::Done(result);
    pending.state.1.notify_one();
}

fn read_line(file: &mut File, max: usize) -> std::io::Result<Option<Vec<u8>>> {
    let mut line = Vec::new();
    let mut byte = [0u8; 1];
    while line.len() <= max {
        if file.read(&mut byte)? == 0 {
            return Ok(None);
        }
        if byte[0] == b'\n' {
            return Ok(Some(line));
        }
        line.push(byte[0]);
    }
    Ok(Some(line))
}

fn read_first_line(file: &mut File) -> std::io::Result<Option<Vec<u8>>> {
    read_first_line_until(file, Instant::now() + Duration::from_secs(5))
}

fn read_first_line_until(file: &mut File, until: Instant) -> std::io::Result<Option<Vec<u8>>> {
    let pipe = file.as_raw_handle() as HANDLE;
    let mut line = Vec::new();
    loop {
        if Instant::now() >= until {
            return Err(std::io::Error::new(
                std::io::ErrorKind::TimedOut,
                "request deadline",
            ));
        }
        let mut available = 0u32;
        if unsafe {
            PeekNamedPipe(
                pipe,
                std::ptr::null_mut(),
                0,
                std::ptr::null_mut(),
                &mut available,
                std::ptr::null_mut(),
            )
        } == 0
        {
            return Ok(None);
        }
        if available == 0 {
            std::thread::sleep(Duration::from_millis(20));
            continue;
        }
        let mut byte = [0u8; 1];
        if file.read(&mut byte)? == 0 {
            return Ok(None);
        }
        if byte[0] == b'\n' {
            return Ok(Some(line));
        }
        line.push(byte[0]);
        if line.len() > MAX_REQUEST {
            return Ok(Some(line));
        }
    }
}

fn send(file: &mut File, value: &Value) -> std::io::Result<()> {
    let mut line = serde_json::to_vec(value)?;
    line.push(b'\n');
    file.write_all(&line)
}

fn send_watch(file: &mut File, value: &Value) -> std::io::Result<()> {
    let mut line = serde_json::to_vec(value)?;
    line.push(b'\n');
    if line.len() > 8192 {
        return Err(std::io::Error::other("watch line exceeds pipe buffer"));
    }
    match file.write(&line) {
        Ok(n) if n == line.len() => Ok(()),
        Ok(_) => Err(std::io::Error::other("watch line was not sent")),
        Err(error) => Err(error),
    }
}

fn trimmed_watch_event(event: &Value) -> Value {
    let mut trimmed = event.clone();
    if let Some(windows) = trimmed["status"]["windows"].as_array_mut() {
        for window in windows {
            window
                .as_object_mut()
                .map(|window| window.remove("recent_commands"));
        }
    }
    trimmed
}

fn watch_pipe_alive(file: &File) -> bool {
    unsafe {
        PeekNamedPipe(
            file.as_raw_handle() as HANDLE,
            std::ptr::null_mut(),
            0,
            std::ptr::null_mut(),
            std::ptr::null_mut(),
            std::ptr::null_mut(),
        ) != 0
    }
}

fn send_watch_event(file: &mut File, event: &Value) -> std::io::Result<()> {
    match send_watch(file, event) {
        Ok(()) => Ok(()),
        Err(error) if watch_pipe_alive(file) => {
            let trimmed = trimmed_watch_event(event);
            if trimmed == *event {
                Err(error)
            } else {
                send_watch(file, &trimmed)
            }
        }
        Err(error) => Err(error),
    }
}

fn end_watch_overflow(file: &mut File, id: Value) {
    let reply = refusal(id, "overflow", "The watch stream overflowed.");
    let until = Instant::now() + Duration::from_secs(2);
    while Instant::now() < until && watch_pipe_alive(file) {
        if send_watch(file, &reply).is_ok() {
            break;
        }
        std::thread::sleep(Duration::from_millis(50));
    }
}

fn handle_client(mut file: File, server: Identity, hwnd: usize) {
    diagnostics::live::reading("the recovery command pipe");
    let line = match read_first_line(&mut file) {
        Ok(Some(line)) => line,
        _ => return,
    };
    let pipe = file.as_raw_handle() as HANDLE;
    if unsafe { ImpersonateNamedPipeClient(pipe) } == 0 {
        let _ = send(
            &mut file,
            &refusal(
                Value::Null,
                "impersonation",
                "The command's identity could not be checked.",
            ),
        );
        return;
    }
    let guard = Impersonation(true);
    let identity = client_identity(pipe);
    let request = if identity
        .as_ref()
        .is_ok_and(|client| same_identity(&server, client))
    {
        parse(&line)
    } else {
        Err(refusal(
            Value::Null,
            "identity",
            "This command is not from this user and session.",
        ))
    };
    let mut held_folder = None;
    let request = request.and_then(|mut request| {
        if matches!(request.verb.as_str(), "start" | "fill-gaps start") {
            let found = on_window_thread(hwnd as HWND, Operation::Folder(request.clone()));
            let folder = match found["folder"].as_str() {
                Some(folder) => folder.to_string(),
                None => {
                    let mut reply = found;
                    reply["v"] = json!(1);
                    reply["id"] = request.id.clone();
                    return Err(reply);
                }
            };
            let (held, proof) = check_to(&folder)
                .map_err(|words| refusal(request.id.clone(), "destination_access", words))?;
            request.effective_folder = Some(folder);
            request.folder_proof = Some(proof);
            held_folder = Some(held);
        }
        Ok(request)
    });
    if !guard.revert() {
        let _ = send(
            &mut file,
            &refusal(
                Value::Null,
                "impersonation",
                "The command's identity could not be restored.",
            ),
        );
        return;
    }
    let request = match request {
        Ok(request) => request,
        Err(reply) => {
            let _ = send(&mut file, &reply);
            return;
        }
    };
    if request.verb == "watch" {
        let Some(_watch_slot) = reserve_watcher() else {
            let _ = send(
                &mut file,
                &refusal(request.id, "busy", "The watch limit is reached."),
            );
            return;
        };
        let mode = PIPE_NOWAIT;
        if unsafe { SetNamedPipeHandleState(pipe, &mode, std::ptr::null(), std::ptr::null()) } == 0
        {
            let _ = send(
                &mut file,
                &refusal(request.id, "watch", "The watch stream could not be opened."),
            );
            return;
        }
        let mut last = Value::Null;
        let mut heartbeat = Instant::now();
        loop {
            if unsafe {
                PeekNamedPipe(
                    pipe,
                    std::ptr::null_mut(),
                    0,
                    std::ptr::null_mut(),
                    std::ptr::null_mut(),
                    std::ptr::null_mut(),
                )
            } == 0
            {
                break;
            }
            let status = on_window_thread(hwnd as HWND, Operation::Status);
            if status.get("windows").is_none() {
                let _ = send_watch(
                    &mut file,
                    &json!({"v":1,"id":request.id,"result":"unknown","code":"timeout","words":"Read status again."}),
                );
                break;
            }
            if status != last || heartbeat.elapsed() >= Duration::from_secs(30) {
                let event = json!({"v":1,"id":request.id,"result":"done","event":if status == last {"heartbeat"} else {"status"},"status":status});
                if send_watch_event(&mut file, &event).is_err() {
                    if watch_pipe_alive(&file) {
                        end_watch_overflow(&mut file, request.id.clone());
                    }
                    break;
                }
                last = status;
                heartbeat = Instant::now();
            }
            std::thread::sleep(Duration::from_millis(250));
        }
    } else {
        let answer = if request.verb == "status" {
            let status = on_window_thread(hwnd as HWND, Operation::Status);
            if status.get("windows").is_none() {
                json!({"v":1,"id":request.id,"result":"unknown","code":"timeout","words":"Read status again."})
            } else {
                json!({"v":1,"id":request.id,"result":"done","status":status})
            }
        } else {
            on_window_thread(hwnd as HWND, Operation::Command(request))
        };
        let _ = send(&mut file, &answer);
    }
    drop(held_folder);
}

fn make_pipe(name: &str, descriptor: &Descriptor, first: bool) -> Result<File, String> {
    diagnostics::live::reading("the recovery command pipe");
    loop {
        match descriptor.pipe(name, first, PIPE_TYPE_MESSAGE, PIPE_UNLIMITED_INSTANCES) {
            Ok(pipe) => return Ok(pipe),
            Err(error) if error.raw_os_error() == Some(ERROR_PIPE_BUSY as i32) => {
                std::thread::sleep(Duration::from_millis(100));
            }
            Err(error) => {
                return Err(format!(
                    "The recovery command pipe could not be created ({error})."
                ))
            }
        }
    }
}

struct HandlerSlot;
impl Drop for HandlerSlot {
    fn drop(&mut self) {
        HANDLERS.fetch_sub(1, Ordering::AcqRel);
    }
}

fn reserve_handler() -> Option<HandlerSlot> {
    HANDLERS
        .fetch_update(Ordering::AcqRel, Ordering::Acquire, |n| {
            (n < MAX_HANDLERS).then_some(n + 1)
        })
        .ok()?;
    Some(HandlerSlot)
}

struct WatchSlot;
impl Drop for WatchSlot {
    fn drop(&mut self) {
        WATCHERS.fetch_sub(1, Ordering::AcqRel);
    }
}

fn reserve_watcher() -> Option<WatchSlot> {
    WATCHERS
        .fetch_update(Ordering::AcqRel, Ordering::Acquire, |n| {
            (n < MAX_WATCHERS).then_some(n + 1)
        })
        .ok()?;
    Some(WatchSlot)
}

pub fn serve(hwnd: HWND) {
    diagnostics::live::reading("the recovery command pipe");
    let hwnd = hwnd as usize;
    let started = std::thread::Builder::new()
        .name("recovery-command-pipe".into())
        .spawn(move || {
            let result = (|| -> Result<(), String> {
                let token = process_token()?;
                let elevation: TOKEN_ELEVATION = token_info(token.0, TokenElevation)?;
                if elevation.TokenIsElevated == 0 {
                    return Err("The recovery command pipe needs an elevated recovery copy.".into());
                }
                let (identity, name) = current_identity()?;
                let descriptor = Descriptor::new(&sddl(&identity.sid)).map_err(|error| {
                    format!("The recovery command pipe's security descriptor could not be built ({error}).")
                })?;
                let mut next = make_pipe(&name, &descriptor, true)?;
                loop {
                    let connected = unsafe {
                        ConnectNamedPipe(next.as_raw_handle() as HANDLE, std::ptr::null_mut())
                    } != 0
                        || unsafe { GetLastError() } == ERROR_PIPE_CONNECTED;
                    if connected {
                        let file = next;
                        let server = identity.clone();
                        next = make_pipe(&name, &descriptor, false)?;
                        if let Some(slot) = reserve_handler() {
                            if let Err(error) = std::thread::Builder::new()
                                .name("recovery-command-client".into())
                                .spawn(move || {
                                    let _slot = slot;
                                    handle_client(file, server, hwnd);
                                })
                            {
                                let why = format!(
                                    "The recovery command handler could not start ({error})."
                                );
                                eprintln!("{why}");
                                let _ = diagnostics::change_record::append(
                                    "Recovery command channel",
                                    &[why],
                                );
                            }
                        } else {
                            let mut file = file;
                            let _ = send(
                                &mut file,
                                &refusal(
                                    Value::Null,
                                    "busy",
                                    "The recovery command channel is busy.",
                                ),
                            );
                        }
                        continue;
                    }
                    next = make_pipe(&name, &descriptor, false)?;
                }
            })();
            if let Err(why) = result {
                eprintln!("{why}");
                let _ = diagnostics::change_record::append("Recovery command channel", &[why]);
            }
        });
    if let Err(error) = started {
        let why = format!("The recovery command listener could not start ({error}).");
        eprintln!("{why}");
        let _ = diagnostics::change_record::append("Recovery command channel", &[why]);
    }
}

fn server_ok(pipe: &File) -> bool {
    let Ok(pid) = pipe_security::peer_pid(pipe, Peer::Server) else {
        return false;
    };
    let Ok(process) = pipe_security::open_process(pid, 0) else {
        return false;
    };
    if pipe_security::checked_peer(pipe, Peer::Server, &process).is_err() {
        return false;
    }
    let mut token = std::ptr::null_mut();
    if unsafe { OpenProcessToken(process.as_raw_handle(), TOKEN_QUERY, &mut token) } == 0 {
        return false;
    }
    let token = OwnedHandle(token);
    token_info::<TOKEN_ELEVATION>(token.0, TokenElevation).is_ok_and(|e| e.TokenIsElevated != 0)
}

fn cli_request(args: &[String]) -> Result<Value, String> {
    let (verb, tail) = match args {
        [first, second, rest @ ..]
            if first == "fill-gaps" || first == "inspector" || first == "open-tool" =>
        {
            (format!("{first} {second}"), rest)
        }
        [first, rest @ ..] => (first.clone(), rest),
        [] => return Err("usage: --recovery-command <verb> [--window ID] [--to FOLDER]".into()),
    };
    let mut window = None;
    let mut to = None;
    let mut iter = tail.iter();
    while let Some(flag) = iter.next() {
        let value = iter.next().ok_or_else(|| format!("{flag} needs a value"))?;
        match flag.as_str() {
            "--window" if window.is_none() => {
                window = Some(
                    value
                        .parse::<u64>()
                        .map_err(|_| "--window needs a numeric ID")?,
                )
            }
            "--to" if to.is_none() => {
                to = Some(
                    std::path::absolute(value)
                        .map_err(|_| "The destination folder could not be resolved.")?
                        .to_string_lossy()
                        .into_owned(),
                )
            }
            _ => return Err(format!("{flag} is not a command option")),
        }
    }
    let value = json!({"v":1,"id":PROBE.fetch_add(1, Ordering::Relaxed),"verb":verb,"window":window,"to":to});
    parse(&serde_json::to_vec(&value).unwrap()).map_err(|e| {
        e["words"]
            .as_str()
            .unwrap_or("Invalid command.")
            .to_string()
    })?;
    Ok(value)
}

pub fn client(args: &[String], out: &mut dyn Write, err: &mut dyn Write) -> i32 {
    let request = match cli_request(args) {
        Ok(request) => request,
        Err(why) => {
            let _ = writeln!(err, "{why}");
            return 2;
        }
    };
    diagnostics::live::reading("the recovery command pipe");
    let (_, name) = match current_identity() {
        Ok(value) => value,
        Err(why) => {
            let _ = writeln!(err, "{why}");
            return 2;
        }
    };
    let wide = crate::ui::wide(&name);
    if unsafe { WaitNamedPipeW(wide.as_ptr(), 2000) } == 0 {
        let _ = writeln!(err, "No recovery copy is answering.");
        return 2;
    }
    let mut file = match OpenOptions::new()
        .read(true)
        .write(true)
        .access_mode(CLIENT_ACCESS)
        .share_mode(0)
        .open(&name)
    {
        Ok(file) => file,
        Err(_) => {
            let _ = writeln!(err, "No recovery copy is answering.");
            return 2;
        }
    };
    let handle = file.as_raw_handle() as HANDLE;
    if !server_ok(&file) {
        let _ = writeln!(err, "The pipe server is not this elevated program.");
        return 2;
    }
    if send(&mut file, &request).is_err() {
        return 2;
    }
    let watch = request["verb"] == "watch";
    let mut result = 2;
    loop {
        loop {
            if crate::STOP.load(Ordering::Relaxed) {
                return if watch { 0 } else { 130 };
            }
            let mut available = 0u32;
            if unsafe {
                PeekNamedPipe(
                    handle,
                    std::ptr::null_mut(),
                    0,
                    std::ptr::null_mut(),
                    &mut available,
                    std::ptr::null_mut(),
                )
            } == 0
            {
                return 2;
            }
            if available > 0 {
                break;
            }
            std::thread::sleep(Duration::from_millis(50));
        }
        let line = match read_line(&mut file, MAX_REPLY) {
            Ok(Some(line)) => line,
            _ if watch => return 2,
            _ => break,
        };
        let _ = out.write_all(&line);
        let _ = out.write_all(b"\n");
        if let Ok(reply) = serde_json::from_slice::<Value>(&line) {
            result = exit_for_reply(&reply);
        }
        if !watch || result == 1 {
            break;
        }
    }
    result
}

fn exit_for_reply(reply: &Value) -> i32 {
    match reply["result"].as_str() {
        Some("refused") => 1,
        Some("done" | "accepted" | "stopping") => 0,
        _ => 2,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::windows::io::FromRawHandle;

    #[test]
    fn protocol_limits_and_ids() {
        let good = br#"{"v":1,"id":"a","verb":"status"}"#;
        assert_eq!(parse(good).unwrap().id, "a");
        let key_id = br#"{"v":1,"id":"111111-222222-333333-444444-555555-666666-000000-121121","verb":"watch"}"#;
        assert_eq!(parse(key_id).unwrap().id, support_wire::filter::WITHHELD);
        assert_eq!(parse(&vec![b'x'; 4097]).unwrap_err()["code"], "too_large");
        assert_eq!(
            parse(br#"{"v":2,"id":3,"verb":"status"}"#).unwrap_err()["id"],
            3
        );
        assert!(parse(br#"{"v":1,"id":3,"verb":"cycle-port"}"#).is_ok());
        assert_eq!(
            parse(br#"{"v":1,"id":3,"verb":"start","to":"relative"}"#).unwrap_err()["code"],
            "invalid_destination"
        );
        assert!(parse(br#"{"v":1,"id":3,"verb":"open-tool rescue-image"}"#).is_ok());
        assert_eq!(
            parse(br#"{"v":1,"id":3,"verb":"open-tool unknown"}"#).unwrap_err()["code"],
            "unknown_verb"
        );
    }

    #[test]
    fn timeout_only_cancels_a_pending_command() {
        let mut pending = ReplyState::Pending;
        assert_eq!(timeout_reply(json!(1), &mut pending)["result"], "refused");
        assert!(matches!(pending, ReplyState::Done(_)));
        let mut running = ReplyState::Running;
        assert_eq!(timeout_reply(json!(2), &mut running)["result"], "unknown");
        assert!(matches!(running, ReplyState::Running));
        let reply = json!({"result":"accepted"});
        let mut done = ReplyState::Done(reply.clone());
        assert_eq!(timeout_reply(json!(3), &mut done), reply);
    }

    #[test]
    fn first_line_has_a_deadline() {
        use windows_sys::Win32::System::Pipes::CreatePipe;
        let mut read = std::ptr::null_mut();
        let mut write = std::ptr::null_mut();
        assert_ne!(
            unsafe { CreatePipe(&mut read, &mut write, std::ptr::null(), 0) },
            0
        );
        let mut read = unsafe { File::from_raw_handle(read) };
        let _write = OwnedHandle(write);
        let error = read_first_line_until(&mut read, Instant::now() + Duration::from_millis(40))
            .unwrap_err();
        assert_eq!(error.kind(), std::io::ErrorKind::TimedOut);
    }

    /// The slot counters are process-wide, so the tests that fill them take turns.
    static SLOTS: std::sync::Mutex<()> = std::sync::Mutex::new(());

    #[test]
    fn handlers_are_capped() {
        let _turn = SLOTS
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        let slots: Vec<_> = (0..MAX_HANDLERS)
            .map(|_| reserve_handler().unwrap())
            .collect();
        assert!(reserve_handler().is_none());
        drop(slots);
        assert!(reserve_handler().is_some());
    }

    #[test]
    fn watchers_leave_handler_slots_for_commands() {
        let _turn = SLOTS
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        let handlers: Vec<_> = (0..MAX_WATCHERS)
            .map(|_| reserve_handler().unwrap())
            .collect();
        let watchers: Vec<_> = (0..MAX_WATCHERS)
            .map(|_| reserve_watcher().unwrap())
            .collect();
        assert!(reserve_watcher().is_none());
        assert!(reserve_handler().is_some());
        drop(watchers);
        drop(handlers);
    }

    #[test]
    fn a_large_watch_status_can_drop_recent_commands() {
        let event = json!({"status":{"windows":[{"id":1,"recent_commands":["x".repeat(8192)]}]}});
        assert!(serde_json::to_vec(&event).unwrap().len() > 8192);
        let trimmed = trimmed_watch_event(&event);
        assert!(trimmed["status"]["windows"][0]
            .get("recent_commands")
            .is_none());
        assert!(serde_json::to_vec(&trimmed).unwrap().len() < 8192);
    }

    #[test]
    fn command_channel_documentation_names_links_and_ctrl_c() {
        let readme = include_str!("../../README.md");
        assert!(readme.contains("A linked or junction destination is refused by command"));
        assert!(readme.contains("Ctrl+C exits 130"));
    }

    #[test]
    fn oversized_watch_event_writes_no_partial_line() {
        use windows_sys::Win32::System::Pipes::CreatePipe;
        let mut read = std::ptr::null_mut();
        let mut write = std::ptr::null_mut();
        assert_ne!(
            unsafe { CreatePipe(&mut read, &mut write, std::ptr::null(), 0) },
            0
        );
        let read = OwnedHandle(read);
        let mut write = unsafe { File::from_raw_handle(write) };
        assert!(send_watch(&mut write, &json!({"status":"x".repeat(8192)})).is_err());
        let mut available = 1u32;
        assert_ne!(
            unsafe {
                PeekNamedPipe(
                    read.0,
                    std::ptr::null_mut(),
                    0,
                    std::ptr::null_mut(),
                    &mut available,
                    std::ptr::null_mut(),
                )
            },
            0
        );
        assert_eq!(available, 0);
    }

    #[test]
    fn a_closed_server_leaves_its_reply_visible_to_the_client() {
        let name = format!(
            r"\\.\pipe\DiagnosticTool.ReplyTest.{}.{}",
            std::process::id(),
            PROBE.fetch_add(1, Ordering::Relaxed)
        );
        let mut server = make_pipe(&name, &Descriptor::default(), true).unwrap();
        let worker = std::thread::spawn(move || {
            let pipe = server.as_raw_handle() as HANDLE;
            assert!(
                unsafe { ConnectNamedPipe(pipe, std::ptr::null_mut()) } != 0
                    || unsafe { GetLastError() } == ERROR_PIPE_CONNECTED
            );
            send(&mut server, &json!({"result":"done"})).unwrap();
        });
        let mut client = OpenOptions::new()
            .read(true)
            .write(true)
            .open(&name)
            .unwrap();
        worker.join().unwrap();
        let mut available = 0u32;
        assert_ne!(
            unsafe {
                PeekNamedPipe(
                    client.as_raw_handle() as HANDLE,
                    std::ptr::null_mut(),
                    0,
                    std::ptr::null_mut(),
                    &mut available,
                    std::ptr::null_mut(),
                )
            },
            0
        );
        assert!(available > 0);
        assert!(read_line(&mut client, MAX_REPLY).unwrap().is_some());
    }

    #[test]
    fn watch_backpressure_leaves_only_complete_lines() {
        let name = format!(
            r"\\.\pipe\DiagnosticTool.WatchTest.{}.{}",
            std::process::id(),
            PROBE.fetch_add(1, Ordering::Relaxed)
        );
        let mut server = make_pipe(&name, &Descriptor::default(), true).unwrap();
        let mut client = OpenOptions::new()
            .read(true)
            .write(true)
            .open(&name)
            .unwrap();
        let pipe = server.as_raw_handle() as HANDLE;
        assert!(
            unsafe { ConnectNamedPipe(pipe, std::ptr::null_mut()) } != 0
                || unsafe { GetLastError() } == ERROR_PIPE_CONNECTED
        );
        let mode = PIPE_NOWAIT;
        assert_ne!(
            unsafe {
                SetNamedPipeHandleState(pipe, &mode, std::ptr::null_mut(), std::ptr::null_mut())
            },
            0
        );
        let event = json!({"status":"x".repeat(1000)});
        let mut sent = 0;
        for _ in 0..1000 {
            if send_watch(&mut server, &event).is_err() {
                break;
            }
            sent += 1;
        }
        assert!(sent > 0 && sent < 1000);
        let reader = std::thread::spawn(move || {
            let mut bytes = Vec::new();
            client.read_to_end(&mut bytes).unwrap();
            bytes
        });
        end_watch_overflow(&mut server, json!(7));
        drop(server);
        let bytes = reader.join().unwrap();
        assert_eq!(bytes.last(), Some(&b'\n'));
        let lines: Vec<_> = bytes
            .split(|b| *b == b'\n')
            .filter(|line| !line.is_empty())
            .collect();
        assert_eq!(lines.len(), sent + 1);
        let last: Value = serde_json::from_slice(lines.last().unwrap()).unwrap();
        assert_eq!(last["code"], "overflow");
    }

    #[test]
    fn a_broken_watch_pipe_releases_without_overflow_retry() {
        let name = format!(
            r"\\.\pipe\DiagnosticTool.BrokenWatchTest.{}.{}",
            std::process::id(),
            PROBE.fetch_add(1, Ordering::Relaxed)
        );
        let mut server = make_pipe(&name, &Descriptor::default(), true).unwrap();
        let client = OpenOptions::new()
            .read(true)
            .write(true)
            .open(&name)
            .unwrap();
        let pipe = server.as_raw_handle() as HANDLE;
        assert!(
            unsafe { ConnectNamedPipe(pipe, std::ptr::null_mut()) } != 0
                || unsafe { GetLastError() } == ERROR_PIPE_CONNECTED
        );
        let mode = PIPE_NOWAIT;
        assert_ne!(
            unsafe {
                SetNamedPipeHandleState(pipe, &mode, std::ptr::null_mut(), std::ptr::null_mut())
            },
            0
        );
        drop(client);
        let start = Instant::now();
        end_watch_overflow(&mut server, json!(1));
        assert!(start.elapsed() < Duration::from_millis(200));
    }

    #[test]
    fn an_oversized_watch_status_sends_a_trimmed_line() {
        let name = format!(
            r"\\.\pipe\DiagnosticTool.TrimmedWatchTest.{}.{}",
            std::process::id(),
            PROBE.fetch_add(1, Ordering::Relaxed)
        );
        let mut server = make_pipe(&name, &Descriptor::default(), true).unwrap();
        let mut client = OpenOptions::new()
            .read(true)
            .write(true)
            .open(&name)
            .unwrap();
        let pipe = server.as_raw_handle() as HANDLE;
        assert!(
            unsafe { ConnectNamedPipe(pipe, std::ptr::null_mut()) } != 0
                || unsafe { GetLastError() } == ERROR_PIPE_CONNECTED
        );
        let mode = PIPE_NOWAIT;
        assert_ne!(
            unsafe {
                SetNamedPipeHandleState(pipe, &mode, std::ptr::null_mut(), std::ptr::null_mut())
            },
            0
        );
        let event = json!({"status":{"windows":[{"id":1,"recent_commands":["x".repeat(8192)]}]}});
        send_watch_event(&mut server, &event).unwrap();
        let line = read_line(&mut client, MAX_REPLY).unwrap().unwrap();
        let sent: Value = serde_json::from_slice(&line).unwrap();
        assert!(sent["status"]["windows"][0]
            .get("recent_commands")
            .is_none());
    }

    #[test]
    fn descriptor_has_client_rights_without_create_instance() {
        let text = sddl("S-1-5-21-42");
        assert!(text.contains("(A;;GA;;;SY)(A;;GA;;;BA)"));
        assert!(text.contains("(A;;0x0012019B;;;S-1-5-21-42)"));
        assert!(text.contains("S:(ML;;NW;;;ME)"));
        assert_eq!(CLIENT_ACCESS & 0x4, 0);
        let descriptor = Descriptor::new(&text).unwrap();
        let mut printed = std::ptr::null_mut();
        let mut len = 0;
        assert_ne!(
            unsafe {
                windows_sys::Win32::Security::Authorization::ConvertSecurityDescriptorToStringSecurityDescriptorW(
                descriptor.as_ptr(), 1,
                windows_sys::Win32::Security::DACL_SECURITY_INFORMATION | windows_sys::Win32::Security::LABEL_SECURITY_INFORMATION,
                &mut printed, &mut len,
            )
            },
            0
        );
        let round_trip =
            String::from_utf16_lossy(unsafe { std::slice::from_raw_parts(printed, len as usize) });
        assert!(round_trip.contains("S-1-5-21-42"));
        assert!(round_trip.contains("ML;;NW;;;ME"));
        assert!(round_trip.to_ascii_lowercase().contains("0x12019b"));
        unsafe {
            LocalFree(printed.cast());
        }
    }

    #[test]
    fn identity_requires_user_and_session() {
        let server = Identity {
            sid: "S-1-5-21-42".into(),
            session: 5,
        };
        assert!(same_identity(&server, &server));
        assert!(!same_identity(
            &server,
            &Identity {
                session: 6,
                ..server.clone()
            }
        ));
        assert!(!same_identity(
            &server,
            &Identity {
                sid: "S-1-5-21-43".into(),
                ..server
            }
        ));
    }

    #[test]
    fn linked_tokens_use_the_same_pipe_name() {
        use windows_sys::Win32::Security::{TokenLinkedToken, TOKEN_LINKED_TOKEN};
        let token = process_token().unwrap();
        let linked: TOKEN_LINKED_TOKEN = match token_info(token.0, TokenLinkedToken) {
            Ok(linked) => linked,
            Err(_) => {
                eprintln!("skipped: this process has no linked UAC token");
                return;
            }
        };
        let linked = OwnedHandle(linked.LinkedToken);
        assert_eq!(
            identity_of(token.0).unwrap().1,
            identity_of(linked.0).unwrap().1
        );
    }

    #[test]
    fn cli_rejects_usage_without_a_connection() {
        assert!(cli_request(&[]).is_err());
        assert!(cli_request(&["start".into(), "--window".into()]).is_err());
        assert_eq!(
            cli_request(&["cycle-port".into()]).unwrap()["verb"],
            "cycle-port"
        );
    }

    #[test]
    fn cli_resolves_destination_before_sending() {
        let request = cli_request(&["start".into(), "--to".into(), "relative".into()]).unwrap();
        assert!(Path::new(request["to"].as_str().unwrap()).is_absolute());
    }

    #[test]
    fn cli_exit_codes_follow_the_reply_result() {
        assert_eq!(exit_for_reply(&json!({"result":"done"})), 0);
        assert_eq!(exit_for_reply(&json!({"result":"accepted"})), 0);
        assert_eq!(exit_for_reply(&json!({"result":"stopping"})), 0);
        assert_eq!(exit_for_reply(&json!({"result":"refused"})), 1);
        assert_eq!(exit_for_reply(&json!({})), 2);
    }

    #[test]
    fn destination_probe_removes_its_file() {
        let folder = std::env::temp_dir().join(format!(
            "diagnostic-command-test-{}-{}",
            std::process::id(),
            PROBE.fetch_add(1, Ordering::Relaxed)
        ));
        std::fs::create_dir(&folder).unwrap();
        let (held, proof) = check_to(folder.to_str().unwrap()).unwrap();
        assert_eq!(
            diagnostics::recovery::dest::folder_proof(&held).unwrap(),
            proof
        );
        assert_eq!(std::fs::read_dir(&folder).unwrap().count(), 0);
        drop(held);
        std::fs::remove_dir(&folder).unwrap();
        assert!(check_to(folder.to_str().unwrap()).is_err());
    }

    #[test]
    fn destination_probe_refuses_a_linked_map() {
        use std::os::windows::fs::symlink_file;
        let folder = std::env::temp_dir().join(format!(
            "diagnostic-command-link-{}-{}",
            std::process::id(),
            PROBE.fetch_add(1, Ordering::Relaxed)
        ));
        std::fs::create_dir(&folder).unwrap();
        let target = folder.join("target.txt");
        let link = folder.join("image.map");
        std::fs::write(&target, b"private map text").unwrap();
        if let Err(error) = symlink_file(&target, &link) {
            eprintln!("skipped: file symlinks are unavailable ({error})");
        } else {
            assert!(check_to(folder.to_str().unwrap()).is_err());
            std::fs::remove_file(link).unwrap();
        }
        std::fs::remove_file(target).unwrap();
        std::fs::remove_dir(folder).unwrap();
    }

    #[test]
    #[ignore = "opens a real Windows named pipe"]
    fn live_server_and_client() {
        let (identity, _) = current_identity().unwrap();
        let name = format!(
            r"\\.\pipe\DiagnosticTool.CommandTest.{}.{}",
            std::process::id(),
            PROBE.fetch_add(1, Ordering::Relaxed)
        );
        let descriptor = Descriptor::new(&sddl(&identity.sid)).unwrap();
        let mut server = make_pipe(&name, &descriptor, true).unwrap();
        let worker = std::thread::spawn(move || {
            let pipe = server.as_raw_handle() as HANDLE;
            assert!(
                unsafe { ConnectNamedPipe(pipe, std::ptr::null_mut()) } != 0
                    || unsafe { GetLastError() } == ERROR_PIPE_CONNECTED
            );
            let request = parse(&read_line(&mut server, MAX_REQUEST).unwrap().unwrap()).unwrap();
            assert_eq!(request.verb, "status");
            assert_ne!(unsafe { ImpersonateNamedPipeClient(pipe) }, 0);
            let guard = Impersonation(true);
            assert!(same_identity(&identity, &client_identity(pipe).unwrap()));
            assert!(guard.revert());
            send(&mut server, &json!({"v":1,"id":request.id,"result":"done"})).unwrap();
        });
        let mut client = OpenOptions::new()
            .read(true)
            .write(true)
            .access_mode(CLIENT_ACCESS)
            .share_mode(0)
            .open(&name)
            .unwrap();
        send(&mut client, &json!({"v":1,"id":"test","verb":"status"})).unwrap();
        let reply: Value =
            serde_json::from_slice(&read_line(&mut client, MAX_REPLY).unwrap().unwrap()).unwrap();
        assert_eq!(reply["id"], "test");
        assert_eq!(reply["result"], "done");
        worker.join().unwrap();
    }
}
