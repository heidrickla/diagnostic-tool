//! Shared pieces of the end-to-end runs: the WSL relay, the loopback TLS front, a friend
//! process and a dashboard socket. Each ignored test builds on these and needs `E2E=1`, with
//! `E2E_RELAY_SOURCE` and `E2E_OPERATOR_ORIGIN` naming the relay (and `E2E_BROWSER_DIR` the
//! browser specs for the canary).
#![allow(dead_code)]

use std::collections::HashMap;
use std::io::{BufRead, BufReader, Write};
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::process::{Child, ChildStdin, Command, Stdio};
use std::sync::atomic::{AtomicU32, AtomicU64, Ordering};
use std::sync::{mpsc, Arc, Mutex};
use std::time::{Duration, Instant};

use base64::Engine as _;
use futures_util::{SinkExt, StreamExt};
use rcgen::{generate_simple_self_signed, CertifiedKey, PublicKeyData};
use ring::signature::{Ed25519KeyPair, KeyPair};
use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer, ServerName};
use serde_json::Value;
use support_wire::{
    action::{ActionRecord, LogEntry, LogRow},
    console::{ConsoleState, ConsoleType},
    envelope::{self, Body, WIRE_VERSION},
    exec::ExecAnswer,
    ids::{ActionId, ConsoleId, ExecId, Fingerprint, InstanceId, ScriptId, SessionId},
    messages::{
        AppToRelay, CatchupAck, CatchupPage, OperatorToRelay, RelayToApp, RelayToOperator, Scoped,
        Stream,
    },
    request::{ReplyOutcome, Request, RequestOp, Script, ScriptConsole, ScriptDraft, ScriptRun},
    seal::SealingKey,
    session::{
        AppHello, ClientActor, Connection, ConsoleSignal, DashboardCursors, Invoke, KeepAwake,
        OperatorHello, Proof, SessionState, SessionSummary, Signal, State, Subscribe,
    },
    view::{ViewRef, ViewSnapshot},
};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::watch;
use tokio_rustls::{TlsAcceptor, TlsConnector};
use tokio_tungstenite::{
    client_async,
    tungstenite::{client::IntoClientRequest, http::HeaderName, Message},
    WebSocketStream,
};

const RELAY_TARGET: &str = "/root/t15-e2e-target";

pub fn e2e_requested() -> bool {
    std::env::var("E2E").as_deref() == Ok("1")
}

/// A setting of the machine running the e2e suite, from its variable; a run without it stops.
pub fn rig_setting(name: &str, what: &str) -> String {
    std::env::var(name).unwrap_or_else(|_| panic!("set {name} to {what}"))
}

/// The relay crate's folder as WSL sees it.
fn relay_source() -> String {
    rig_setting(
        "E2E_RELAY_SOURCE",
        "the relay crate's folder as WSL sees it",
    )
}

/// The origin the relay admits on its operator socket, such as `https://support.example.com`.
pub fn operator_origin() -> String {
    rig_setting(
        "E2E_OPERATOR_ORIGIN",
        "the origin the relay admits on its operator socket",
    )
}

pub fn scratch(name: &str) -> PathBuf {
    let dir = std::env::temp_dir()
        .join("t15-e2e")
        .join(format!("{name}-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

fn wsl(script: &str) -> Command {
    let mut command = Command::new("wsl.exe");
    command.args(["-d", "Debian", "--", "bash", "-lc", script]);
    command
}

static RELAYS: AtomicU32 = AtomicU32::new(0);

/// The t15-1 relay example running in WSL Debian, reached at its loopback port.
pub struct Relay {
    child: Child,
    pid: String,
    dir: String,
    pub addr: SocketAddr,
    pub tokens: Value,
}

impl Relay {
    /// Builds the example and starts a relay that Windows can reach. WSL forwards the relay's port
    /// to Windows loopback, and now and then a port is not forwarded; that relay is replaced.
    pub fn start() -> Relay {
        let build = wsl(&format!(
            "cd {} && CARGO_TARGET_DIR={RELAY_TARGET} CARGO_BUILD_JOBS=2 \
             nice -n 19 cargo build --locked --example e2e_relay",
            relay_source()
        ))
        .status()
        .expect("wsl.exe runs");
        assert!(build.success(), "the e2e_relay example did not build");
        for _ in 0..5 {
            let relay = Relay::spawn();
            if relay.reachable() {
                return relay;
            }
        }
        panic!("no relay port was reachable from Windows in five tries");
    }

    /// Whether an HTTP request to the relay's forwarded port is answered.
    fn reachable(&self) -> bool {
        use std::io::Read;
        let Ok(mut stream) =
            std::net::TcpStream::connect_timeout(&self.addr, Duration::from_secs(2))
        else {
            return false;
        };
        let _ = stream.set_read_timeout(Some(Duration::from_secs(2)));
        stream
            .write_all(b"GET /operator/state HTTP/1.0\r\n\r\n")
            .is_ok()
            && stream.read(&mut [0u8; 16]).is_ok_and(|read| read > 0)
    }

    fn spawn() -> Relay {
        // One directory per relay, so tests running side by side never share or kill each other's.
        let dir = format!(
            "/tmp/t15-e2e/relay-{}-{}",
            std::process::id(),
            RELAYS.fetch_add(1, Ordering::Relaxed)
        );
        // The shell prints its own pid, which exec keeps for the relay, then the relay its address.
        let mut child = wsl(&format!(
            "mkdir -p {dir} && echo $$ &&              E2E_RELAY_DIR={dir} exec {RELAY_TARGET}/debug/examples/e2e_relay 2>>{dir}/relay.log"
        ))
        .stdout(Stdio::piped())
        .spawn()
        .expect("the relay starts");
        let mut reader = BufReader::new(child.stdout.take().unwrap());
        let (mut pid, mut line) = (String::new(), String::new());
        reader.read_line(&mut pid).unwrap();
        reader.read_line(&mut line).unwrap();
        let pid = pid.trim().to_owned();
        let addr: SocketAddr = line.trim().parse().expect("the relay prints its address");
        assert!(addr.ip().is_loopback(), "relay address {addr}");
        let tokens = wsl(&format!("cat {dir}/tokens.json")).output().unwrap();
        let tokens = serde_json::from_slice(&tokens.stdout).expect("tokens.json reads");
        Relay {
            child,
            pid,
            dir,
            addr,
            tokens,
        }
    }

    pub fn token(&self, name: &str) -> String {
        self.tokens[name].as_str().expect(name).to_owned()
    }

    /// What the relay wrote to standard error so far, its log.
    pub fn log(&self) -> String {
        let log = wsl(&format!("cat {}/relay.log", self.dir))
            .output()
            .unwrap();
        String::from_utf8_lossy(&log.stdout).into_owned()
    }

    /// Copies the relay's data directory (the store, its tokens and its log) into `to`.
    pub fn copy_data(&self, to: &Path) {
        std::fs::create_dir_all(to).unwrap();
        let copied = wsl(&format!(
            "cp -r {}/. \"$(wslpath -u '{}')/\"",
            self.dir,
            to.display()
        ))
        .status()
        .expect("wsl.exe runs");
        assert!(
            copied.success(),
            "the relay's data directory was not copied"
        );
    }
}

impl Drop for Relay {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = wsl(&format!("kill {}; rm -rf {}", self.pid, self.dir)).status();
    }
}

/// What a passive reader sees of one direction of a WebSocket: a whole text message, or a close.
#[derive(Clone, Debug)]
pub enum Seen {
    Text(String),
    Close(u16),
}

/// One frame the front carried, with the connection it travelled on and its direction.
#[derive(Clone, Debug)]
pub struct Tapped {
    pub conn: u64,
    pub to_relay: bool,
    pub seen: Seen,
}

/// Reads WebSocket frames out of a byte stream without touching it: the HTTP head first, then frames.
struct WsTap {
    buf: Vec<u8>,
    head_done: bool,
    line: Option<String>,
    partial: Vec<u8>,
}

impl WsTap {
    fn new() -> WsTap {
        WsTap {
            buf: Vec::new(),
            head_done: false,
            line: None,
            partial: Vec::new(),
        }
    }

    fn feed(&mut self, bytes: &[u8]) -> Vec<Seen> {
        self.buf.extend_from_slice(bytes);
        let mut seen = Vec::new();
        if !self.head_done {
            let Some(end) = self.buf.windows(4).position(|window| window == b"\r\n\r\n") else {
                return seen;
            };
            let head = String::from_utf8_lossy(&self.buf[..end]).into_owned();
            self.line = head.lines().next().map(str::to_owned);
            self.buf.drain(..end + 4);
            self.head_done = true;
        }
        loop {
            let buf = &self.buf;
            if buf.len() < 2 {
                break;
            }
            let (fin, opcode, masked) = (buf[0] & 0x80 != 0, buf[0] & 0x0f, buf[1] & 0x80 != 0);
            let (len, mut at) = match buf[1] & 0x7f {
                126 if buf.len() >= 4 => (usize::from(u16::from_be_bytes([buf[2], buf[3]])), 4),
                127 if buf.len() >= 10 => (
                    u64::from_be_bytes(buf[2..10].try_into().unwrap()) as usize,
                    10,
                ),
                126 | 127 => break,
                short => (usize::from(short), 2),
            };
            let mask = if masked {
                if buf.len() < at + 4 {
                    break;
                }
                at += 4;
                Some(<[u8; 4]>::try_from(&buf[at - 4..at]).unwrap())
            } else {
                None
            };
            if buf.len() < at + len {
                break;
            }
            let mut payload = buf[at..at + len].to_vec();
            if let Some(mask) = mask {
                for (index, byte) in payload.iter_mut().enumerate() {
                    *byte ^= mask[index % 4];
                }
            }
            self.buf.drain(..at + len);
            match opcode {
                0 | 1 => {
                    self.partial.extend_from_slice(&payload);
                    if fin {
                        let text = String::from_utf8_lossy(&std::mem::take(&mut self.partial))
                            .into_owned();
                        seen.push(Seen::Text(text));
                    }
                }
                8 => seen.push(Seen::Close(if payload.len() >= 2 {
                    u16::from_be_bytes([payload[0], payload[1]])
                } else {
                    1005
                })),
                _ => {}
            }
        }
        seen
    }
}

#[derive(Clone, Default)]
struct Tap {
    frames: Arc<Mutex<Vec<Tapped>>>,
    paths: Arc<Mutex<HashMap<u64, String>>>,
}

/// Copies one direction byte for byte, handing each frame it carries to the tap.
async fn pump(
    mut from: impl AsyncRead + Unpin,
    mut to: impl AsyncWrite + Unpin,
    tap: Tap,
    conn: u64,
    to_relay: bool,
) {
    let mut reader = WsTap::new();
    let mut buffer = vec![0u8; 16 * 1024];
    while let Ok(count) = from.read(&mut buffer).await {
        if count == 0 {
            break;
        }
        let seen = reader.feed(&buffer[..count]);
        if to_relay {
            if let Some(path) = reader.line.as_ref().and_then(|line| line.split(' ').nth(1)) {
                tap.paths
                    .lock()
                    .unwrap()
                    .entry(conn)
                    .or_insert_with(|| path.to_owned());
            }
        }
        tap.frames
            .lock()
            .unwrap()
            .extend(seen.into_iter().map(|seen| Tapped {
                conn,
                to_relay,
                seen,
            }));
        if to.write_all(&buffer[..count]).await.is_err() {
            break;
        }
    }
    let _ = to.shutdown().await;
}

/// A loopback TLS front with a throwaway `localhost` certificate that forwards to the relay.
/// It sees every frame in plaintext and records it; it never alters a byte. `cut` drops every
/// connection it holds.
pub struct Front {
    pub addr: SocketAddr,
    pub root_pem: PathBuf,
    /// The base64 SHA-256 of the certificate's public key, as Chromium's SPKI allow list takes it.
    pub spki_sha256: String,
    root: CertificateDer<'static>,
    cut: watch::Sender<u64>,
    tap: Tap,
    task: tokio::task::JoinHandle<()>,
}

impl Front {
    pub async fn start(target: SocketAddr, dir: &Path) -> Front {
        assert!(target.ip().is_loopback());
        let CertifiedKey { cert, signing_key } = generate_simple_self_signed(vec![
            "localhost".to_string(),
            operator_origin().trim_start_matches("https://").to_string(),
        ])
        .unwrap();
        // Chromium is told to trust this certificate by the hash of its public key.
        let spki = ring::digest::digest(
            &ring::digest::SHA256,
            &signing_key.subject_public_key_info(),
        );
        let spki_sha256 = base64::engine::general_purpose::STANDARD.encode(spki.as_ref());
        let root_pem = dir.join("root.pem");
        std::fs::write(&root_pem, cert.pem()).unwrap();
        let private = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(signing_key.serialize_der()));
        let server = rustls::ServerConfig::builder_with_provider(Arc::new(
            rustls::crypto::ring::default_provider(),
        ))
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_no_client_auth()
        .with_single_cert(vec![cert.der().clone()], private)
        .unwrap();
        let listener = TcpListener::bind(("127.0.0.1", 0)).await.unwrap();
        let addr = listener.local_addr().unwrap();
        let tls = TlsAcceptor::from(Arc::new(server));
        let (cut, _) = watch::channel(0u64);
        let tap = Tap::default();
        let task = tokio::spawn({
            let (cut, tap) = (cut.clone(), tap.clone());
            let connections = AtomicU64::new(0);
            async move {
                while let Ok((socket, _)) = listener.accept().await {
                    let (tls, tap) = (tls.clone(), tap.clone());
                    let mut cut = cut.subscribe();
                    let conn = connections.fetch_add(1, Ordering::Relaxed) + 1;
                    tokio::spawn(async move {
                        let (Ok(client), Ok(relay)) =
                            (tls.accept(socket).await, TcpStream::connect(target).await)
                        else {
                            return;
                        };
                        let (client_read, client_write) = tokio::io::split(client);
                        let (relay_read, relay_write) = relay.into_split();
                        let both = async {
                            tokio::join!(
                                pump(client_read, relay_write, tap.clone(), conn, true),
                                pump(relay_read, client_write, tap.clone(), conn, false),
                            )
                        };
                        tokio::select! {
                            _ = cut.changed() => {}
                            _ = both => {}
                        }
                    });
                }
            }
        });
        Front {
            addr,
            root_pem,
            spki_sha256,
            root: cert.der().clone(),
            cut,
            tap,
            task,
        }
    }

    /// Drops every connection the front holds now; later ones are carried as before.
    pub fn cut(&self) {
        self.cut.send_modify(|count| *count += 1);
    }

    fn connector(&self) -> TlsConnector {
        let mut roots = rustls::RootCertStore::empty();
        roots.add(self.root.clone()).unwrap();
        let client = rustls::ClientConfig::builder_with_provider(Arc::new(
            rustls::crypto::ring::default_provider(),
        ))
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_root_certificates(roots)
        .with_no_client_auth();
        TlsConnector::from(Arc::new(client))
    }

    pub fn frames(&self) -> Vec<Tapped> {
        self.tap.frames.lock().unwrap().clone()
    }

    fn path_of(&self, conn: u64) -> String {
        self.tap
            .paths
            .lock()
            .unwrap()
            .get(&conn)
            .cloned()
            .unwrap_or_default()
    }

    /// The envelope bodies carried on `path`, as (connection, body): toward the relay or from it.
    pub fn bodies(&self, path: &str, to_relay: bool) -> Vec<(u64, Value)> {
        self.frames()
            .into_iter()
            .filter(|frame| frame.to_relay == to_relay && self.path_of(frame.conn) == path)
            .filter_map(|frame| match frame.seen {
                Seen::Text(text) => serde_json::from_str::<Value>(&text)
                    .ok()
                    .map(|envelope| (frame.conn, envelope["body"].clone())),
                Seen::Close(_) => None,
            })
            .collect()
    }

    /// The bodies of one type, in the order the front carried them.
    pub fn bodies_of(&self, path: &str, to_relay: bool, kind: &str) -> Vec<(u64, Value)> {
        let mut bodies = self.bodies(path, to_relay);
        bodies.retain(|(_, body)| body["type"] == kind);
        bodies
    }

    /// One line per frame: connection, path, direction and type or close code, never a body.
    pub fn frame_log(&self) -> String {
        let mut log = String::new();
        for frame in self.frames() {
            let what = match &frame.seen {
                Seen::Text(text) => {
                    let envelope = serde_json::from_str::<Value>(text).unwrap_or(Value::Null);
                    let kind = envelope["body"]["type"].as_str().unwrap_or("unparsed");
                    // Console control frames carry no secrets and explain the console's epochs.
                    let detail = match kind {
                        "console_state" | "console_signal" | "console_written"
                        | "input_skipped" => {
                            format!(" {}", envelope["body"])
                        }
                        _ => String::new(),
                    };
                    format!("{kind} ({} bytes){detail}", text.len())
                }
                Seen::Close(code) => format!("close {code}"),
            };
            let direction = if frame.to_relay {
                "to relay"
            } else {
                "from relay"
            };
            log.push_str(&format!(
                "conn {} {} {direction}: {what}\n",
                frame.conn,
                self.path_of(frame.conn)
            ));
        }
        log
    }
}

impl Drop for Front {
    fn drop(&mut self) {
        self.task.abort();
    }
}

/// The friend's machine key seed, read out of its DPAPI-protected file so a test can sign as that machine.
pub fn machine_seed(key_dir: &Path) -> [u8; 32] {
    use windows_sys::Win32::Foundation::LocalFree;
    use windows_sys::Win32::Security::Cryptography::{
        CryptUnprotectData, CRYPTPROTECT_UI_FORBIDDEN, CRYPT_INTEGER_BLOB,
    };
    let mut protected =
        std::fs::read(key_dir.join("machine.key")).expect("the friend wrote its key");
    let input = CRYPT_INTEGER_BLOB {
        cbData: protected.len() as u32,
        pbData: protected.as_mut_ptr(),
    };
    let mut output = CRYPT_INTEGER_BLOB {
        cbData: 0,
        pbData: std::ptr::null_mut(),
    };
    // SAFETY: the blobs are valid for the call; DPAPI allocates the output, freed after the copy.
    let seed = unsafe {
        let ok = CryptUnprotectData(
            &input,
            std::ptr::null_mut(),
            std::ptr::null(),
            std::ptr::null(),
            std::ptr::null(),
            CRYPTPROTECT_UI_FORBIDDEN,
            &mut output,
        );
        assert!(ok != 0, "DPAPI refused the machine key");
        let seed = std::slice::from_raw_parts(output.pbData, output.cbData as usize).to_vec();
        LocalFree(output.pbData.cast());
        seed
    };
    seed.try_into().expect("a 32-byte seed")
}

/// Whether this process runs with an elevated token. The console's helper asks Windows to elevate
/// the friend's own exe, so a console scenario needs a harness that is already elevated.
pub fn is_elevated() -> bool {
    use windows_sys::Win32::Foundation::CloseHandle;
    use windows_sys::Win32::Security::{
        GetTokenInformation, TokenElevation, TOKEN_ELEVATION, TOKEN_QUERY,
    };
    use windows_sys::Win32::System::Threading::{GetCurrentProcess, OpenProcessToken};
    let mut token = std::ptr::null_mut();
    let mut elevation = TOKEN_ELEVATION::default();
    let mut needed = 0;
    // SAFETY: the token handle is closed below and the buffer is the size the call is told.
    unsafe {
        assert!(OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut token) != 0);
        let read = GetTokenInformation(
            token,
            TokenElevation,
            (&mut elevation as *mut TOKEN_ELEVATION).cast(),
            std::mem::size_of::<TOKEN_ELEVATION>() as u32,
            &mut needed,
        );
        CloseHandle(token);
        read != 0 && elevation.TokenIsElevated != 0
    }
}

/// Whether process `pid` is still running.
pub fn process_alive(pid: u32) -> bool {
    use windows_sys::Win32::Foundation::{CloseHandle, GetLastError, ERROR_INVALID_PARAMETER};
    use windows_sys::Win32::System::Threading::{
        GetExitCodeProcess, OpenProcess, PROCESS_QUERY_LIMITED_INFORMATION,
    };
    const STILL_ACTIVE: u32 = 259;
    // SAFETY: the handle is closed below; the exit code buffer is a plain u32.
    unsafe {
        let process = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, pid);
        if process.is_null() {
            let error = GetLastError();
            assert_eq!(error, ERROR_INVALID_PARAMETER, "OpenProcess({pid}) failed");
            return false;
        }
        let mut code = 0;
        let read = GetExitCodeProcess(process, &mut code);
        CloseHandle(process);
        read != 0 && code == STILL_ACTIVE
    }
}

/// The `exp` claim of an Access token, in seconds since the Unix epoch.
pub fn token_expiry(token: &str) -> u64 {
    use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine};
    let payload = URL_SAFE_NO_PAD
        .decode(token.split('.').nth(1).expect("a JWT payload"))
        .unwrap();
    serde_json::from_slice::<Value>(&payload).unwrap()["exp"]
        .as_u64()
        .expect("an exp claim")
}

/// A headless friend process: its stdout is one JSON event per line, its stdin takes the end reason.
pub struct Friend {
    child: Child,
    stdin: Option<ChildStdin>,
    events: mpsc::Receiver<Value>,
    pub seen: Vec<Value>,
}

pub fn friend_exe() -> String {
    std::env::var("CARGO_BIN_EXE_e2e_friend")
        .expect("e2e_friend is not built: build with --features e2e")
}

impl Friend {
    pub fn spawn(front: &Front, key_dir: &Path) -> Friend {
        // The friend and its console helper start in the scratch directory, so nothing they create
        // lands in the repository.
        let mut child = Command::new(friend_exe())
            .current_dir(key_dir.parent().unwrap_or(key_dir))
            .env("DT_E2E_ROOT", &front.root_pem)
            .env("DT_E2E_ADDR", front.addr.to_string())
            .env("DT_E2E_KEY_DIR", key_dir)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .spawn()
            .expect("e2e_friend starts");
        let stdout = child.stdout.take().unwrap();
        let stdin = child.stdin.take();
        let (send, events) = mpsc::channel();
        std::thread::spawn(move || {
            for line in BufReader::new(stdout).lines().map_while(Result::ok) {
                if let Ok(value) = serde_json::from_str(&line) {
                    let _ = send.send(value);
                }
            }
        });
        Friend {
            child,
            stdin,
            events,
            seen: Vec::new(),
        }
    }

    /// The next event named `name`, within `limit`; earlier events stay in `seen`.
    pub fn expect(&mut self, name: &str, limit: Duration) -> Value {
        self.expect_where(name, limit, |_| true)
    }

    /// The next event named `name` that `accept` takes, within `limit`.
    pub fn expect_where(
        &mut self,
        name: &str,
        limit: Duration,
        accept: impl Fn(&Value) -> bool,
    ) -> Value {
        let until = Instant::now() + limit;
        loop {
            let left = until.saturating_duration_since(Instant::now());
            match self.events.recv_timeout(left) {
                Ok(event) => {
                    self.seen.push(event.clone());
                    if event["event"] == name && accept(&event) {
                        return event;
                    }
                }
                Err(_) => panic!(
                    "no {name} event from the friend in {limit:?}; saw {:?}",
                    self.seen
                ),
            }
        }
    }

    pub fn say(&mut self, line: &str) {
        let stdin = self.stdin.as_mut().expect("stdin is open");
        writeln!(stdin, "{line}").unwrap();
        stdin.flush().unwrap();
    }

    /// Has the friend write its action journal (`journal`) or its findings PDF (`report`) to `path`.
    pub fn save(&mut self, what: &str, path: &Path) {
        self.say(&format!("{what} {}", path.display()));
        let saved = self.expect_where("saved", Duration::from_secs(30), |event| {
            event["what"] == what
        });
        assert!(saved["error"].is_null(), "the friend's {what}: {saved}");
    }

    /// Ends the process now, as a crash would.
    pub fn kill(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }

    pub fn wait_exit(&mut self, limit: Duration) -> bool {
        let until = Instant::now() + limit;
        while Instant::now() < until {
            if let Ok(Some(status)) = self.child.try_wait() {
                return status.success();
            }
            std::thread::sleep(Duration::from_millis(50));
        }
        false
    }
}

impl Drop for Friend {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

/// A byte stream under a WebSocket: plain TCP straight to the relay, or TLS through the front.
trait Io: AsyncRead + AsyncWrite + Unpin + Send {}
impl<T: AsyncRead + AsyncWrite + Unpin + Send> Io for T {}
type Socket = WebSocketStream<Box<dyn Io>>;

/// How a socket reaches the relay.
#[derive(Clone, Copy)]
pub enum Route<'a> {
    Direct(SocketAddr),
    Front(&'a Front),
}

/// Opens a socket, trying again when the connection itself fails: the first connection to a relay
/// that WSL has only just started can be reset before any HTTP is read.
async fn open_socket(
    route: Route<'_>,
    path: &str,
    headers: &[(&str, &str)],
) -> Result<Socket, tokio_tungstenite::tungstenite::Error> {
    let mut tries = 0;
    loop {
        match open_socket_once(route, path, headers).await {
            Err(tokio_tungstenite::tungstenite::Error::Io(_)) if tries < 5 => {
                tries += 1;
                tokio::time::sleep(Duration::from_millis(300)).await;
            }
            result => return result,
        }
    }
}

async fn open_socket_once(
    route: Route<'_>,
    path: &str,
    headers: &[(&str, &str)],
) -> Result<Socket, tokio_tungstenite::tungstenite::Error> {
    let (stream, url): (Box<dyn Io>, String) = match route {
        Route::Direct(addr) => (
            Box::new(TcpStream::connect(addr).await.unwrap()),
            format!("ws://{addr}{path}"),
        ),
        Route::Front(front) => {
            let tcp = TcpStream::connect(front.addr).await.unwrap();
            let tls = front
                .connector()
                .connect(ServerName::try_from("localhost").unwrap(), tcp)
                .await
                .expect("TLS to the front");
            (Box::new(tls), format!("wss://localhost{path}"))
        }
    };
    let mut request = url.into_client_request().unwrap();
    for (name, value) in headers {
        request.headers_mut().insert(
            HeaderName::from_bytes(name.as_bytes()).unwrap(),
            value.parse().unwrap(),
        );
    }
    client_async(request, stream)
        .await
        .map(|(socket, _)| socket)
}

/// The next thing on a socket, decoded as the caller's reader decodes it.
pub enum Next<T> {
    Body(T),
    Closed(Option<u16>),
    Gone,
    Quiet,
}

fn exec_id() -> ExecId {
    ExecId(rand::random())
}

/// A dashboard socket on the relay, with the Origin and Access token a browser would carry. It
/// keeps what it was told (the action log, session summaries, execution answers) and answers pings
/// and catch-up pages as the page does.
pub struct Dashboard {
    socket: Socket,
    next_request: u64,
    pub log: Vec<LogEntry>,
    pub sessions: HashMap<SessionId, SessionSummary>,
    pub state: Option<State>,
    pub answers: Vec<ExecAnswer>,
    pub trace: Vec<String>,
    /// The newest replica view the relay sent for each session.
    pub views: HashMap<SessionId, ViewSnapshot>,
    /// Every command this dashboard sent, with the session it named.
    pub issued: Vec<(SessionId, ExecId)>,
    /// The action log of each session separately; `log` holds all of them together.
    pub logs: HashMap<SessionId, Vec<LogEntry>>,
    pub console_states: HashMap<SessionId, ConsoleState>,
    /// Console output in the order it arrived: session, first offset and text.
    pub console_chunks: Vec<(SessionId, u64, String)>,
}

impl Dashboard {
    /// Upgrades the operator socket and sends no hello.
    pub async fn open(
        route: Route<'_>,
        token: &str,
    ) -> Result<Dashboard, tokio_tungstenite::tungstenite::Error> {
        let origin = operator_origin();
        let headers = [
            ("origin", origin.as_str()),
            ("cf-access-jwt-assertion", token),
        ];
        let socket = open_socket(route, "/operator/ws", &headers).await?;
        Ok(Dashboard {
            socket,
            next_request: 17,
            log: Vec::new(),
            sessions: HashMap::new(),
            state: None,
            answers: Vec::new(),
            trace: Vec::new(),
            views: HashMap::new(),
            issued: Vec::new(),
            logs: HashMap::new(),
            console_states: HashMap::new(),
            console_chunks: Vec::new(),
        })
    }

    pub async fn connect(relay: SocketAddr, token: &str) -> Dashboard {
        Dashboard::connect_on(Route::Direct(relay), token).await
    }

    pub async fn connect_on(route: Route<'_>, token: &str) -> Dashboard {
        let mut dashboard = Dashboard::open(route, token)
            .await
            .expect("operator upgrade");
        dashboard.hello().await;
        dashboard
    }

    pub async fn hello(&mut self) {
        self.send(OperatorToRelay::Hello(OperatorHello {
            wire: WIRE_VERSION,
            actor: ClientActor::Operator,
            client: "e2e driver test".into(),
        }))
        .await;
        self.receive_until(|body| body.kind() == "state").await;
    }

    pub async fn send(&mut self, body: OperatorToRelay) {
        let frame = envelope::encode(&body).unwrap();
        self.socket
            .send(Message::Text(frame.as_str().to_owned().into()))
            .await
            .unwrap();
    }

    fn observe(&mut self, body: &RelayToOperator) -> Option<OperatorToRelay> {
        self.trace.push(body.kind().to_owned());
        match body {
            RelayToOperator::State(state) => {
                for session in &state.sessions {
                    self.sessions.insert(session.session_id, session.clone());
                }
                self.state = Some(state.clone());
            }
            RelayToOperator::SessionState(state) => {
                self.sessions
                    .insert(state.session.session_id, state.session.clone());
            }
            RelayToOperator::Lifecycle(event) => {
                if let Some(session) = self.sessions.get_mut(&event.session_id) {
                    session.lifecycle = event.lifecycle.clone();
                }
            }
            RelayToOperator::Action(update) => {
                self.log.push(update.entry.clone());
                self.logs
                    .entry(update.session_id)
                    .or_default()
                    .push(update.entry.clone());
            }
            RelayToOperator::ExecState(Scoped { body, .. }) => {
                self.answers.extend(body.answers.iter().cloned());
            }
            RelayToOperator::ViewSnapshot(Scoped { session_id, body }) => {
                self.views.insert(*session_id, body.clone());
            }
            RelayToOperator::ConsoleState(Scoped { session_id, body }) => {
                self.console_states.insert(*session_id, body.clone());
            }
            RelayToOperator::ConsoleOutput(output) => self.console_chunks.push((
                output.session_id,
                output.offset,
                output.data.as_str().to_owned(),
            )),
            RelayToOperator::CatchupPage(page) => {
                let (session_id, stream, through) = match page {
                    CatchupPage::Actions {
                        session_id,
                        to,
                        entries,
                        ..
                    } => {
                        self.log.extend(entries.iter().cloned());
                        self.logs
                            .entry(*session_id)
                            .or_default()
                            .extend(entries.iter().cloned());
                        (*session_id, Stream::Actions, *to)
                    }
                    CatchupPage::Console {
                        session_id,
                        from,
                        to,
                        data,
                        ..
                    } => {
                        self.console_chunks
                            .push((*session_id, *from, data.as_str().to_owned()));
                        (*session_id, Stream::Console, *to)
                    }
                };
                return Some(OperatorToRelay::CatchupAck(CatchupAck {
                    session_id,
                    stream,
                    through,
                }));
            }
            RelayToOperator::Ping(ping) => return Some(OperatorToRelay::Pong(ping.clone())),
            _ => {}
        }
        None
    }

    /// The next frame within `limit`; pings and catch-up pages are answered on the way.
    pub async fn next(&mut self, limit: Duration) -> Next<RelayToOperator> {
        let until = tokio::time::Instant::now() + limit;
        loop {
            let message = match tokio::time::timeout_at(until, self.socket.next()).await {
                Err(_) => return Next::Quiet,
                Ok(None | Some(Err(_))) => return Next::Gone,
                Ok(Some(Ok(message))) => message,
            };
            match message {
                Message::Text(text) => {
                    let body =
                        envelope::decode::<RelayToOperator>(RelayToOperator::LINK, text.as_str())
                            .unwrap()
                            .body;
                    if let Some(reply) = self.observe(&body) {
                        self.send(reply).await;
                    }
                    return Next::Body(body);
                }
                Message::Close(frame) => {
                    return Next::Closed(frame.map(|frame| u16::from(frame.code)))
                }
                _ => {}
            }
        }
    }

    /// Reads frames until `ready` holds of everything the dashboard has been told.
    pub async fn wait(&mut self, what: &str, limit: Duration, ready: impl Fn(&Dashboard) -> bool) {
        let until = Instant::now() + limit;
        while !ready(self) {
            match self
                .next(until.saturating_duration_since(Instant::now()))
                .await
            {
                Next::Body(_) => {}
                Next::Closed(code) => {
                    panic!("operator socket closed ({code:?}) waiting for {what}")
                }
                Next::Gone => panic!("operator socket dropped waiting for {what}"),
                Next::Quiet => panic!("nothing for {what} in {limit:?}; saw {:?}", self.trace),
            }
        }
    }

    /// Like `wait`, but says why it gave up instead of panicking.
    pub async fn try_wait(
        &mut self,
        limit: Duration,
        ready: impl Fn(&Dashboard) -> bool,
    ) -> Result<(), String> {
        let until = Instant::now() + limit;
        while !ready(self) {
            match self
                .next(until.saturating_duration_since(Instant::now()))
                .await
            {
                Next::Body(_) => {}
                Next::Closed(code) => return Err(format!("operator socket closed ({code:?})")),
                Next::Gone => return Err("operator socket dropped".into()),
                Next::Quiet => return Err(format!("nothing in {limit:?}")),
            }
        }
        Ok(())
    }

    /// Frames are read until `wanted` accepts one, for at most 15 seconds.
    pub async fn receive_until(
        &mut self,
        mut wanted: impl FnMut(&RelayToOperator) -> bool,
    ) -> RelayToOperator {
        let until = Instant::now() + Duration::from_secs(15);
        loop {
            match self
                .next(until.saturating_duration_since(Instant::now()))
                .await
            {
                Next::Body(body) if wanted(&body) => return body,
                Next::Body(_) => {}
                Next::Closed(frame) => panic!("operator socket closed: {frame:?}"),
                Next::Gone => panic!("operator socket dropped"),
                Next::Quiet => panic!(
                    "the wanted operator frame did not arrive; saw {:?}",
                    self.trace
                ),
            }
        }
    }

    pub async fn request(&mut self, op: RequestOp) -> ReplyOutcome {
        let request_id = self.next_request;
        self.next_request += 1;
        self.send(OperatorToRelay::Request(Request { request_id, op }))
            .await;
        match self
            .receive_until(
                |body| matches!(body, RelayToOperator::Reply(reply) if reply.request_id == request_id),
            )
            .await
        {
            RelayToOperator::Reply(reply) => reply.outcome,
            _ => unreachable!(),
        }
    }

    pub async fn new_person(&mut self) -> support_wire::ids::ConnectionId {
        let ReplyOutcome::Ok { value } = self
            .request(RequestOp::AddConnection {
                name: "E2E person".into(),
                notes: "".into(),
            })
            .await
        else {
            panic!("could not add a connection")
        };
        serde_json::from_value::<Connection>(value.as_value().clone())
            .unwrap()
            .id
    }

    /// Follows `session` from `log_index`: the relay catches the dashboard up, then streams live.
    pub async fn subscribe(&mut self, session: SessionId, log_index: Option<u64>) -> SessionState {
        self.send(OperatorToRelay::Subscribe(Subscribe {
            session_id: session,
            cursors: DashboardCursors {
                log_index,
                ..Default::default()
            },
        }))
        .await;
        match self
            .receive_until(|body| {
                matches!(body, RelayToOperator::SessionState(state) if state.session.session_id == session)
            })
            .await
        {
            RelayToOperator::SessionState(state) => state,
            _ => unreachable!(),
        }
    }

    pub async fn invoke(&mut self, session: SessionId, command: &str, args: &[&str]) -> ExecId {
        let exec = exec_id();
        self.invoke_with(session, exec, command, args).await;
        exec
    }

    /// Sends a command under an execution id the caller chose, as a resend does.
    pub async fn invoke_with(
        &mut self,
        session: SessionId,
        exec: ExecId,
        command: &str,
        args: &[&str],
    ) {
        self.issued.push((session, exec));
        self.send(OperatorToRelay::Invoke(Invoke {
            exec_id: exec,
            session_id: session,
            command: command.into(),
            args: args.iter().map(|arg| (*arg).into()).collect(),
            view: None,
            expires_ms: command
                .starts_with("ui.")
                .then(|| now_ms() + support_wire::exec::CLICK_MAX_AGE_MS),
        }))
        .await;
    }

    pub async fn set_keep_awake(&mut self, session: SessionId, on: bool) -> ExecId {
        let exec = exec_id();
        self.issued.push((session, exec));
        self.send(OperatorToRelay::KeepAwake(Scoped {
            session_id: session,
            body: KeepAwake { exec_id: exec, on },
        }))
        .await;
        exec
    }

    /// Sends a replica click on the view the relay last showed this dashboard.
    pub async fn click(&mut self, session: SessionId, command: &str) -> ExecId {
        let view = self.views.get(&session).map(|snapshot| ViewRef {
            generation: snapshot.generation,
            version: snapshot.version,
        });
        self.click_naming(session, command, view).await
    }

    /// Sends a replica click that names a snapshot, which may be older than the current one.
    pub async fn click_naming(
        &mut self,
        session: SessionId,
        command: &str,
        view: Option<ViewRef>,
    ) -> ExecId {
        let exec = exec_id();
        self.issued.push((session, exec));
        self.send(OperatorToRelay::Invoke(Invoke {
            exec_id: exec,
            session_id: session,
            command: command.into(),
            args: Vec::new(),
            view,
            expires_ms: command
                .starts_with("ui.")
                .then(|| now_ms() + support_wire::exec::CLICK_MAX_AGE_MS),
        }))
        .await;
        exec
    }

    /// Runs a saved script on `session`, naming `machine` as the machine it is meant for.
    pub async fn script_run(
        &mut self,
        session: SessionId,
        machine: Fingerprint,
        script: ScriptId,
    ) -> ExecId {
        let exec = exec_id();
        self.issued.push((session, exec));
        self.send(OperatorToRelay::ScriptRun(ScriptRun {
            exec_id: exec,
            session_id: session,
            machine,
            script_id: script,
            version: 1,
            console: self.script_console(session),
            expires_ms: now_ms() + support_wire::limits::SCRIPT_RUN_VALID_MS,
            params: Default::default(),
        }))
        .await;
        exec
    }

    /// Saves a script as the editor does and returns it as the relay stored it.
    pub async fn save_script(&mut self, draft: ScriptDraft) -> Script {
        let ReplyOutcome::Ok { value } =
            self.request(RequestOp::SaveScript { script: draft }).await
        else {
            panic!("the relay refused to save the script")
        };
        serde_json::from_value(value.as_value().clone()).expect("the saved script reads back")
    }

    /// Sends a run exactly as given, so a test can resend one under its execution id.
    /// The console this dashboard last saw for `session`, as a Run button names it.
    pub fn script_console(&self, session: SessionId) -> ScriptConsole {
        let state = self.console_states.get(&session);
        ScriptConsole {
            id: state
                .and_then(|state| state.console_id)
                .unwrap_or(ConsoleId([0; 16])),
            epoch: state.map_or(0, |state| state.epoch),
        }
    }

    pub async fn send_script_run(&mut self, run: ScriptRun) -> ExecId {
        let exec = run.exec_id;
        self.issued.push((run.session_id, exec));
        self.send(OperatorToRelay::ScriptRun(run)).await;
        exec
    }

    /// Types `text` into the session's console at the epoch this dashboard last saw.
    pub async fn type_text(&mut self, session: SessionId, text: &str) {
        let epoch = self.console_states.get(&session).map_or(0, |s| s.epoch);
        self.send(OperatorToRelay::ConsoleInput(ConsoleType {
            session_id: session,
            epoch,
            data: text.into(),
        }))
        .await;
    }

    /// Interrupts the line `target` that is running in `epoch`.
    pub async fn interrupt(&mut self, session: SessionId, epoch: u64, target: ActionId) -> ExecId {
        let exec = exec_id();
        self.issued.push((session, exec));
        self.send(OperatorToRelay::ConsoleSignal(Scoped {
            session_id: session,
            body: ConsoleSignal {
                exec_id: exec,
                target_action_id: target,
                epoch,
                signal: Signal::Interrupt,
            },
        }))
        .await;
        exec
    }

    /// The console text this dashboard holds for the session, in offset order.
    pub fn console_text(&self, session: SessionId) -> String {
        let mut chunks: Vec<_> = self
            .console_chunks
            .iter()
            .filter(|(owner, ..)| *owner == session)
            .collect();
        chunks.sort_by_key(|(_, offset, _)| *offset);
        chunks.iter().map(|(.., text)| text.as_str()).collect()
    }

    /// Where the arrival order breaks the offsets: each chunk must start where the last ended.
    pub fn console_breaks(&self, session: SessionId) -> Vec<String> {
        let (mut breaks, mut end) = (Vec::new(), None::<u64>);
        for (_, offset, text) in self.console_chunks.iter().filter(|c| c.0 == session) {
            if end.is_some_and(|end| end != *offset) {
                breaks.push(format!("offset {offset} after a chunk ending at {end:?}"));
            }
            end = Some(offset + text.len() as u64);
        }
        breaks
    }

    /// The newest log index this dashboard holds.
    pub fn cursor(&self) -> u64 {
        self.log
            .iter()
            .map(|entry| entry.log_index)
            .max()
            .unwrap_or(0)
    }

    /// The versions of one command's action row this dashboard has been told, oldest first.
    pub fn rows(&self, exec: ExecId) -> Vec<ActionRecord> {
        self.log
            .iter()
            .filter_map(|entry| match &entry.row {
                LogRow::Action(record) if record.exec_id == Some(exec) => Some(record.clone()),
                _ => None,
            })
            .collect()
    }

    /// Waits for a version of the command's row that `ready` accepts.
    pub async fn wait_row(
        &mut self,
        exec: ExecId,
        what: &str,
        limit: Duration,
        ready: impl Fn(&ActionRecord) -> bool,
    ) -> ActionRecord {
        self.wait(what, limit, |dashboard| {
            dashboard.rows(exec).iter().any(&ready)
        })
        .await;
        self.rows(exec).into_iter().find(|row| ready(row)).unwrap()
    }

    /// Waits for the session's summary to satisfy `ready`.
    pub async fn wait_session(
        &mut self,
        session: SessionId,
        what: &str,
        limit: Duration,
        ready: impl Fn(&SessionSummary) -> bool,
    ) -> SessionSummary {
        self.wait(what, limit, |dashboard| {
            dashboard.sessions.get(&session).is_some_and(&ready)
        })
        .await;
        self.sessions[&session].clone()
    }

    /// Keeps reading, and answering pings, for `limit`; the socket must stay up.
    pub async fn pump_for(&mut self, limit: Duration) {
        let until = Instant::now() + limit;
        loop {
            match self
                .next(until.saturating_duration_since(Instant::now()))
                .await
            {
                Next::Body(_) => {}
                Next::Quiet => return,
                Next::Closed(code) => panic!("operator socket closed ({code:?}) while waiting"),
                Next::Gone => panic!("operator socket dropped while waiting"),
            }
        }
    }

    /// The next close frame, or what ended the socket instead, within `limit`.
    pub async fn close_within(&mut self, limit: Duration) -> Next<()> {
        let until = Instant::now() + limit;
        loop {
            match self
                .next(until.saturating_duration_since(Instant::now()))
                .await
            {
                Next::Body(_) => {}
                Next::Closed(code) => return Next::Closed(code),
                Next::Gone => return Next::Gone,
                Next::Quiet => return Next::Quiet,
            }
        }
    }
}

/// A friend's identity as the relay checks it, which a test holds so it can sign as that machine.
pub struct Machine {
    pub key: Ed25519KeyPair,
    pub instance: InstanceId,
    pub boot_ms: u64,
    pub sealing: SealingKey,
}

impl Machine {
    pub fn from_seed(seed: [u8; 32]) -> Machine {
        let sealing = ring::agreement::EphemeralPrivateKey::generate(
            &ring::agreement::ECDH_P256,
            &ring::rand::SystemRandom::new(),
        )
        .unwrap()
        .compute_public_key()
        .unwrap();
        Machine {
            key: Ed25519KeyPair::from_seed_unchecked(&seed).unwrap(),
            instance: InstanceId(rand::random()),
            boot_ms: 1,
            sealing: SealingKey(sealing.as_ref().try_into().unwrap()),
        }
    }

    pub fn hello(&self, resume: Option<support_wire::ids::ResumeToken>) -> AppHello {
        AppHello {
            wire: WIRE_VERSION,
            app_version: "e2e raw friend".into(),
            machine_key: support_wire::ids::MachineKey(
                self.key.public_key().as_ref().try_into().unwrap(),
            ),
            instance_id: self.instance,
            boot_ms: self.boot_ms,
            resume,
            sealing_key: SealingKey(self.sealing.0),
        }
    }
}

/// A socket on the friend endpoint that the test drives frame by frame, as a hostile or replaying
/// friend would.
pub struct RawSocket {
    socket: Socket,
}

impl RawSocket {
    pub async fn friend(route: Route<'_>) -> RawSocket {
        RawSocket {
            socket: open_socket(route, "/friend/ws", &[])
                .await
                .expect("friend upgrade"),
        }
    }

    pub async fn send_text(&mut self, text: String) {
        // The relay may close on the first bytes of a large frame, so a failed send is not an error.
        let _ = self.socket.send(Message::Text(text.into())).await;
    }

    /// A masked text frame whose header declares `declared` bytes of which only `sent` follow. The
    /// relay refuses on the header; sending the rest would let a TCP reset overtake its close frame.
    pub async fn send_declared(&mut self, declared: usize, sent: usize) {
        let mut frame = vec![0x81, 0x80 | 127];
        frame.extend_from_slice(&(declared as u64).to_be_bytes());
        frame.extend_from_slice(&[0; 4]);
        frame.extend(std::iter::repeat_n(b'x', sent));
        let stream = self.socket.get_mut();
        let _ = stream.write_all(&frame).await;
        let _ = stream.flush().await;
    }

    pub async fn send<B: Body>(&mut self, body: &B) {
        // App messages have no direct encoder (the app filters them), so the envelope is built here.
        let envelope = envelope::Envelope {
            v: WIRE_VERSION,
            ch: body.channel(),
            body,
        };
        self.send_text(serde_json::to_string(&envelope).unwrap())
            .await;
    }

    pub async fn next(&mut self, limit: Duration) -> Next<RelayToApp> {
        let until = tokio::time::Instant::now() + limit;
        loop {
            let message = match tokio::time::timeout_at(until, self.socket.next()).await {
                Err(_) => return Next::Quiet,
                Ok(None | Some(Err(_))) => return Next::Gone,
                Ok(Some(Ok(message))) => message,
            };
            match message {
                Message::Text(text) => {
                    let frame = envelope::decode::<RelayToApp>(RelayToApp::LINK, text.as_str());
                    return Next::Body(
                        frame
                            .expect("the relay sends a frame the app can read")
                            .body,
                    );
                }
                Message::Close(frame) => {
                    return Next::Closed(frame.map(|frame| u16::from(frame.code)))
                }
                _ => {}
            }
        }
    }

    /// Reads until the relay closes the socket; the close code, or `None` if it ended another way.
    pub async fn close_code(&mut self, limit: Duration) -> Option<u16> {
        let until = Instant::now() + limit;
        loop {
            match self
                .next(until.saturating_duration_since(Instant::now()))
                .await
            {
                Next::Body(_) => {}
                Next::Closed(code) => return code,
                Next::Gone | Next::Quiet => return None,
            }
        }
    }

    /// Reads until a frame of `kind` arrives.
    pub async fn expect(&mut self, kind: &str, limit: Duration) -> RelayToApp {
        let until = Instant::now() + limit;
        loop {
            match self
                .next(until.saturating_duration_since(Instant::now()))
                .await
            {
                Next::Body(body) if body.kind() == kind => return body,
                Next::Body(_) => {}
                Next::Closed(code) => panic!("relay closed ({code:?}) before {kind}"),
                Next::Gone => panic!("socket dropped before {kind}"),
                Next::Quiet => panic!("no {kind} from the relay in {limit:?}"),
            }
        }
    }

    /// Hello, then the proof signed by `signer`, which is `machine.key` unless a test lies.
    pub async fn hello_and_prove(&mut self, hello: AppHello, signer: &Ed25519KeyPair) {
        self.send(&AppToRelay::Hello(hello)).await;
        let RelayToApp::Challenge(challenge) =
            self.expect("challenge", Duration::from_secs(10)).await
        else {
            unreachable!()
        };
        self.send(&AppToRelay::Proof(Proof {
            signature: support_wire::ids::Signature(
                signer.sign(&challenge.nonce.0).as_ref().try_into().unwrap(),
            ),
        }))
        .await;
    }
}

/// The wall clock in milliseconds, as an issuer stamps a run's expiry.
pub fn now_ms() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default()
        .as_millis() as u64
}
