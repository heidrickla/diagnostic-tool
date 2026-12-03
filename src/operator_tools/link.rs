//! The adapter's socket on the relay's `/operator/ws`, and the shared view the tools read. The
//! socket task feeds every frame to the mirror and sends what the mirror and the tools hand it; a
//! dropped link is opened again with a token read afresh, and the mirror resends what it holds.
use std::future::pending;
use std::sync::{Arc, Mutex, MutexGuard};
use std::time::{Duration, Instant};

use futures_util::{SinkExt, StreamExt};
use rustls::{ClientConfig, RootCertStore};
use support_wire::{
    envelope::close,
    exec::ExecState,
    ids::{ExecId, SessionId},
    limits,
    request::RequestOp,
};
use tokio::net::TcpStream;
use tokio::sync::{mpsc, watch};
use tokio_rustls::TlsConnector;
use tokio_tungstenite::{
    client_async_with_config,
    tungstenite::{
        client::IntoClientRequest,
        http::{HeaderName, HeaderValue},
        protocol::WebSocketConfig,
        Error as WsError, Message,
    },
};

use super::access::{Credential, TokenSource};
use super::mirror::Mirror;

/// A link with no frame for this long is dead; the relay pings every 15 s.
const LINK_DEAD: Duration = Duration::from_secs(limits::LINK_DEAD_SECONDS);

/// The relay link the tools share. Cloning shares the same link.
#[derive(Clone)]
pub struct Relay {
    inner: Arc<Inner>,
}

struct Inner {
    mirror: Mutex<Mirror>,
    /// The current socket's send queue, or why there is none.
    outbox: Mutex<Result<mpsc::UnboundedSender<String>, String>>,
    changed: watch::Sender<u64>,
}

impl Default for Relay {
    fn default() -> Self {
        Self::new()
    }
}

impl Relay {
    /// A link with no socket yet.
    pub fn new() -> Relay {
        Relay {
            inner: Arc::new(Inner {
                mirror: Mutex::new(Mirror::new()),
                outbox: Mutex::new(Err("not connected to the relay yet".into())),
                changed: watch::Sender::new(0),
            }),
        }
    }

    /// Starts the socket task: it connects, and connects again whenever the link drops.
    pub fn connect(config: Config) -> Relay {
        let relay = Relay::new();
        tokio::spawn(run(relay.clone(), config));
        relay
    }

    fn mirror(&self) -> MutexGuard<'_, Mirror> {
        self.inner.mirror.lock().unwrap_or_else(|e| e.into_inner())
    }

    fn outbox(&self) -> MutexGuard<'_, Result<mpsc::UnboundedSender<String>, String>> {
        self.inner.outbox.lock().unwrap_or_else(|e| e.into_inner())
    }

    fn touched(&self) {
        self.inner.changed.send_modify(|count| *count += 1);
    }

    /// A new socket sends hello and subscribes before any execution can be admitted.
    pub(crate) fn attach(&self, outbox: mpsc::UnboundedSender<String>) {
        let mut slot = self.outbox();
        let frames = self.mirror().resume();
        for frame in std::iter::once(Mirror::hello()).chain(frames) {
            let _ = outbox.send(frame);
        }
        *slot = Ok(outbox);
        drop(slot);
        self.touched();
    }

    pub(crate) fn detach(&self, why: impl Into<String>) {
        let mut outbox = self.outbox();
        self.mirror().reset_link();
        *outbox = Err(why.into());
        drop(outbox);
        self.touched();
    }

    pub(super) fn follow(&self, session: SessionId) {
        let outbox = self.outbox();
        let Some(frame) = self.mirror().follow(session) else {
            return;
        };
        if let Ok(sender) = &*outbox {
            let _ = sender.send(frame);
        }
    }

    /// Takes in one frame the relay sent and sends what it calls for.
    pub(crate) fn receive(&self, text: &str) -> Result<(), String> {
        let replies = self.mirror().apply(text);
        self.touched();
        for frame in replies? {
            self.send(frame)?;
        }
        Ok(())
    }

    pub(super) fn request(&self, op: RequestOp) -> Result<u64, String> {
        let (id, frame) = self.mirror().request(op)?;
        self.send(frame)?;
        Ok(id)
    }

    pub(super) fn console_line(&self, session: SessionId, line: &str) -> Result<u64, String> {
        let (epoch, frame) = self.mirror().console_line(session, line)?;
        self.send(frame)?;
        Ok(epoch)
    }

    fn send(&self, frame: String) -> Result<(), String> {
        match &*self.outbox() {
            Ok(outbox) => outbox
                .send(frame)
                .map_err(|_| "the relay link closed".to_owned()),
            Err(why) => Err(why.clone()),
        }
    }

    /// Why no socket is open, or `None` while one is.
    pub fn down(&self) -> Option<String> {
        self.outbox().as_ref().err().cloned()
    }

    pub fn with<T>(&self, read: impl FnOnce(&mut Mirror) -> T) -> T {
        read(&mut self.mirror())
    }

    pub(super) fn submit(
        &self,
        build: impl FnOnce(&mut Mirror) -> Result<ExecId, String>,
    ) -> Result<ExecId, String> {
        let exec = build(&mut self.mirror())?;
        self.touched();
        Ok(exec)
    }

    pub(super) fn try_outbound(
        &self,
        queue: &mut mpsc::UnboundedReceiver<String>,
        now: impl Fn() -> Instant,
    ) -> Result<Option<String>, mpsc::error::TryRecvError> {
        match queue.try_recv() {
            Ok(frame) => return Ok(Some(frame)),
            Err(mpsc::error::TryRecvError::Empty) => {}
            Err(error) => return Err(error),
        }
        let (frame, ended) = self.mirror().next_command(now);
        if ended {
            self.touched();
        }
        Ok(frame)
    }

    pub(super) async fn next_outbound(
        &self,
        queue: &mut mpsc::UnboundedReceiver<String>,
    ) -> Option<String> {
        let mut changed = self.inner.changed.subscribe();
        loop {
            if let Some(frame) = self.try_outbound(queue, Instant::now).ok()? {
                return Some(frame);
            }
            let deadline = self.mirror().delivery_deadline();
            tokio::select! {
                frame = queue.recv() => return frame,
                _ = changed.changed() => {},
                _ = wait_until(deadline) => {},
            }
        }
    }

    pub(super) async fn wait_for_execution(
        &self,
        exec: ExecId,
        limit: Duration,
    ) -> Option<ExecState> {
        /// Holds the caller's claim on the answer until this wait ends, also when it is dropped.
        struct Awaiting<'a>(&'a Relay, ExecId);
        impl Drop for Awaiting<'_> {
            fn drop(&mut self) {
                self.0.mirror().release_execution(self.1);
            }
        }
        self.mirror().await_execution(exec);
        let _awaiting = Awaiting(self, exec);
        self.wait(limit, |mirror| {
            if mirror.expire_unsent(Instant::now()) {
                self.touched();
            }
            mirror
                .answer(exec)
                .filter(|state| state.is_final())
                .cloned()
        })
        .await
    }

    /// Waits up to `limit` for `ready` to find what it looks for in the mirror.
    pub async fn wait<T>(
        &self,
        limit: Duration,
        mut ready: impl FnMut(&mut Mirror) -> Option<T>,
    ) -> Option<T> {
        let mut changed = self.inner.changed.subscribe();
        let until = tokio::time::Instant::now() + limit;
        loop {
            if let Some(found) = ready(&mut self.mirror()) {
                return Some(found);
            }
            if tokio::time::timeout_at(until, changed.changed())
                .await
                .is_err()
            {
                return ready(&mut self.mirror());
            }
        }
    }
}

async fn wait_until(deadline: Option<Instant>) {
    match deadline {
        Some(at) => tokio::time::sleep_until(at.into()).await,
        None => pending::<()>().await,
    }
}

/// Where the relay is and how the adapter proves who it is.
pub struct Config {
    endpoint: Endpoint,
    tokens: Arc<dyn TokenSource>,
}

impl Config {
    /// The relay at `origin` (an https origin with no path, from the adapter's configuration),
    /// with the token source this build uses.
    pub fn new(origin: &str) -> Result<Config, String> {
        let endpoint = Endpoint::new(origin)?;
        #[cfg(feature = "e2e")]
        let endpoint = endpoint.with_e2e(crate::support_client::e2e::Overrides::from_env()?)?;
        #[cfg(feature = "e2e")]
        if let Some(token) = super::access::TestToken::from_env() {
            return Ok(Config {
                endpoint,
                tokens: Arc::new(token),
            });
        }
        Ok(Config {
            endpoint,
            tokens: Arc::new(super::access::AccessClient::new(origin)),
        })
    }
}

struct Endpoint {
    host: String,
    url: String,
    tls: Arc<ClientConfig>,
    #[cfg(feature = "e2e")]
    address: Option<std::net::SocketAddr>,
}

impl Endpoint {
    fn new(origin: &str) -> Result<Endpoint, String> {
        crate::site_rules::check_support_endpoint(origin)?;
        let host = origin
            .strip_prefix("https://")
            .ok_or("the relay origin is not https")?;
        let roots = RootCertStore::from_iter(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
        Ok(Endpoint {
            host: host.to_owned(),
            url: format!("wss://{host}/operator/ws"),
            tls: tls_config(roots),
            #[cfg(feature = "e2e")]
            address: None,
        })
    }

    // The test front's root and address apply to the localhost origin only, as for the friend.
    #[cfg(feature = "e2e")]
    fn with_e2e(
        mut self,
        overrides: crate::support_client::e2e::Overrides,
    ) -> Result<Endpoint, String> {
        if self.host != "localhost" && (overrides.root.is_some() || overrides.address.is_some()) {
            return Err("test overrides need the localhost origin".into());
        }
        if let Some(root) = overrides.root {
            let mut roots = RootCertStore::empty();
            roots.add(root).map_err(|e| e.to_string())?;
            self.tls = tls_config(roots);
        }
        self.address = overrides.address;
        Ok(self)
    }

    async fn tcp(&self) -> std::io::Result<TcpStream> {
        #[cfg(feature = "e2e")]
        if let Some(address) = self.address {
            return TcpStream::connect(address).await;
        }
        TcpStream::connect((self.host.as_str(), 443)).await
    }

    /// The upgrade, with the Access token in the header the edge reads and no `Origin`: the
    /// relay tells the agent from a browser by that and its hello.
    async fn open(&self, credential: &Credential) -> Result<Socket, Ended> {
        let tcp = self
            .tcp()
            .await
            .map_err(|e| Ended::Dropped(e.to_string()))?;
        let name = rustls::pki_types::ServerName::try_from(self.host.clone())
            .map_err(|e| Ended::Dropped(e.to_string()))?;
        let tls = TlsConnector::from(self.tls.clone())
            .connect(name, tcp)
            .await
            .map_err(|e| Ended::Dropped(format!("TLS: {e}")))?;
        let mut request = self
            .url
            .as_str()
            .into_client_request()
            .map_err(|e| Ended::Dropped(e.to_string()))?;
        let mut value = HeaderValue::from_str(credential.value())
            .map_err(|_| Ended::Refused("the Access token is not a header value".into()))?;
        value.set_sensitive(true);
        request
            .headers_mut()
            .insert(HeaderName::from_static(credential.header()), value);
        let config = WebSocketConfig::default()
            .max_message_size(Some(limits::MESSAGE_MAX))
            .max_frame_size(Some(limits::MESSAGE_MAX));
        match client_async_with_config(request, tls, Some(config)).await {
            Ok((socket, _)) => Ok(socket),
            Err(WsError::Http(response)) if matches!(response.status().as_u16(), 401 | 403) => {
                Err(Ended::Refused(format!(
                    "the relay refused the upgrade with HTTP {}",
                    response.status().as_u16()
                )))
            }
            Err(error) => Err(Ended::Dropped(error.to_string())),
        }
    }
}

fn tls_config(roots: RootCertStore) -> Arc<ClientConfig> {
    Arc::new(
        ClientConfig::builder_with_provider(Arc::new(rustls::crypto::ring::default_provider()))
            .with_safe_default_protocol_versions()
            .expect("ring TLS versions")
            .with_root_certificates(roots)
            .with_no_client_auth(),
    )
}

type Socket = tokio_tungstenite::WebSocketStream<tokio_rustls::client::TlsStream<TcpStream>>;

/// How a link ended.
enum Ended {
    /// The token was refused or expired: the next link asks for a new one.
    Refused(String),
    Dropped(String),
}

impl Ended {
    fn text(&self) -> &str {
        match self {
            Ended::Refused(why) | Ended::Dropped(why) => why,
        }
    }
}

async fn run(relay: Relay, config: Config) {
    let mut renew = false;
    let mut failures = 0usize;
    loop {
        let (ended, was_up) = connection(&relay, &config, renew).await;
        renew = matches!(ended, Ended::Refused(_));
        failures = if was_up { 0 } else { failures + 1 };
        let delays = limits::RECONNECT_DELAYS_SECONDS;
        let delay = delays[failures.min(delays.len() - 1)];
        let why = format!("relay link down: {}", ended.text());
        eprintln!("operator_mcp: {why}; connecting again in {delay} s");
        relay.detach(why);
        tokio::time::sleep(Duration::from_secs(delay)).await;
    }
}

/// One link from the upgrade to its end; whether it got as far as the hello.
async fn connection(relay: &Relay, config: &Config, renew: bool) -> (Ended, bool) {
    let tokens = config.tokens.clone();
    let credential = match tokio::task::spawn_blocking(move || tokens.credential(renew)).await {
        Ok(Ok(credential)) => credential,
        Ok(Err(why)) => return (Ended::Dropped(format!("no Access token: {why}")), false),
        Err(_) => return (Ended::Dropped("the token source failed".into()), false),
    };
    let socket = config.endpoint.open(&credential).await;
    drop(credential);
    let socket = match socket {
        Ok(socket) => socket,
        Err(ended) => return (ended, false),
    };
    let (mut sink, mut stream) = socket.split();
    let (outbox, mut queue) = mpsc::unbounded_channel();
    relay.attach(outbox);
    let ended = loop {
        tokio::select! {
            frame = relay.next_outbound(&mut queue) => {
                let Some(frame) = frame else { break Ended::Dropped("send queue closed".into()) };
                if let Err(error) = sink.send(Message::Text(frame.into())).await {
                    break Ended::Dropped(error.to_string());
                }
            }
            message = tokio::time::timeout(LINK_DEAD, stream.next()) => match message {
                Err(_) => break Ended::Dropped("no frame from the relay in 45 s".into()),
                Ok(Some(Ok(Message::Text(text)))) => {
                    if let Err(why) = relay.receive(text.as_str()) {
                        let _ = sink.close().await;
                        break Ended::Dropped(why);
                    }
                }
                Ok(Some(Ok(Message::Close(frame)))) => {
                    let (code, reason) = frame.map_or((1005, String::new()), |frame| {
                        (u16::from(frame.code), frame.reason.to_string())
                    });
                    let why = format!("closed by the relay ({code} {reason})");
                    break if code == close::TOKEN_EXPIRED { Ended::Refused(why) } else { Ended::Dropped(why) };
                }
                Ok(Some(Ok(_))) => {}
                Ok(Some(Err(error))) => break Ended::Dropped(error.to_string()),
                Ok(None) => break Ended::Dropped("the socket ended".into()),
            },
        }
    };
    (ended, true)
}
