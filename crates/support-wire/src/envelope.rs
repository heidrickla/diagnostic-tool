//! The envelope every frame carries, and the link-type rules: each WebSocket text message is
//! one UTF-8 JSON envelope,
//! `{"v":[2,0],"ch":"console","body":{"type":"console_output",...}}`.
//! A receiver accepts on a link only the message types that may travel that way on it, each
//! on its own channel. Every limit of `limits::frame` is checked at this one boundary, by the
//! sender in `encode` and by the receiver in `decode`.
use std::fmt;

use serde::de::DeserializeOwned;
use serde::{Deserialize, Serialize};

use zeroize::{Zeroize, Zeroizing};

use crate::filter::FilteredAppText;
use crate::limits;
use crate::messages::{AppToRelay, Link, OperatorToRelay, RelayToApp, RelayToOperator};

/// This build's wire version. A minor version only adds optional fields; a major change
/// raises the minimum.
pub const WIRE_VERSION: WireVersion = WireVersion { major: 2, minor: 0 };

/// Written `[major, minor]`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct WireVersion {
    pub major: u16,
    pub minor: u16,
}

impl Serialize for WireVersion {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        (self.major, self.minor).serialize(serializer)
    }
}

impl<'de> Deserialize<'de> for WireVersion {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let (major, minor) = <(u16, u16)>::deserialize(deserializer)?;
        Ok(WireVersion { major, minor })
    }
}

/// Which side must update when two wire versions cannot talk.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum VersionRefusal {
    /// "Update Diagnostic Tool".
    UpdateApp,
    /// "Update the add-on".
    UpdateAddOn,
}

impl VersionRefusal {
    pub fn text(self) -> &'static str {
        match self {
            VersionRefusal::UpdateApp => "Update Diagnostic Tool",
            VersionRefusal::UpdateAddOn => "Update the add-on",
        }
    }
}

/// Whether the relay (at `WIRE_VERSION`) talks to an app at `app`; the app runs the same
/// check with the sides swapped through `app_accepts_relay`.
pub fn relay_accepts_app(app: WireVersion) -> Result<(), VersionRefusal> {
    match app.major.cmp(&WIRE_VERSION.major) {
        std::cmp::Ordering::Equal => Ok(()),
        std::cmp::Ordering::Less => Err(VersionRefusal::UpdateApp),
        std::cmp::Ordering::Greater => Err(VersionRefusal::UpdateAddOn),
    }
}

/// Whether the app (at `WIRE_VERSION`) talks to a relay at `relay`.
pub fn app_accepts_relay(relay: WireVersion) -> Result<(), VersionRefusal> {
    match relay.major.cmp(&WIRE_VERSION.major) {
        std::cmp::Ordering::Equal => Ok(()),
        std::cmp::Ordering::Less => Err(VersionRefusal::UpdateAddOn),
        std::cmp::Ordering::Greater => Err(VersionRefusal::UpdateApp),
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Channel {
    Control,
    Action,
    View,
    Console,
    Monitor,
    Secret,
}

/// A message body: one of the four direction enums in `messages`.
pub trait Body: Serialize + DeserializeOwned {
    /// The message types this direction carries.
    const KINDS: &'static [&'static str];
    /// The link this direction travels on.
    const LINK: Link;
    /// Whether it travels toward the relay.
    const TO_RELAY: bool;
    fn kind(&self) -> &'static str;
    fn channel(&self) -> Channel;
    /// The limits of the message's own fields (`limits::frame`).
    fn check(&self) -> Result<(), WireError>;
}

#[derive(Debug, Serialize, Deserialize)]
pub struct Envelope<B> {
    pub v: WireVersion,
    pub ch: Channel,
    pub body: B,
}

impl<B: Body> Envelope<B> {
    pub fn new(body: B) -> Self {
        Envelope {
            v: WIRE_VERSION,
            ch: body.channel(),
            body,
        }
    }
}

/// WebSocket close codes the protocol uses.
pub mod close {
    /// A message over the size cap.
    pub const TOO_LARGE: u16 = 1009;
    /// Not a well-formed envelope.
    pub const MALFORMED: u16 = 1007;
    /// A message type not allowed on this link, or on the wrong channel.
    pub const WRONG_LINK: u16 = 4003;
    /// A dashboard's send queue overflowed; it resyncs from its cursors.
    pub const SLOW_CONSUMER: u16 = 4008;
    /// The operator's Access token expired.
    pub const TOKEN_EXPIRED: u16 = 4401;
    /// A newer socket for the same session or machine superseded this one.
    pub const SUPERSEDED: u16 = 4409;
    /// The display code expired unused.
    pub const CODE_EXPIRED: u16 = 4410;
    /// An admission limit is reached.
    pub const BUSY: u16 = 4429;
    /// The other side's major wire version is not this one's.
    pub const VERSION: u16 = 4426;
}

/// Why a frame was refused. Never holds the frame's text or any part of it, so it can be
/// printed and logged: what was wrong, where the reader stopped, and how long things were.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum WireError {
    /// An envelope, or a field with a limit of its own, over its limit.
    TooLarge {
        what: &'static str,
        bytes: usize,
        cap: usize,
    },
    /// Not a well-formed envelope or body, and where the reader stopped.
    Malformed {
        problem: Problem,
        line: usize,
        column: usize,
    },
    /// A type this link does not carry this way: its name when it is one of the protocol's
    /// own, and its length.
    NotAllowed {
        known: Option<&'static str>,
        len: usize,
    },
    WrongChannel {
        kind: &'static str,
        channel: Channel,
    },
    Version(WireVersion),
}

/// What was wrong with a malformed frame.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Problem {
    /// Not JSON.
    Syntax,
    /// JSON, but not this message's shape.
    Data,
    /// The frame ended early.
    Eof,
    /// The body has no type.
    NoType,
    /// This side could not serialize its own message.
    Encode,
}

impl WireError {
    /// The close code a receiver ends the link with.
    pub fn close_code(&self) -> u16 {
        match self {
            WireError::TooLarge { .. } => close::TOO_LARGE,
            WireError::Malformed { .. } => close::MALFORMED,
            WireError::NotAllowed { .. } | WireError::WrongChannel { .. } => close::WRONG_LINK,
            WireError::Version(_) => close::VERSION,
        }
    }

    /// Refuses `bytes` over `cap`.
    pub(crate) fn at_most(what: &'static str, bytes: usize, cap: usize) -> Result<(), WireError> {
        if bytes > cap {
            return Err(WireError::TooLarge { what, bytes, cap });
        }
        Ok(())
    }

    /// A serde_json error as its kind and position only: its message can quote the frame.
    fn malformed(error: &serde_json::Error) -> WireError {
        WireError::Malformed {
            problem: match error.classify() {
                serde_json::error::Category::Data => Problem::Data,
                serde_json::error::Category::Eof => Problem::Eof,
                serde_json::error::Category::Syntax | serde_json::error::Category::Io => {
                    Problem::Syntax
                }
            },
            line: error.line(),
            column: error.column(),
        }
    }

    pub(crate) const ENCODE: WireError = WireError::Malformed {
        problem: Problem::Encode,
        line: 0,
        column: 0,
    };
}

impl fmt::Display for WireError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            WireError::TooLarge { what, bytes, cap } => {
                write!(f, "{what} is {bytes} bytes, over its {cap} byte cap")
            }
            WireError::Malformed {
                problem,
                line,
                column,
            } => write!(
                f,
                "not a well-formed envelope ({problem:?} at line {line}, column {column})"
            ),
            WireError::NotAllowed {
                known: Some(kind), ..
            } => write!(f, "{kind} is not allowed on this link this way"),
            WireError::NotAllowed { known: None, len } => {
                write!(f, "an unknown message type of {len} bytes")
            }
            WireError::WrongChannel { kind, channel } => {
                write!(f, "{kind} does not travel on the {channel:?} channel")
            }
            WireError::Version(v) => write!(f, "wire version {}.{}", v.major, v.minor),
        }
    }
}

/// The encoded cap for a message type: the message cap, or a smaller one of its own.
pub fn cap(kind: &str) -> usize {
    match kind {
        "view_snapshot" => limits::VIEW_SNAPSHOT_MAX,
        "catchup_page" | "journal_entries" => limits::CATCHUP_PAGE_MAX,
        "script_run" => limits::SCRIPT_RUN_MAX,
        _ => limits::MESSAGE_MAX,
    }
}

/// An encoded envelope, ready to send. A hello or a welcome carries the resume token, so
/// the frame's text is in a buffer zeroed when it is dropped, and so was every buffer it
/// was written through.
pub struct Frame(Zeroizing<String>);

impl Frame {
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl std::ops::Deref for Frame {
    type Target = str;

    fn deref(&self) -> &str {
        &self.0
    }
}

impl fmt::Debug for Frame {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "Frame({} bytes)", self.0.len())
    }
}

/// The buffer serde_json writes a frame into. It leaves no copy behind: when it grows it
/// moves into a larger block and zeroes the one it left, and it is zeroed when dropped.
#[derive(Default)]
struct ZeroingWriter(Zeroizing<Vec<u8>>);

impl std::io::Write for ZeroingWriter {
    fn write(&mut self, data: &[u8]) -> std::io::Result<usize> {
        let needed = self.0.len() + data.len();
        if needed > self.0.capacity() {
            let mut larger = Vec::with_capacity(needed.max(self.0.capacity() * 2).max(256));
            larger.extend_from_slice(&self.0);
            // The old block is zeroed, its whole capacity, as it is dropped.
            self.0 = Zeroizing::new(larger);
        }
        self.0.extend_from_slice(data);
        Ok(data.len())
    }

    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

impl ZeroingWriter {
    fn into_frame(mut self) -> Frame {
        let bytes = std::mem::take(&mut *self.0);
        match String::from_utf8(bytes) {
            Ok(text) => Frame(Zeroizing::new(text)),
            // serde_json writes UTF-8 only.
            Err(error) => {
                let mut bytes = error.into_bytes();
                bytes.zeroize();
                Frame(Zeroizing::new(String::new()))
            }
        }
    }
}

/// Directions that can be encoded without the app's connection filter.
pub trait DirectBody: Body {}

impl DirectBody for OperatorToRelay {}
impl DirectBody for RelayToApp {}
impl DirectBody for RelayToOperator {}

/// Encodes a relay or operator message and checks its final wire limits.
///
/// App messages go through [`crate::filter::OutboundFilter`].
///
/// ```compile_fail
/// fn send(body: &support_wire::messages::AppToRelay) {
///     support_wire::envelope::encode(body).unwrap();
/// }
/// ```
pub fn encode<B: DirectBody>(body: &B) -> Result<Frame, WireError> {
    let envelope = Envelope {
        v: WIRE_VERSION,
        ch: body.channel(),
        body,
    };
    let frame = serialize(&envelope)?;
    read_checked::<B>(body.kind(), &frame)?;
    Ok(frame)
}

pub(crate) fn encode_app(text: &FilteredAppText<'_>) -> Result<Frame, WireError> {
    let frame = serialize(text.value())?;
    let checked = read_checked::<AppToRelay>(text.kind(), &frame)?;
    match checked.body {
        AppToRelay::ConsoleOutput(piece) if text.console_data() != Some(piece.data.as_str()) => {
            Err(WireError::ENCODE)
        }
        _ => Ok(frame),
    }
}

fn serialize(value: &impl Serialize) -> Result<Frame, WireError> {
    let mut out = ZeroingWriter::default();
    serde_json::to_writer(&mut out, value).map_err(|_| WireError::ENCODE)?;
    Ok(out.into_frame())
}

/// What is read of a frame before its body: the version, the channel and the body's type.
/// Every other field is skipped unread.
#[derive(Deserialize)]
struct Head<'a> {
    v: WireVersion,
    #[serde(borrow)]
    body: HeadBody<'a>,
}

#[derive(Deserialize)]
struct HeadBody<'a> {
    /// Borrowed from the frame, never copied; a type written with escapes is malformed.
    #[serde(rename = "type", borrow, default)]
    kind: Option<&'a str>,
}

/// The protocol's own name for `kind`, when it is one.
fn known_kind(kind: &str) -> Option<&'static str> {
    use crate::messages::{AppToRelay, OperatorToRelay, RelayToApp, RelayToOperator};
    [
        AppToRelay::KINDS,
        RelayToApp::KINDS,
        OperatorToRelay::KINDS,
        RelayToOperator::KINDS,
    ]
    .into_iter()
    .flatten()
    .find(|known| **known == kind)
    .copied()
}

/// Decodes a frame that arrived on `link` as `B`, the direction that link carries this
/// way. The link comes from the connection, never from the frame: a type `B` does not
/// carry, a `B` that is not one of `link`'s directions, a body on the wrong channel, another
/// major version, a frame over its type's cap and fields over their limits are refused with
/// the close code each calls for.
pub fn decode<B: Body>(link: Link, text: &str) -> Result<Envelope<B>, WireError> {
    WireError::at_most("message", text.len(), limits::MESSAGE_MAX)?;
    let head: Head<'_> = serde_json::from_str(text).map_err(|e| WireError::malformed(&e))?;
    if head.v.major != WIRE_VERSION.major {
        return Err(WireError::Version(head.v));
    }
    let Some(kind) = head.body.kind else {
        return Err(WireError::Malformed {
            problem: Problem::NoType,
            line: 1,
            column: 0,
        });
    };
    let allowed = B::KINDS.iter().find(|known| **known == kind);
    let Some(kind) = allowed.filter(|_| B::LINK == link).copied() else {
        return Err(WireError::NotAllowed {
            known: known_kind(kind),
            len: kind.len(),
        });
    };
    read_checked(kind, text)
}

/// Both sides measure the fields of the same typed read of the final frame.
fn read_checked<B: Body>(kind: &'static str, text: &str) -> Result<Envelope<B>, WireError> {
    WireError::at_most(kind, text.len(), cap(kind))?;
    let envelope: Envelope<B> = serde_json::from_str(text).map_err(|e| WireError::malformed(&e))?;
    if envelope.body.channel() != envelope.ch {
        return Err(WireError::WrongChannel {
            kind: envelope.body.kind(),
            channel: envelope.ch,
        });
    }
    envelope.body.check()?;
    Ok(envelope)
}
