//! Identifiers that cross the wire: random ids, machine keys and their fingerprints, written
//! as lower-case hex. The resume token is a credential and has its own zeroing type.
use std::fmt;

use serde::{Deserialize, Deserializer, Serialize, Serializer};
use zeroize::Zeroize;

/// A time on the wire: milliseconds since the Unix epoch, UTC.
pub type Millis = u64;

pub(crate) fn hex(bytes: &[u8]) -> String {
    const DIGITS: &[u8; 16] = b"0123456789abcdef";
    let mut text = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        text.push(char::from(DIGITS[usize::from(byte >> 4)]));
        text.push(char::from(DIGITS[usize::from(byte & 0xF)]));
    }
    text
}

/// Reads exactly `out.len()` bytes of hex (either case) into `out`.
pub(crate) fn unhex(text: &str, out: &mut [u8]) -> Result<(), String> {
    let b = text.as_bytes();
    if b.len() != out.len() * 2 {
        return Err(format!("{} hex digits expected", out.len() * 2));
    }
    let nibble = |c: u8| match c {
        b'0'..=b'9' => Ok(c - b'0'),
        b'a'..=b'f' => Ok(c - b'a' + 10),
        b'A'..=b'F' => Ok(c - b'A' + 10),
        _ => Err("not a hex digit".to_string()),
    };
    for (index, byte) in out.iter_mut().enumerate() {
        *byte = (nibble(b[index * 2])? << 4) | nibble(b[index * 2 + 1])?;
    }
    Ok(())
}

/// Reads hex text into a zeroing buffer of `len` bytes. Text handed over owned (JSON with
/// escapes in it, or a `serde_json::Value`) is zeroed after it is read.
pub(crate) struct HexVisitor<const N: usize>;

impl<const N: usize> serde::de::Visitor<'_> for HexVisitor<N> {
    type Value = zeroize::Zeroizing<[u8; N]>;

    fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{} hex digits", N * 2)
    }

    fn visit_str<E: serde::de::Error>(self, text: &str) -> Result<Self::Value, E> {
        let mut out = zeroize::Zeroizing::new([0u8; N]);
        unhex(text, &mut out[..]).map_err(E::custom)?;
        Ok(out)
    }

    fn visit_string<E: serde::de::Error>(self, mut text: String) -> Result<Self::Value, E> {
        let read = self.visit_str(&text);
        text.zeroize();
        read
    }
}

macro_rules! hex_id {
    ($(#[$meta:meta])* $name:ident, $len:expr) => {
        $(#[$meta])*
        #[derive(Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
        pub struct $name(pub [u8; $len]);

        impl $name {
            pub fn to_hex(&self) -> String {
                hex(&self.0)
            }

            pub fn parse(text: &str) -> Option<Self> {
                let mut bytes = [0u8; $len];
                unhex(text, &mut bytes).ok().map(|()| Self(bytes))
            }
        }

        impl fmt::Debug for $name {
            fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                write!(f, "{}({})", stringify!($name), self.to_hex())
            }
        }

        impl fmt::Display for $name {
            fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str(&self.to_hex())
            }
        }

        impl Serialize for $name {
            fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
                serializer.serialize_str(&self.to_hex())
            }
        }

        impl<'de> Deserialize<'de> for $name {
            fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
                let bytes = deserializer.deserialize_str(HexVisitor::<$len>)?;
                Ok(Self(*bytes))
            }
        }
    };
}

hex_id!(
    /// A command's execution id: 128 random bits made by the client that issued it, the same
    /// on every resend of that command.
    ExecId,
    16
);
hex_id!(
    /// A fresh app-side anchor for one execution on one authenticated link.
    GrantId,
    16
);
hex_id!(
    /// The lifetime of one replicated window model.
    ViewGeneration,
    16
);
hex_id!(
    /// An action's identity, made by the side that starts the action.
    ActionId,
    16
);
hex_id!(
    /// A support session, named by the relay.
    SessionId,
    16
);
hex_id!(
    /// One run of the app process, so the relay can tell a restarted app from a resumed one.
    InstanceId,
    16
);
hex_id!(
    /// An entry in the technician's connection list.
    ConnectionId,
    16
);
hex_id!(
    /// A saved script.
    ScriptId,
    16
);
hex_id!(
    /// One PowerShell process of the administrator console: 128 random bits the helper makes
    /// each time it starts PowerShell, never reused.
    ConsoleId,
    16
);
hex_id!(
    /// A machine's Ed25519 public key.
    MachineKey,
    32
);
hex_id!(
    /// The SHA-256 of a machine's public key: how the relay, the dashboard and a sealed key
    /// name a machine.
    Fingerprint,
    32
);
hex_id!(
    /// The relay's challenge, which the app signs with its machine key.
    Nonce,
    32
);
hex_id!(
    /// An Ed25519 signature over the relay's challenge.
    Signature,
    64
);

/// The 32 random bytes that let an app resume its session (with a fresh signature by the
/// same machine key). A credential: zeroed when dropped, no Clone, and Debug withholds it.
pub struct ResumeToken([u8; 32]);

impl ResumeToken {
    pub fn new(bytes: [u8; 32]) -> Self {
        Self(bytes)
    }

    pub fn as_bytes(&self) -> &[u8; 32] {
        &self.0
    }

    /// Whether two tokens are equal, in time that does not depend on where they differ.
    pub fn same_as(&self, other: &ResumeToken) -> bool {
        self.0
            .iter()
            .zip(other.0.iter())
            .fold(0u8, |acc, (a, b)| acc | (a ^ b))
            == 0
    }
}

impl Drop for ResumeToken {
    fn drop(&mut self) {
        self.0.zeroize();
    }
}

impl fmt::Debug for ResumeToken {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("ResumeToken(withheld)")
    }
}

impl Serialize for ResumeToken {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        let mut text = hex(&self.0);
        let done = serializer.serialize_str(&text);
        text.zeroize();
        done
    }
}

impl<'de> Deserialize<'de> for ResumeToken {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let bytes = deserializer.deserialize_str(HexVisitor::<32>)?;
        Ok(Self(*bytes))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ids_are_lower_case_hex_and_read_back_in_either_case() {
        let id = ExecId([0xAB; 16]);
        assert_eq!(id.to_hex(), "ab".repeat(16));
        assert_eq!(ExecId::parse(&"AB".repeat(16)), Some(id));
        assert_eq!(ExecId::parse("ab"), None);
        assert_eq!(ExecId::parse(&"zz".repeat(16)), None);
        let json = serde_json::to_string(&id).unwrap();
        assert_eq!(serde_json::from_str::<ExecId>(&json).unwrap(), id);
        assert!(serde_json::from_str::<ExecId>("\"abc\"").is_err());
    }

    #[test]
    fn a_resume_token_is_withheld_from_debug() {
        let token = ResumeToken::new([7; 32]);
        assert_eq!(format!("{token:?}"), "ResumeToken(withheld)");
        let json = serde_json::to_string(&token).unwrap();
        let back: ResumeToken = serde_json::from_str(&json).unwrap();
        assert!(back.same_as(&token));
        assert!(!back.same_as(&ResumeToken::new([8; 32])));
    }
}
