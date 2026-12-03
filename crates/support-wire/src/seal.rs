//! A recovery key the technician sends, sealed in the dashboard for one session's app.
//!
//! The app makes an ephemeral P-256 key pair per session and sends the public half in its
//! hello (`SealingKey`). The dashboard derives a key with ECDH P-256 against its own
//! ephemeral key and HKDF-SHA256 (`SEAL_INFO`, no salt), and encrypts the key as typed with
//! AES-256-GCM under `associated_data`. The cryptography runs in the app and the browser; this
//! module holds only the frame, so the relay and the app read the same shape.
use std::fmt;

use serde::{Deserialize, Deserializer, Serialize, Serializer};
use zeroize::{Zeroize, Zeroizing};

use crate::ids::{hex, unhex, ExecId, Fingerprint, HexVisitor, SessionId};
use crate::text::Filtered;

/// The HKDF info string for the sealing key derivation.
pub const SEAL_INFO: &[u8] = b"diagnostic-tool recovery key seal v1";

/// Length of an uncompressed P-256 public key (0x04, x, y).
pub const P256_PUBLIC_LEN: usize = 65;

/// Length of an AES-GCM nonce.
pub const NONCE_LEN: usize = 12;

/// Length of an AES-GCM tag.
pub const TAG_LEN: usize = 16;

/// Most ciphertext a sealed key may carry: the key as typed (`key::KEY_TEXT_MAX`) and its tag.
pub const SEALED_MAX: usize = crate::key::KEY_TEXT_MAX + TAG_LEN;

/// The associated data a sealed key is bound to: the session, the machine and the command,
/// so a sealed frame opens only for the app it was sealed for, as the command it was sent in.
pub fn associated_data(session: &SessionId, machine: &Fingerprint, exec: &ExecId) -> Vec<u8> {
    let mut data = Vec::with_capacity(32 + 16 + 32 + 16);
    data.extend_from_slice(b"diagnostic-tool unlock v1\0");
    data.extend_from_slice(&session.0);
    data.extend_from_slice(&machine.0);
    data.extend_from_slice(&exec.0);
    data
}

/// The app's per-session public sealing key.
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct SealingKey(pub [u8; P256_PUBLIC_LEN]);

impl fmt::Debug for SealingKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "SealingKey({})", hex(&self.0))
    }
}

impl Serialize for SealingKey {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(&hex(&self.0))
    }
}

impl<'de> Deserialize<'de> for SealingKey {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let bytes = deserializer.deserialize_str(HexVisitor::<P256_PUBLIC_LEN>)?;
        Ok(Self(*bytes))
    }
}

/// A sealed recovery key: the dashboard's ephemeral public key, the nonce, and the
/// ciphertext with its tag. The ciphertext is zeroed when dropped; Debug shows only its size.
#[derive(Serialize, Deserialize)]
pub struct SealedKey {
    pub ephemeral: SealingKey,
    #[serde(with = "nonce_hex")]
    pub nonce: [u8; NONCE_LEN],
    #[serde(with = "ciphertext_hex")]
    pub ciphertext: Zeroizing<Vec<u8>>,
}

impl fmt::Debug for SealedKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "SealedKey({} bytes)", self.ciphertext.len())
    }
}

mod nonce_hex {
    use super::*;

    pub fn serialize<S: Serializer>(nonce: &[u8; NONCE_LEN], s: S) -> Result<S::Ok, S::Error> {
        s.serialize_str(&hex(nonce))
    }

    pub fn deserialize<'de, D: Deserializer<'de>>(d: D) -> Result<[u8; NONCE_LEN], D::Error> {
        Ok(*d.deserialize_str(HexVisitor::<NONCE_LEN>)?)
    }
}

mod ciphertext_hex {
    use super::*;

    pub fn serialize<S: Serializer>(bytes: &Zeroizing<Vec<u8>>, s: S) -> Result<S::Ok, S::Error> {
        s.serialize_str(&hex(bytes))
    }

    struct Visitor;

    impl serde::de::Visitor<'_> for Visitor {
        type Value = Zeroizing<Vec<u8>>;

        fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
            write!(f, "at most {} bytes of ciphertext as hex", SEALED_MAX)
        }

        fn visit_str<E: serde::de::Error>(self, text: &str) -> Result<Self::Value, E> {
            let len = text.len() / 2;
            if !text.len().is_multiple_of(2) || !(TAG_LEN..=SEALED_MAX).contains(&len) {
                return Err(E::custom("ciphertext of the wrong size"));
            }
            let mut out = Zeroizing::new(vec![0u8; len]);
            unhex(text, &mut out).map_err(E::custom)?;
            Ok(out)
        }

        fn visit_string<E: serde::de::Error>(self, mut text: String) -> Result<Self::Value, E> {
            let read = self.visit_str(&text);
            text.zeroize();
            read
        }
    }

    pub fn deserialize<'de, D: Deserializer<'de>>(d: D) -> Result<Zeroizing<Vec<u8>>, D::Error> {
        d.deserialize_str(Visitor)
    }
}

/// A decrypted sealed key: the key as typed, in a buffer zeroed over its whole capacity when
/// dropped. No Clone, Debug or Serialize. `key::RecoveryKey::from_plaintext` reads it.
pub struct KeyPlaintext(Zeroizing<Vec<u8>>);

impl KeyPlaintext {
    /// Takes over the buffer the key was decrypted into, in place; `len` bytes of it are the
    /// plaintext (the rest, a tag or spare room, is zeroed with it).
    pub fn new(mut buffer: Vec<u8>, len: usize) -> Self {
        let len = len.min(buffer.len());
        buffer[len..].zeroize();
        // Truncating keeps the allocation, so the whole of it is zeroed on drop.
        buffer.truncate(len);
        Self(Zeroizing::new(buffer))
    }

    pub fn as_bytes(&self) -> &[u8] {
        &self.0
    }

    #[cfg(test)]
    pub(crate) fn block(&self) -> *const u8 {
        self.0.as_ptr()
    }
}

/// The `unlock_key` command: a sealed key for one volume on one session's machine. Its own
/// type so the relay's handler and the app's never print, store or echo the key: Debug shows
/// only the execution id.
#[derive(Serialize, Deserialize)]
pub struct UnlockKey {
    pub exec_id: ExecId,
    pub session_id: SessionId,
    pub machine: Fingerprint,
    /// The volume to unlock, as the app's BitLocker scan names it.
    pub volume: Filtered,
    pub sealed: SealedKey,
}

impl fmt::Debug for UnlockKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "UnlockKey {{ exec_id: {} }}", self.exec_id)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_sealed_key_reads_back_and_shows_only_its_size() {
        let unlock = UnlockKey {
            exec_id: ExecId([1; 16]),
            session_id: SessionId([2; 16]),
            machine: Fingerprint([3; 32]),
            volume: "\\\\?\\Volume{0}\\".into(),
            sealed: SealedKey {
                ephemeral: SealingKey([4; P256_PUBLIC_LEN]),
                nonce: [5; NONCE_LEN],
                ciphertext: Zeroizing::new(vec![6; 71]),
            },
        };
        assert_eq!(
            format!("{unlock:?}"),
            format!("UnlockKey {{ exec_id: {} }}", "01".repeat(16))
        );
        assert_eq!(format!("{:?}", unlock.sealed), "SealedKey(71 bytes)");
        let json = serde_json::to_string(&unlock).unwrap();
        let back: UnlockKey = serde_json::from_str(&json).unwrap();
        assert_eq!(&back.sealed.ciphertext[..], &[6; 71][..]);
        let empty = json.replace(&"06".repeat(71), "");
        assert!(serde_json::from_str::<UnlockKey>(&empty).is_err());
        let large = json.replace(&"06".repeat(71), &"06".repeat(SEALED_MAX + 1));
        assert!(serde_json::from_str::<UnlockKey>(&large).is_err());
    }

    #[test]
    fn associated_data_binds_session_machine_and_command() {
        let data = associated_data(&SessionId([1; 16]), &Fingerprint([2; 32]), &ExecId([3; 16]));
        assert!(data.starts_with(b"diagnostic-tool unlock v1\0"));
        assert_eq!(data.len(), 26 + 16 + 32 + 16);
        let other = associated_data(&SessionId([1; 16]), &Fingerprint([2; 32]), &ExecId([4; 16]));
        assert_ne!(data, other);
    }

    #[test]
    fn plaintext_reads_into_a_recovery_key() {
        let mut buffer = crate::key::tests::KEY.as_bytes().to_vec();
        let len = buffer.len();
        buffer.extend_from_slice(&[9; TAG_LEN]);
        let plain = KeyPlaintext::new(buffer, len);
        let key = crate::key::RecoveryKey::from_plaintext(&plain).unwrap();
        assert_eq!(&key.digits()[..], crate::key::tests::DIGITS.as_bytes());
        let bad = KeyPlaintext::new(vec![0xFF; 10], 10);
        assert!(crate::key::RecoveryKey::from_plaintext(&bad).is_err());
    }
}
