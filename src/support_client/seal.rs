//! The app's half of a sealed recovery key (`support_wire::seal`): a P-256 key pair made for
//! each session, whose public half goes in the hello, and opening an `unlock_key` sealed for it.
use std::{fmt, io};

use elliptic_curve::sec1::ToSec1Point;
use p256::{ecdh::diffie_hellman, PublicKey, SecretKey};
use ring::{
    aead::{Aad, LessSafeKey, Nonce, UnboundKey, AES_256_GCM},
    hkdf::{Salt, HKDF_SHA256},
    rand::{SecureRandom, SystemRandom},
};
use support_wire::{
    key::{KeyError, RecoveryKey},
    seal::{associated_data, SealingKey, UnlockKey, SEAL_INFO},
};
use zeroize::Zeroizing;

use crate::tools::crash_dumps::{
    check_system_dump, keep_out_of_dumps, machine::Machine, system_dump_machine,
};

/// Why a sealed key could not be read. The error carries no key material.
#[derive(Debug, PartialEq, Eq)]
pub(super) enum OpenError {
    /// The frame does not open with this session's key, or was changed after sealing.
    Sealing,
    /// The system or process crash dump protection could not be verified.
    DumpExclusion,
    /// It opened, but the text is not a recovery key.
    NotAKey(KeyError),
}

impl OpenError {
    pub(super) fn reason(&self) -> &'static str {
        match self {
            OpenError::Sealing => "the sealed key does not open with this session's key",
            OpenError::DumpExclusion => {
                "the key was not opened because the PC's crash dump settings could keep it"
            }
            OpenError::NotAKey(KeyError::TooLong) => {
                "the sealed text is too long for a recovery key"
            }
            OpenError::NotAKey(KeyError::NotAKey) => "the sealed text is not a recovery key",
        }
    }
}

/// The session's sealing key pair. The secret half never leaves this value and is zeroed when
/// it is dropped; Debug shows only the public half.
pub(super) struct SessionSeal {
    secret: SecretKey,
    public: SealingKey,
}

impl fmt::Debug for SessionSeal {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "SessionSeal({:?})", self.public)
    }
}

impl SessionSeal {
    pub(super) fn generate() -> io::Result<Self> {
        let random = SystemRandom::new();
        loop {
            let mut bytes = Zeroizing::new([0u8; 32]);
            random
                .fill(&mut bytes[..])
                .map_err(|_| io::Error::other("OS randomness unavailable"))?;
            // A value outside the scalar range is drawn again, as key generation does.
            if let Ok(secret) = SecretKey::from_slice(&bytes[..]) {
                return Ok(Self::from_secret(secret));
            }
        }
    }

    fn from_secret(secret: SecretKey) -> Self {
        let point = secret.public_key().as_affine().to_sec1_point(false);
        let public = SealingKey(
            point
                .as_bytes()
                .try_into()
                .expect("an uncompressed P-256 point"),
        );
        Self { secret, public }
    }

    #[cfg(test)]
    pub(super) fn fixture(scalar: &[u8; 32]) -> Self {
        Self::from_secret(SecretKey::from_slice(scalar).unwrap())
    }

    pub(super) fn public(&self) -> SealingKey {
        self.public
    }

    /// Opens the frame only after verifying system and process crash dump protection.
    pub(super) fn open(&self, unlock: &mut UnlockKey) -> Result<RecoveryKey, OpenError> {
        let peer = PublicKey::from_sec1_bytes(&unlock.sealed.ephemeral.0)
            .map_err(|_| OpenError::Sealing)?;
        let shared = diffie_hellman(self.secret.to_nonzero_scalar(), peer.as_affine());
        let key: UnboundKey = Salt::new(HKDF_SHA256, &[])
            .extract(shared.raw_secret_bytes())
            .expand(&[SEAL_INFO], &AES_256_GCM)
            .map_err(|_| OpenError::Sealing)?
            .into();
        let aad = associated_data(&unlock.session_id, &unlock.machine, &unlock.exec_id);
        let nonce = Nonce::assume_unique_for_key(unlock.sealed.nonce);
        open_protected(
            &mut unlock.sealed.ciphertext,
            &mut system_dump_machine(),
            |_| keep_out_of_dumps(),
            |buffer| {
                LessSafeKey::new(key)
                    .open_in_place(nonce, Aad::from(&aad), buffer)
                    .map(|plain| plain.len())
                    .map_err(|_| OpenError::Sealing)
            },
        )
    }
}

fn open_protected<G: Clone + Send + Sync + 'static, M: Machine>(
    ciphertext: &mut Zeroizing<Vec<u8>>,
    machine: &mut M,
    exclude: impl FnOnce(&mut M) -> Result<G, String>,
    decrypt: impl FnOnce(&mut [u8]) -> Result<usize, OpenError>,
) -> Result<RecoveryKey, OpenError> {
    let exclusion = check_system_dump(machine)
        .and_then(|_| exclude(machine))
        .map_err(|why| {
            log_dump_refusal(&why);
            OpenError::DumpExclusion
        })?;
    // The buffer zeroes before the exclusion drops, including on errors and unwind.
    let mut buffer = std::mem::take(ciphertext);
    let len = decrypt(&mut buffer)?;
    let text =
        std::str::from_utf8(&buffer[..len]).map_err(|_| OpenError::NotAKey(KeyError::NotAKey))?;
    RecoveryKey::parse_with_guard(text, |_| Some(exclusion.clone())).map_err(OpenError::NotAKey)
}

fn log_dump_refusal(why: &str) {
    use std::{fs::OpenOptions, io::Write, time::SystemTime};

    if cfg!(test) {
        return;
    }
    let path = std::env::temp_dir().join(format!(
        "DiagnosticTool-sealed-unlock-{}.log",
        std::process::id()
    ));
    let stamp = crate::clock::local(SystemTime::now());
    if let Ok(mut log) = OpenOptions::new().append(true).create(true).open(path) {
        let _ = writeln!(log, "{} {why}", stamp.long());
    }
}

/// Seals `text` for `public` as the dashboard does, so the app's tests can make frames.
#[cfg(test)]
pub(super) fn seal_for(
    public: &SealingKey,
    session: &support_wire::ids::SessionId,
    machine: &support_wire::ids::Fingerprint,
    exec: &support_wire::ids::ExecId,
    text: &[u8],
) -> support_wire::seal::SealedKey {
    let ephemeral = SessionSeal::generate().unwrap();
    let peer = PublicKey::from_sec1_bytes(&public.0).unwrap();
    let shared = diffie_hellman(ephemeral.secret.to_nonzero_scalar(), peer.as_affine());
    let key: UnboundKey = Salt::new(HKDF_SHA256, &[])
        .extract(shared.raw_secret_bytes())
        .expand(&[SEAL_INFO], &AES_256_GCM)
        .unwrap()
        .into();
    let mut nonce = [0; support_wire::seal::NONCE_LEN];
    SystemRandom::new().fill(&mut nonce).unwrap();
    let mut ciphertext = text.to_vec();
    LessSafeKey::new(key)
        .seal_in_place_append_tag(
            Nonce::assume_unique_for_key(nonce),
            Aad::from(associated_data(session, machine, exec)),
            &mut ciphertext,
        )
        .unwrap();
    support_wire::seal::SealedKey {
        ephemeral: ephemeral.public,
        nonce,
        ciphertext: Zeroizing::new(ciphertext),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::recovery::keylookup::tests::zero_watch;
    use crate::tools::crash_dumps::{
        fake::Fake,
        machine::{CRASH_CONTROL, LOCAL_DUMPS},
    };
    use std::{
        cell::Cell,
        sync::{
            atomic::{AtomicBool, Ordering},
            Arc,
        },
    };

    #[test]
    fn sealed_open_refuses_before_decryption_without_dump_exclusion() {
        let encrypted = [0xa5; 64];
        let mut ciphertext = Zeroizing::new(encrypted.to_vec());
        let called = Cell::new(false);
        let result = open_protected::<(), _>(
            &mut ciphertext,
            &mut system_dump_machine(),
            |_| Err("mock exclusion failed".into()),
            |_| {
                called.set(true);
                Err(OpenError::Sealing)
            },
        );
        assert!(
            !called.get(),
            "decryption ran without a verified process dump exclusion"
        );
        assert_eq!(result.unwrap_err(), OpenError::DumpExclusion);
        assert_eq!(&ciphertext[..], &encrypted);
    }

    fn assert_system_dump_refused(case: &str, mut machine: Fake) {
        machine.dword(LOCAL_DUMPS, "DumpCount", 10);
        let writes_before = machine.writes;
        let encrypted = [0xa5; 64];
        let mut ciphertext = Zeroizing::new(encrypted.to_vec());
        let called = Cell::new(false);
        let result = open_protected(
            &mut ciphertext,
            &mut machine,
            Fake::hold_for_sealed_unlock,
            |_| {
                called.set(true);
                Err(OpenError::Sealing)
            },
        );
        assert!(
            !called.get(),
            "{case}: decryption ran before system crash dump safety was verified"
        );
        let error = result.unwrap_err();
        assert_eq!(error, OpenError::DumpExclusion, "{case}");
        assert_eq!(
            error.reason(),
            "the key was not opened because the PC's crash dump settings could keep it"
        );
        assert_eq!(
            &ciphertext[..],
            &encrypted,
            "{case}: ciphertext changed on refusal"
        );
        assert_eq!(
            machine.writes, writes_before,
            "{case}: LocalDumps was written on system dump refusal"
        );
    }

    #[test]
    fn sealed_open_refuses_complete_or_active_system_dumps() {
        let mut machine = Fake::windows_default();
        machine.dword(CRASH_CONTROL, "CrashDumpEnabled", 1);
        assert_system_dump_refused("CrashDumpEnabled=1", machine.clone());
        machine.dword(CRASH_CONTROL, "FilterPages", 1);
        assert_system_dump_refused("CrashDumpEnabled=1 with FilterPages=1", machine);
    }

    #[test]
    fn sealed_open_refuses_an_unknown_or_unreadable_system_dump_type() {
        let mut machine = Fake::windows_default();
        machine.dword(CRASH_CONTROL, "CrashDumpEnabled", 4);
        assert_system_dump_refused("CrashDumpEnabled=4", machine.clone());
        machine.text(CRASH_CONTROL, "CrashDumpEnabled", "3");
        assert_system_dump_refused("CrashDumpEnabled has the wrong type", machine.clone());
        machine
            .delete_value(CRASH_CONTROL.hive, CRASH_CONTROL.path, "CrashDumpEnabled")
            .unwrap();
        assert_system_dump_refused("CrashDumpEnabled is missing", machine.clone());
        machine.dword(CRASH_CONTROL, "CrashDumpEnabled", 3);
        machine.fail_reads(CRASH_CONTROL, "CrashDumpEnabled");
        assert_system_dump_refused("CrashDumpEnabled cannot be read", machine);
    }

    #[test]
    fn sealed_open_refuses_a_system_dump_setting_changed_since_boot() {
        let mut machine = Fake::windows_default();
        machine.clock = machine.boot_stamp.unwrap();
        machine.touch(CRASH_CONTROL.hive, CRASH_CONTROL.path);
        assert_system_dump_refused("CrashControl was changed since boot", machine);
    }

    #[test]
    fn sealed_open_refuses_unreadable_crash_control_or_boot_times() {
        let mut machine = Fake::windows_default();
        machine.stamp_unreadable = true;
        assert_system_dump_refused("CrashControl last-write time cannot be read", machine);
        let machine = Fake {
            boot_stamp: None,
            ..Fake::windows_default()
        };
        assert_system_dump_refused("Windows start time cannot be read", machine);
    }

    const SECOND: u64 = 10_000_000;

    #[test]
    fn sealed_open_clock_forward_correction_after_write() {
        let mut machine = Fake::windows_default();
        machine.clock = machine.boot_stamp.unwrap() + 10 * SECOND;
        machine.touch(CRASH_CONTROL.hive, CRASH_CONTROL.path);
        machine.now_stamp += 600 * SECOND;
        assert_system_dump_refused("forward correction hid a post-boot write", machine);
    }

    #[test]
    fn sealed_open_clock_backward_correction() {
        let mut machine = Fake::windows_default();
        machine.now_stamp -= 600 * SECOND;
        assert_system_dump_refused("backward clock correction", machine);
    }

    #[test]
    fn sealed_open_clock_drift_at_limit() {
        let mut machine = Fake::windows_default();
        machine.now_stamp -= 120 * SECOND;
        assert_eq!(check_system_dump(&machine), Ok(7));
    }

    #[test]
    fn sealed_open_clock_drift_past_limit() {
        let mut machine = Fake::windows_default();
        machine.now_stamp += 120 * SECOND + 1;
        assert_system_dump_refused("drift one tick past 120 seconds", machine);
    }

    #[test]
    fn sealed_open_clock_write_equal_to_boot() {
        let mut machine = Fake::windows_default();
        machine.clock = machine.boot_stamp.unwrap() - 1;
        machine.touch(CRASH_CONTROL.hive, CRASH_CONTROL.path);
        assert_system_dump_refused("CrashControl stamp equals boot stamp", machine);
    }

    #[test]
    fn sealed_open_clock_write_in_margin() {
        let mut machine = Fake::windows_default();
        machine.clock = machine.boot_stamp.unwrap() - 119 * SECOND - 1;
        machine.touch(CRASH_CONTROL.hive, CRASH_CONTROL.path);
        assert_system_dump_refused("CrashControl stamp inside the boot margin", machine);
    }

    #[test]
    fn sealed_open_clock_write_at_margin() {
        let mut machine = Fake::windows_default();
        machine.clock = machine.boot_stamp.unwrap() - 120 * SECOND - 1;
        machine.touch(CRASH_CONTROL.hive, CRASH_CONTROL.path);
        assert_system_dump_refused("CrashControl stamp equals the boot margin", machine);
    }

    #[test]
    fn sealed_open_clock_boot_key_unreadable() {
        let machine = Fake {
            boot_stamp_unreadable: true,
            ..Fake::windows_default()
        };
        assert_system_dump_refused("boot registry timestamp read failed", machine);
    }

    #[test]
    fn sealed_open_clock_sample_unreadable() {
        let machine = Fake {
            clock_sample_unreadable: true,
            ..Fake::windows_default()
        };
        assert_system_dump_refused("wall clock or uptime read failed", machine);
    }

    #[test]
    fn sealed_open_clock_zero_crash_control_stamp() {
        let mut machine = Fake::windows_default();
        machine.stamps.clear();
        assert_system_dump_refused("zero CrashControl stamp", machine);
    }

    #[test]
    fn sealed_open_clock_zero_boot_stamp() {
        let machine = Fake {
            boot_stamp: Some(0),
            ..Fake::windows_default()
        };
        assert_system_dump_refused("zero boot stamp", machine);
    }

    #[test]
    fn sealed_open_clock_uptime_overflow() {
        let machine = Fake {
            uptime_ms: (1 << 60) + Fake::windows_default().uptime_ms,
            ..Fake::windows_default()
        };
        assert_system_dump_refused("uptime conversion overflowed", machine);
    }

    #[test]
    fn sealed_open_clock_drift_magnitude_overflow() {
        let mut machine = Fake::windows_default();
        machine.now_stamp = machine.boot_stamp.unwrap() - (u64::MAX % 10_000 + 1);
        machine.uptime_ms = u64::MAX / 10_000;
        assert_system_dump_refused("drift magnitude overflowed", machine);
    }

    #[test]
    fn sealed_open_clock_boot_margin_underflow() {
        let machine = Fake {
            boot_stamp: Some(SECOND),
            now_stamp: 1_201 * SECOND,
            ..Fake::windows_default()
        };
        assert_system_dump_refused("boot margin underflowed", machine);
    }

    fn machine_with_steps(steps: &[(bool, i64)]) -> Fake {
        let mut machine = Fake::windows_default();
        let boot = machine.boot_stamp.unwrap();
        machine.clock = boot - 130 * SECOND - 1;
        machine.touch(CRASH_CONTROL.hive, CRASH_CONTROL.path);
        let mut old = boot + SECOND;
        for &(this_boot, seconds) in steps {
            let new = old.checked_add_signed(seconds * SECOND as i64).unwrap();
            machine.clock_steps.push((this_boot, old, new));
            old = new + SECOND;
        }
        machine
    }

    #[test]
    fn sealed_open_clock_logged_backward_step() {
        assert_system_dump_refused(
            "logged backward step crossed the boot stamp",
            machine_with_steps(&[(true, -121)]),
        );
    }

    #[test]
    fn sealed_open_clock_logged_forward_step() {
        assert_system_dump_refused(
            "logged forward step exceeded 120 seconds",
            machine_with_steps(&[(true, 121)]),
        );
    }

    /// A previous boot's step counts only when its times could be this boot's: one dated more
    /// than the boundary slack before boot is the previous boot's alone.
    #[test]
    fn sealed_open_clock_step_before_boot_is_ignored() {
        let mut machine = machine_with_steps(&[]);
        let boot = machine.boot_stamp.unwrap();
        let old = boot - 600 * SECOND;
        machine.clock_steps.push((false, old, old - 121 * SECOND));
        assert_eq!(check_system_dump(&machine), Ok(7));
    }

    #[test]
    fn sealed_open_clock_step_logged_before_the_boot_marker_at_boot_time_counts() {
        assert_system_dump_refused(
            "logged backward step crossed the boot stamp",
            machine_with_steps(&[(false, -121)]),
        );
    }

    #[test]
    fn sealed_open_clock_query_failure() {
        let machine = Fake {
            clock_log_unreadable: true,
            ..Fake::windows_default()
        };
        assert_system_dump_refused("clock event query failed", machine);
    }

    #[test]
    fn sealed_open_clock_net_zero_steps_exceed_budget() {
        assert_system_dump_refused(
            "four 90-second steps canceled out but exceeded the clock budget",
            machine_with_steps(&[(true, -90), (true, -90), (true, 90), (true, 90)]),
        );
    }

    #[test]
    fn sealed_open_clock_small_steps_exceed_budget() {
        assert_system_dump_refused(
            "small steps exceeded the cumulative clock budget",
            machine_with_steps(&[(true, 1); 121]),
        );
    }

    #[test]
    fn sealed_open_clock_step_and_drift_exceed_budget() {
        let mut machine = machine_with_steps(&[(true, 60)]);
        machine.now_stamp -= 61 * SECOND;
        assert_system_dump_refused("step magnitude plus drift exceeded 120 seconds", machine);
    }

    #[test]
    fn sealed_open_clock_step_and_drift_overflow() {
        let mut machine = Fake::windows_default();
        machine.clock_steps.push((true, 1, u64::MAX));
        machine.now_stamp += 2;
        assert_system_dump_refused("step magnitude plus drift overflowed", machine);
    }

    #[test]
    fn sealed_open_clock_small_step_with_old_write() {
        let machine = machine_with_steps(&[(true, 60)]);
        assert_eq!(check_system_dump(&machine), Ok(7));
    }

    #[test]
    fn sealed_open_allows_system_dumps_without_user_memory() {
        let valid = b"000011-000011-000011-000011-000011-000011-000011-000011";
        for allowed in [0, 2, 3, 7] {
            let mut machine = Fake::windows_default();
            machine.dword(CRASH_CONTROL, "CrashDumpEnabled", allowed);
            machine.dword(LOCAL_DUMPS, "DumpCount", 10);
            let mut ciphertext = Zeroizing::new(vec![0xa5; 64]);
            let key = open_protected(
                &mut ciphertext,
                &mut machine,
                Fake::hold_for_sealed_unlock,
                |buffer| {
                    buffer[..valid.len()].copy_from_slice(valid);
                    Ok(valid.len())
                },
            )
            .unwrap();
            assert_eq!(
                key.digits(),
                b"000011000011000011000011000011000011000011000011"
            );
            assert_eq!(
                machine.writes, 1,
                "CrashDumpEnabled={allowed}: LocalDumps hold did not write its exclusion"
            );
        }
    }

    struct ExclusionProbe(Arc<AtomicBool>);

    impl Drop for ExclusionProbe {
        fn drop(&mut self) {
            self.0
                .store(zero_watch::watched_free_is_zeroed(), Ordering::Relaxed);
        }
    }

    #[test]
    fn sealed_open_keeps_dump_exclusion_through_plaintext_cleanup() {
        let valid = b"000011-000011-000011-000011-000011-000011-000011-000011";
        let cases: &[(&[u8], Option<OpenError>)] = &[
            (valid, None),
            (valid, Some(OpenError::Sealing)),
            (b"\xff", Some(OpenError::NotAKey(KeyError::NotAKey))),
            (b"123", Some(OpenError::NotAKey(KeyError::NotAKey))),
            (&[b'0'; 129], Some(OpenError::NotAKey(KeyError::TooLong))),
        ];
        for (text, expected) in cases {
            let mut ciphertext = Zeroizing::new(vec![0xa5; 256]);
            let released_after_frame_zeroed = Arc::new(AtomicBool::new(false));
            let exclusion = Arc::new(ExclusionProbe(released_after_frame_zeroed.clone()));
            let weak = Arc::downgrade(&exclusion);
            let mut result = None;
            assert!(
                zero_watch::freed_zeroed(ciphertext.as_ptr(), || {
                    result = Some(open_protected(
                        &mut ciphertext,
                        &mut system_dump_machine(),
                        |_| Ok(exclusion),
                        |buffer| {
                            assert!(
                                weak.upgrade().is_some(),
                                "the dump exclusion must be held during decryption"
                            );
                            buffer[..text.len()].copy_from_slice(text);
                            if *expected == Some(OpenError::Sealing) {
                                return Err(OpenError::Sealing);
                            }
                            Ok(text.len())
                        },
                    ));
                }),
                "the decrypted frame must be zeroed when it is freed"
            );

            let result = result.unwrap();
            if let Some(expected) = expected {
                assert_eq!(&result.unwrap_err(), expected);
                assert!(weak.upgrade().is_none());
                assert!(
                    released_after_frame_zeroed.load(Ordering::Relaxed),
                    "the dump exclusion was released before the rejected plaintext frame was zeroed"
                );
            } else {
                let key = result.unwrap();
                assert!(
                    weak.upgrade().is_some(),
                    "the parsed recovery key must retain the dump exclusion"
                );
                assert!(
                    zero_watch::freed_zeroed(key.digits().as_ptr(), || drop(key)),
                    "the parsed recovery key must be zeroed when it is freed"
                );
                assert!(weak.upgrade().is_none());
            }
        }
    }

    #[test]
    fn sealed_open_keeps_dump_exclusion_through_unwind() {
        use std::panic::{catch_unwind, AssertUnwindSafe};

        let mut ciphertext = Zeroizing::new(vec![0xa5; 64]);
        let released_after_zeroing = Arc::new(AtomicBool::new(false));
        let exclusion = Arc::new(ExclusionProbe(released_after_zeroing.clone()));
        assert!(
            zero_watch::freed_zeroed(ciphertext.as_ptr(), || {
                let unwind = catch_unwind(AssertUnwindSafe(|| {
                    open_protected(
                        &mut ciphertext,
                        &mut system_dump_machine(),
                        |_| Ok(exclusion),
                        |buffer| {
                            buffer[0] = 0x42;
                            panic!("fixture decryption panicked");
                        },
                    )
                }));
                assert!(unwind.is_err());
            }),
            "the plaintext buffer must be zeroed during unwind"
        );
        assert!(
            released_after_zeroing.load(Ordering::Relaxed),
            "the dump exclusion was released before the unwinding plaintext buffer was zeroed"
        );
    }
}
