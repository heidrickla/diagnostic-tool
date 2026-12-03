//! The test binary's allocator, which looks at blocks as they are freed: whether every byte
//! of one watched block is zero then, or how many blocks the watching thread frees while a
//! watch runs that still hold a given text. A block is still the program's while it is looked
//! at, so this observes what a freed buffer leaves behind without reading freed memory.
//! Blocks are handed out zeroed, so a text found at free time was written into that block,
//! not left from an earlier owner of the same memory.
use std::alloc::{GlobalAlloc, Layout, System};
use std::cell::Cell;
use std::sync::atomic::{AtomicU8, AtomicUsize, Ordering};

static WATCHED: AtomicUsize = AtomicUsize::new(0);
/// 0 not freed yet, 1 freed all zero, 2 freed holding a byte that is not zero.
static FREED: AtomicU8 = AtomicU8::new(0);
static ONE_AT_A_TIME: std::sync::Mutex<()> = std::sync::Mutex::new(());
/// The text a pattern watch looks for, and how many freed blocks held it.
static PATTERN_AT: AtomicUsize = AtomicUsize::new(0);
static PATTERN_LEN: AtomicUsize = AtomicUsize::new(0);
static HELD_PATTERN: AtomicUsize = AtomicUsize::new(0);

thread_local! {
    /// Set on the thread a pattern watch runs on: other tests free their own copies of the
    /// same digits meanwhile, and those are not the watched code's.
    static WATCHING: Cell<bool> = const { Cell::new(false) };
}

pub struct Watch;

// SAFETY: every call is passed to the system allocator, allocations as zeroed ones; the
// watched block is only read, within its layout, before it is passed on to be freed.
unsafe impl GlobalAlloc for Watch {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        // SAFETY: as the caller's contract.
        unsafe { System.alloc_zeroed(layout) }
    }

    unsafe fn dealloc(&self, block: *mut u8, layout: Layout) {
        if !block.is_null() && block as usize == WATCHED.load(Ordering::SeqCst) {
            // SAFETY: the block is allocated with `layout` until freed just below.
            let zero = (0..layout.size()).all(|i| unsafe { block.add(i).read_volatile() } == 0);
            FREED.store(if zero { 1 } else { 2 }, Ordering::SeqCst);
            WATCHED.store(0, Ordering::SeqCst);
        }
        let len = PATTERN_LEN.load(Ordering::SeqCst);
        let watching = WATCHING.try_with(Cell::get).unwrap_or(false);
        if !block.is_null() && len > 0 && layout.size() >= len && watching {
            let pattern = PATTERN_AT.load(Ordering::SeqCst) as *const u8;
            // SAFETY: the block is allocated with `layout` until freed just below; the
            // pattern lives, unchanged, for as long as the watch is armed.
            let held = (0..=layout.size() - len).any(|at| {
                (0..len).all(|i| unsafe { block.add(at + i).read_volatile() == *pattern.add(i) })
            });
            if held {
                HELD_PATTERN.fetch_add(1, Ordering::SeqCst);
            }
        }
        // SAFETY: as the caller's contract.
        unsafe { System.dealloc(block, layout) }
    }
}

#[global_allocator]
static ALLOCATOR: Watch = Watch;

/// Whether the block at `block` holds only zeros when `free` frees it. Panics when `free`
/// does not free it.
pub fn freed_zeroed(block: *const u8, free: impl FnOnce()) -> bool {
    let _one = ONE_AT_A_TIME
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    FREED.store(0, Ordering::SeqCst);
    WATCHED.store(block as usize, Ordering::SeqCst);
    free();
    WATCHED.store(0, Ordering::SeqCst);
    match FREED.load(Ordering::SeqCst) {
        1 => true,
        2 => false,
        _ => panic!("the watched block was not freed"),
    }
}

/// How many blocks freed on this thread while `run` runs hold `pattern`, whole, at any offset.
pub fn freed_holding(pattern: &[u8], run: impl FnOnce()) -> usize {
    let _one = ONE_AT_A_TIME
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    HELD_PATTERN.store(0, Ordering::SeqCst);
    PATTERN_AT.store(pattern.as_ptr() as usize, Ordering::SeqCst);
    PATTERN_LEN.store(pattern.len(), Ordering::SeqCst);
    WATCHING.with(|on| on.set(true));
    run();
    WATCHING.with(|on| on.set(false));
    PATTERN_LEN.store(0, Ordering::SeqCst);
    HELD_PATTERN.load(Ordering::SeqCst)
}

use crate::filter::{MessageFilter, StreamFilter};
use crate::key::tests::KEY;
use crate::key::RecoveryKey;
use crate::seal::KeyPlaintext;

/// The guard: each key type's memory, and each buffer of the filter that holds a candidate's
/// digits, holds only zeros when it is freed. A plain buffer, freed the same way, does not:
/// the watch sees key bytes.
#[test]
fn key_buffers_hold_only_zeros_when_freed() {
    let plain = KEY.as_bytes().to_vec();
    assert!(!freed_zeroed(plain.as_ptr(), || drop(plain)));

    let key = RecoveryKey::parse(KEY).unwrap();
    let at = key.block();
    assert!(freed_zeroed(at, || drop(key)));

    let mut buffer = Vec::with_capacity(256);
    buffer.extend_from_slice(KEY.as_bytes());
    buffer.extend_from_slice(&[7; 16]);
    let plain = KeyPlaintext::new(buffer, KEY.len());
    let at = plain.block();
    assert!(freed_zeroed(at, || drop(plain)));

    let sealed = crate::seal::SealedKey {
        ephemeral: crate::seal::SealingKey([4; 65]),
        nonce: [5; 12],
        ciphertext: zeroize::Zeroizing::new(KEY.as_bytes().to_vec()),
    };
    let at = sealed.ciphertext.as_ptr();
    assert!(freed_zeroed(at, || drop(sealed)));

    // Half a key held back by the console filter: its held text is zeroed when the next
    // push replaces it, and when the filter is dropped.
    let mut stream = StreamFilter::new();
    assert_eq!(stream.push(b"key: 123453-234564-34"), "key: ");
    let at = stream.held_block();
    assert!(freed_zeroed(at, || {
        stream.push(b"5675-456786");
    }));
    let at = stream.held_block();
    assert!(freed_zeroed(at, || drop(stream)));

    // The message filter's carry, the same.
    let mut messages = MessageFilter::new();
    let mut first = String::from("printed 123453-234564-345675");
    messages.filter_strings(&mut [&mut first]);
    let at = messages.carry_block();
    let mut second = String::from("-456786 and on");
    assert!(freed_zeroed(at, || {
        messages.filter_strings(&mut [&mut second]);
    }));
    let mut third = String::from("123453-234564");
    messages.filter_strings(&mut [&mut third]);
    let at = messages.carry_block();
    assert!(freed_zeroed(at, || drop(messages)));
}

/// The guard: the resume token's text is in no block freed while a hello or welcome is
/// encoded, filtered, sent and read: every buffer it passes through is zeroed. A plain copy,
/// freed the same way, is seen.
#[test]
fn a_resume_token_leaves_no_copy_in_freed_memory() {
    use crate::envelope::{decode, encode, WIRE_VERSION};
    use crate::filter::OutboundFilter;
    use crate::ids::{InstanceId, MachineKey, ResumeToken, SessionId};
    use crate::messages::{AppToRelay, Link, RelayToApp};
    use crate::session::{AppHello, RelayCursors, SessionLimits, Welcome};

    let token = [0xc5; 32];
    let text = crate::ids::hex(&token);
    let pattern = text.as_bytes();
    let copy = text.clone();
    assert_eq!(freed_holding(pattern, || drop(copy)), 1);

    let welcome = RelayToApp::Welcome(Welcome {
        session_id: SessionId([1; 16]),
        resume: ResumeToken::new(token),
        limits: SessionLimits {
            session_seconds: 1,
            warning_seconds: 1,
            grace_seconds: 1,
        },
        cursors: RelayCursors::default(),
    });
    let hello = AppToRelay::Hello(AppHello {
        wire: WIRE_VERSION,
        app_version: "1.0.0".into(),
        machine_key: MachineKey([2; 32]),
        instance_id: InstanceId([3; 16]),
        boot_ms: 4,
        resume: Some(ResumeToken::new(token)),
        sealing_key: crate::seal::SealingKey([4; 65]),
    });
    let held = freed_holding(pattern, || {
        let frame = encode(&welcome).unwrap();
        assert!(frame.contains(&*text));
        drop(frame);
    });
    assert_eq!(held, 0, "encode");
    let held = freed_holding(pattern, || {
        let frame = OutboundFilter::new().encode(&hello).unwrap();
        assert!(frame.contains(&*text));
        drop(frame);
    });
    assert_eq!(held, 0, "outbound encode");
    let sent = String::from(&*encode(&welcome).unwrap());
    let held = freed_holding(pattern, || {
        let read = decode::<RelayToApp>(Link::Friend, &sent).unwrap();
        let RelayToApp::Welcome(read) = read.body else {
            panic!("not a welcome");
        };
        assert!(read.resume.same_as(&ResumeToken::new(token)));
    });
    assert_eq!(held, 0, "decode");
}

/// The guard: partial key residue, which a field shows and keeps as its source shape until it
/// is decided, is in no block freed while the outbound encoder captures, filters and writes
/// it, in a field or in a map label renamed on a collision. A plain copy is seen.
#[test]
fn partial_key_residue_leaves_no_copy_in_freed_memory_when_encoded() {
    use crate::action::{ActionKind, ActionRecord, ActionState, Actor, ArgValue};
    use crate::filter::{OutboundFilter, WITHHELD};
    use crate::ids::ActionId;
    use crate::messages::{AppToRelay, JournalEntries};
    use crate::text::Filtered;

    let partial = "123453-234564-345675";
    let copy = String::from(partial);
    assert_eq!(freed_holding(partial.as_bytes(), || drop(copy)), 1);
    // Two labels that read the same once the key is withheld: one is renamed.
    let typed = format!("{partial} x {KEY}");
    let literal = format!("{partial} x {WITHHELD}");
    let body = AppToRelay::JournalEntries(JournalEntries {
        from: 1,
        entries: vec![crate::action::JournalEntry {
            index: 1,
            at_ms: 1,
            record: ActionRecord {
                action_id: ActionId([1; 16]),
                exec_id: None,
                actor: Actor::App,
                kind: ActionKind::Session,
                command: Filtered::new(&format!("ran {partial} and stopped")),
                args: [
                    (typed.as_str(), ArgValue::Flag { value: true }),
                    (literal.as_str(), ArgValue::Flag { value: false }),
                ]
                .into_iter()
                .collect(),
                started_ms: None,
                ended_ms: None,
                state: ActionState::Done,
                outcome: None,
                error: None,
                progress: None,
            },
        }],
    });
    let held = freed_holding(partial.as_bytes(), || {
        let frame = OutboundFilter::new().encode(&body).unwrap();
        assert!(frame.contains(partial));
        drop(frame);
    });
    assert_eq!(
        held, 0,
        "outbound encode left partial residue in freed memory"
    );
}
