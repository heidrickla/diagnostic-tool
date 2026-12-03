//! A sealed recovery key opens only for the session it was sealed to, is checked and answered,
//! and no digit of it reaches a log, report, action row or Debug output.
use super::*;
use support_wire::{
    ids::{ExecId, Fingerprint, SessionId},
    seal::{UnlockKey, P256_PUBLIC_LEN},
    session::{UnlockAck, UnlockResult},
};

const SESSION: SessionId = SessionId([0x31; 16]);
const MACHINE: Fingerprint = Fingerprint([0x32; 32]);
/// A canary key: every group 11, a multiple of 11, so it is a valid recovery key.
const CANARY_DASHED: &str = "000011-000011-000011-000011-000011-000011-000011-000011";
const CANARY_DIGITS: &str = "000011000011000011000011000011000011000011000011";
const ENGINE: &str = "no unlock engine in this build";
const SEALING: &str = "the sealed key does not open with this session's key";

fn sealed_state() -> (SessionState, SealingKey) {
    let mut state = fixture_state();
    let seal = seal::SessionSeal::generate().unwrap();
    let public = seal.public();
    state.seal = Some(seal);
    state.session = Some(SESSION);
    state.machine = Some(MACHINE);
    state.paired = true;
    (state, public)
}

fn unlock_key(public: &SealingKey, exec: ExecId, text: &str) -> UnlockKey {
    UnlockKey {
        exec_id: exec,
        session_id: SESSION,
        machine: MACHINE,
        volume: "C:".into(),
        sealed: seal::seal_for(public, &SESSION, &MACHINE, &exec, text.as_bytes()),
    }
}

fn reason(ack: Option<UnlockAck>) -> String {
    match ack.expect("a final answer").result {
        UnlockResult::Refused { reason } => reason.to_string(),
        UnlockResult::Accepted => "accepted".into(),
    }
}

fn rows(state: &mut SessionState) -> Vec<ActionRecord> {
    state.flush_records(true, &|_| {});
    let snapshot = state.journal.lock().unwrap().snapshot();
    snapshot
        .entries
        .iter()
        .map(|entry| entry.record.clone())
        .collect()
}

#[test]
fn sealed_unlock_uses_the_verified_dump_exclusion() {
    let source = include_str!("../seal.rs");
    let open = source
        .split_once("pub(super) fn open(")
        .unwrap()
        .1
        .split_once("/// Seals")
        .unwrap()
        .0;
    assert!(
        open.contains("keep_out_of_dumps"),
        "sealed unlock must acquire the verified process dump exclusion"
    );
}

#[test]
fn t13a_a_key_sealed_for_this_session_is_opened_checked_and_answered() {
    let (mut state, public) = sealed_state();
    for (n, text) in [CANARY_DASHED, CANARY_DIGITS].into_iter().enumerate() {
        let ack = state.unlock(unlock_key(&public, ExecId([n as u8 + 1; 16]), text));
        assert_eq!(reason(ack), ENGINE);
    }
    let ack = state.unlock(unlock_key(&public, ExecId([3; 16]), "not a key"));
    assert_eq!(reason(ack), "the sealed text is not a recovery key");
    let rows = rows(&mut state);
    assert_eq!(rows.len(), 3);
    for row in &rows {
        assert_eq!(row.command.as_str(), "bitlocker.unlock");
        assert_eq!(row.state, ActionState::Refused);
        assert_eq!(row.args["volume"].display(), "C:");
        assert_eq!(row.args["key"].display(), WITHHELD);
    }
    assert_eq!(rows[0].outcome.as_ref().unwrap().as_str(), ENGINE);
    assert_eq!(
        state.table.state(ExecId([1; 16])),
        ExecState::Refused {
            reason: ENGINE.into()
        }
    );
}

#[test]
fn t13a_a_key_sealed_to_another_sessions_key_is_refused() {
    let (mut state, _) = sealed_state();
    let other = seal::SessionSeal::generate().unwrap().public();
    let ack = state.unlock(unlock_key(&other, ExecId([1; 16]), CANARY_DASHED));
    assert_eq!(reason(ack), SEALING);
    let (mut state, public) = sealed_state();
    let mut elsewhere = unlock_key(&public, ExecId([2; 16]), CANARY_DASHED);
    elsewhere.session_id = SessionId([0x41; 16]);
    assert_eq!(
        reason(state.unlock(elsewhere)),
        "the key is for another session"
    );
    let mut machine = unlock_key(&public, ExecId([3; 16]), CANARY_DASHED);
    machine.machine = Fingerprint([0x42; 32]);
    assert_eq!(
        reason(state.unlock(machine)),
        "the key is for another machine"
    );
}

#[test]
fn t13a_a_repeated_exec_id_is_answered_from_the_table_without_opening_again() {
    let (mut state, public) = sealed_state();
    let exec = ExecId([1; 16]);
    assert_eq!(
        reason(state.unlock(unlock_key(&public, exec, CANARY_DASHED))),
        ENGINE
    );
    // Opened again, this frame would be refused as unsealable: the stored answer comes back.
    let other = seal::SessionSeal::generate().unwrap().public();
    assert_eq!(
        reason(state.unlock(unlock_key(&other, exec, CANARY_DASHED))),
        ENGINE
    );
    assert_eq!(rows(&mut state).len(), 1);
    assert_eq!(
        state.control.get(&exec),
        Some(&ExecState::Refused {
            reason: ENGINE.into()
        })
    );
}

#[test]
fn t13a_malformed_ciphertext_is_refused() {
    let (mut state, public) = sealed_state();
    let mut changed = unlock_key(&public, ExecId([1; 16]), CANARY_DASHED);
    changed.sealed.ciphertext[0] ^= 1;
    let mut nonce = unlock_key(&public, ExecId([2; 16]), CANARY_DASHED);
    nonce.sealed.nonce[0] ^= 1;
    let mut point = unlock_key(&public, ExecId([3; 16]), CANARY_DASHED);
    point.sealed.ephemeral = SealingKey([4; P256_PUBLIC_LEN]);
    let mut tag_only = unlock_key(&public, ExecId([4; 16]), CANARY_DASHED);
    tag_only.sealed.ciphertext.truncate(16);
    // Sealed as another command: the associated data no longer matches.
    let mut rebound = unlock_key(&public, ExecId([5; 16]), CANARY_DASHED);
    rebound.exec_id = ExecId([6; 16]);
    for key in [changed, nonce, point, tag_only, rebound] {
        assert_eq!(reason(state.unlock(key)), SEALING);
    }
    let ack = state.unlock(unlock_key(&public, ExecId([7; 16]), CANARY_DASHED));
    assert_eq!(reason(ack), ENGINE);
}

#[test]
fn t13a_the_canary_reaches_no_log_report_row_or_debug_output() {
    let (mut state, public) = sealed_state();
    let mut seen = Vec::new();
    for (n, text) in [CANARY_DASHED, CANARY_DIGITS].into_iter().enumerate() {
        let key = unlock_key(&public, ExecId([n as u8 + 1; 16]), text);
        seen.push(format!("{key:?} {:?} {:?}", key.sealed, state.seal));
        let ack = state.unlock(key);
        seen.push(serde_json::to_string(&ack).unwrap());
        seen.push(format!("{ack:?}"));
        assert_eq!(reason(ack), ENGINE);
    }
    let events = Mutex::new(Vec::new());
    state.flush_records(true, &|event| {
        events.lock().unwrap().push(format!("{event:?}"))
    });
    seen.extend(events.into_inner().unwrap());
    seen.push(format!("{:?}", state.control));
    let journal = state.journal.lock().unwrap();
    let page = journal.page(0).expect("journal page");
    seen.push(serde_json::to_string(&page).unwrap());
    let snapshot = journal.snapshot();
    seen.push(format!("{:?}", snapshot.entries));
    seen.extend(crate::report::action_lines(&snapshot));
    assert_eq!(snapshot.entries.len(), 2);
    // A predicate, so a failure never prints what it found.
    let leaked = seen
        .iter()
        .any(|text| text.contains(CANARY_DIGITS) || text.contains(CANARY_DASHED));
    assert!(!leaked, "a canary digit run reached the app's output");
}

#[cfg(debug_assertions)]
#[tokio::test]
async fn t13a_the_link_answers_a_key_sealed_to_its_hello() {
    let (endpoint, listener, server) = loopback_endpoint().await;
    let (_stop, stop_rx) = watch::channel(None);
    let identity = Identity::fixture([7; 32]);
    let machine = identity.fingerprint();
    let app = run_session(
        endpoint,
        identity,
        seal::SessionSeal::generate().unwrap(),
        console_session(stop_rx, Arc::default()),
        &|_| {},
        false,
    );
    let relay = async {
        let mut relay = accept_relay(&listener, server).await;
        let (_, hello) = admit_hello(&mut relay, 9, 0, None).await;
        let session = SessionId([9; 16]);
        let exec = ExecId([9; 16]);
        let sealed = seal::seal_for(
            &hello.sealing_key,
            &session,
            &machine,
            &exec,
            CANARY_DASHED.as_bytes(),
        );
        send_relay(
            &mut relay,
            RelayToApp::UnlockKey(UnlockKey {
                exec_id: exec,
                session_id: session,
                machine,
                volume: "C:".into(),
                sealed,
            }),
        )
        .await;
        let ack = loop {
            let frame = read_app(&mut relay).await;
            if let AppToRelay::UnlockAck(ack) = frame {
                break ack;
            }
        };
        end_console_session(&mut relay).await;
        // The refusal row goes up as a journal page; reading on until the app closes keeps that
        // send from failing before the app reads the end.
        while let Some(Ok(_)) = relay.next().await {}
        ack
    };
    let (result, ack) = timeout(Duration::from_secs(10), async { tokio::join!(app, relay) })
        .await
        .expect("the app did not answer the sealed key");
    assert_eq!(result, "The technician ended the session");
    assert_eq!(ack.exec_id, ExecId([9; 16]));
    assert_eq!(reason(Some(ack)), ENGINE);
}

/// The demo session's sealing scalar; its public half is the relay's `--demo` sealing key.
const DEMO_SCALAR: &str = "17db042f64a89a7720802b837f9d10e1d457f2620f9a48cf46a21218d34423c9";

#[test]
fn t13a_a_key_sealed_by_the_dashboard_opens_with_the_apps_private_key() {
    // Written by the dashboard's browser test (tests/browser in ha-support-dashboard).
    let mut frame: serde_json::Value = serde_json::from_str(include_str!(
        "../../../tests/fixtures/seal/dashboard_unlock_key.json"
    ))
    .unwrap();
    assert_eq!(frame["type"], "unlock_key");
    frame.as_object_mut().unwrap().remove("type");
    let key: UnlockKey = serde_json::from_value(frame).unwrap();
    let mut scalar = [0; 32];
    for (n, byte) in scalar.iter_mut().enumerate() {
        *byte = u8::from_str_radix(&DEMO_SCALAR[2 * n..2 * n + 2], 16).unwrap();
    }
    let seal = seal::SessionSeal::fixture(&scalar);
    let mut opened = UnlockKey {
        exec_id: key.exec_id,
        session_id: key.session_id,
        machine: key.machine,
        volume: key.volume.clone(),
        sealed: support_wire::seal::SealedKey {
            ephemeral: key.sealed.ephemeral,
            nonce: key.sealed.nonce,
            ciphertext: key.sealed.ciphertext.clone(),
        },
    };
    let recovered = seal.open(&mut opened).expect("the dashboard's seal opens");
    assert!(recovered.same_as(&support_wire::key::RecoveryKey::parse(CANARY_DASHED).unwrap()));
    let mut state = fixture_state();
    state.seal = Some(seal);
    state.session = Some(key.session_id);
    state.machine = Some(key.machine);
    state.paired = true;
    assert_eq!(reason(state.unlock(key)), ENGINE);
}
