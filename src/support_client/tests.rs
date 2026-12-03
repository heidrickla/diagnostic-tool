use super::*;
use rcgen::{generate_simple_self_signed, CertifiedKey};
use rustls::{
    pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer, ServerName},
    ServerConfig,
};
use support_wire::{filter::WITHHELD, ids::Nonce, session::ClientActor};
use tokio_rustls::TlsAcceptor;

#[cfg(all(windows, debug_assertions))]
mod script_runs;
mod sealed_keys;

const KEY: &str = "000011-000022-000033-000044-000055-000066-000077-000088";
const FIRST: &str = "000011-000022-000033-000044-";
const LAST: &str = "000055-000066-000077-000088";

#[cfg(all(windows, debug_assertions))]
#[tokio::test]
async fn t10_pc_samples_start_only_at_pairing_and_stop_on_socket_loss() {
    use support_wire::{
        ids::ConnectionId,
        session::{MonitorSample, Paired},
    };

    let mut state = fixture_state();
    state.sample_pc = Some(|publish, cancel| {
        while !cancel.load(Ordering::Acquire) {
            publish(MonitorSample {
                at_ms: now_ms(),
                cpu_percent: Some(18.0),
                memory_percent: Some(42.0),
                disk_active_percent: Some(8.0),
                disk_bytes_per_s: Some(8192),
                net_bytes_per_s: Some(4096),
            });
            std::thread::sleep(Duration::from_millis(50));
        }
    });
    let (_stop, stop_rx) = watch::channel(None);
    let local = LocalSession {
        stop: stop_rx,
        pause: Arc::default(),
        streams: Arc::default(),
        journal: state.journal.clone(),
        started: Instant::now(),
    };
    let (writer, mut reader, mut relay) = wire_pair().await;
    let samples = || {
        local
            .streams
            .lock()
            .unwrap()
            .after(&RelayCursors::default(), 0, &mut BTreeMap::new())
            .iter()
            .filter(|message| matches!(message, AppToRelay::MonitorSample(_)))
            .count()
    };
    let app = async {
        let mut link = LiveLink::new(&writer, &mut reader, RelayCursors::default());
        assert!(link
            .drive(
                &mut state,
                &local,
                Instant::now() + Duration::from_secs(20),
                &mut false,
                &|_| {}
            )
            .await
            .is_err());
    };
    let relay_side = async {
        sleep(Duration::from_millis(250)).await;
        assert_eq!(samples(), 0, "the PC sampler must be idle before pairing");
        send_relay(
            &mut relay,
            RelayToApp::Paired(Paired {
                connection_id: ConnectionId([1; 16]),
                operator: "technician".into(),
            }),
        )
        .await;
        let report = timeout(Duration::from_secs(10), read_app(&mut relay)).await;
        assert!(
            matches!(&report, Ok(AppToRelay::MonitorSample(sample))
                if sample.cpu_percent == Some(18.0)
                    && sample.memory_percent == Some(42.0)
                    && sample.disk_active_percent == Some(8.0)
                    && sample.disk_bytes_per_s == Some(8192)
                    && sample.net_bytes_per_s == Some(4096)),
            "the paired link must send a PC monitor sample, got {report:?}"
        );
        drop(relay);
    };
    tokio::join!(app, relay_side);
    let before = samples();
    sleep(Duration::from_millis(250)).await;
    assert_eq!(
        samples(),
        before,
        "the PC sampler must be idle during reconnect"
    );
}

#[cfg(windows)]
#[tokio::test]
async fn t9_reconnect_grace_releases_the_request_while_retries_can_continue() {
    let mut state = fixture_state();
    state.keep_awake = Some(crate::keep_awake::KeepAwake::with_power_api(|_| true).unwrap());
    assert!(state.set_awake_active(true).unwrap().held);
    let mut awake_until = Some(Instant::now());
    retry_wait(sleep(Duration::ZERO), &mut awake_until, &state, &|_| {}).await;
    assert!(awake_until.is_none());
    assert!(!state.awake_state().unwrap().held);
    assert!(state.set_awake_active(true).unwrap().held);
}

#[cfg(all(windows, debug_assertions))]
#[tokio::test]
async fn t9_the_resumed_link_reports_the_actual_keep_awake_state() {
    use support_wire::session::KeepAwake;

    let mut state = fixture_state();
    state.keep_awake = Some(crate::keep_awake::KeepAwake::with_power_api(|_| false).unwrap());
    let (_stop, stop_rx) = watch::channel(None);
    let local = LocalSession {
        stop: stop_rx,
        pause: Arc::default(),
        streams: Arc::default(),
        journal: state.journal.clone(),
        started: Instant::now(),
    };
    let (writer, mut reader, mut relay) = wire_pair().await;
    let mut link = LiveLink::new(&writer, &mut reader, RelayCursors::default());
    link.resuming = true;
    link.handle(
        RelayToApp::KeepAwake(KeepAwake {
            exec_id: ExecId([19; 16]),
            on: true,
        }),
        run_clock_ms(),
        &mut state,
        &local,
        &|_| {},
    )
    .await
    .unwrap();
    for moment in ["on reconnect", "after the toggle"] {
        let report = timeout(Duration::from_secs(2), read_app(&mut relay)).await;
        assert!(
            matches!(&report, Ok(AppToRelay::KeepAwakeState(awake)) if *awake == crate::keep_awake::released()),
            "keep_awake_state {moment} must report what Windows held, got {report:?}"
        );
    }
}

#[cfg(all(windows, debug_assertions))]
#[tokio::test]
async fn t9_a_live_session_holds_keep_awake_by_default() {
    use support_wire::{ids::ConnectionId, session::Paired};

    let mut state = fixture_state();
    state.keep_awake = Some(crate::keep_awake::KeepAwake::with_power_api(|_| true).unwrap());
    let (_stop, stop_rx) = watch::channel(None);
    let local = LocalSession {
        stop: stop_rx,
        pause: Arc::default(),
        streams: Arc::default(),
        journal: state.journal.clone(),
        started: Instant::now(),
    };
    let (writer, mut reader, mut relay) = wire_pair().await;
    let mut link = LiveLink::new(&writer, &mut reader, RelayCursors::default());
    link.handle(
        RelayToApp::Paired(Paired {
            connection_id: ConnectionId([1; 16]),
            operator: "technician".into(),
        }),
        run_clock_ms(),
        &mut state,
        &local,
        &|_| {},
    )
    .await
    .unwrap();
    let report = timeout(Duration::from_secs(2), read_app(&mut relay)).await;
    assert!(
        matches!(report, Ok(AppToRelay::KeepAwakeState(awake)) if awake.held && awake.since_ms.is_some()),
        "a live session must report a held keep-awake request"
    );
}

fn done_button(caption: &str, enabled: bool) -> support_wire::view::Button {
    support_wire::view::Button {
        action: "ui.hardware.done".into(),
        caption: caption.into(),
        enabled,
    }
}

/// A hardware view whose only difference between versions is what the test changes.
fn hardware_view(
    heading: &str,
    buttons: Vec<support_wire::view::Button>,
) -> support_wire::view::View {
    support_wire::view::View::Hardware(support_wire::view::HardwareView {
        title: "Hardware".into(),
        heading: heading.into(),
        intro: "".into(),
        sections: vec![],
        sections_page: Default::default(),
        buttons,
    })
}

#[test]
fn t7_click_on_an_older_version_with_the_control_unchanged_is_accepted() {
    t7_click(
        0,
        vec![
            hardware_view("one", vec![done_button("Done", true)]),
            hardware_view("two", vec![done_button("Done", true)]),
            hardware_view("three", vec![done_button("Done", true)]),
        ],
        1,
        ExecState::Done,
        1,
    );
}

#[test]
fn t7_click_is_refused_when_its_control_is_now_disabled() {
    t7_click(
        0,
        vec![
            hardware_view("one", vec![done_button("Done", true)]),
            hardware_view("two", vec![done_button("Done", false)]),
        ],
        1,
        refused("the control is disabled"),
        0,
    );
}

#[test]
fn t7_click_is_refused_when_its_control_is_gone() {
    t7_click(
        0,
        vec![
            hardware_view("one", vec![done_button("Done", true)]),
            hardware_view("two", vec![]),
        ],
        1,
        refused("the control is unavailable"),
        0,
    );
}

#[test]
fn t7_click_is_refused_when_its_control_now_means_something_else() {
    t7_click(
        0,
        vec![
            hardware_view("one", vec![done_button("Done", true)]),
            hardware_view("two", vec![done_button("Discard", true)]),
        ],
        1,
        refused("the control changed before the click arrived"),
        0,
    );
}

#[test]
fn t7_click_naming_a_version_never_shown_is_refused() {
    t7_click(
        0,
        vec![hardware_view("one", vec![done_button("Done", true)])],
        2,
        refused("the view changed before the click arrived"),
        0,
    );
}

#[test]
fn replica_refuses_a_click_from_the_previous_window_generation() {
    let mut slot = ViewSlot::default();
    slot.open(hardware_view("first", vec![done_button("Done", true)]));
    let first = slot.snapshot_at(Instant::now(), false).unwrap();
    slot.open(hardware_view("reopened", vec![done_button("Done", true)]));
    let second = slot.snapshot_at(Instant::now(), false).unwrap();
    assert_ne!(
        second.generation, first.generation,
        "a reopened window must have a fresh generation"
    );
    assert_eq!(
        second.version, 1,
        "a new generation must start at version one"
    );

    let mut invoke = fixture_invoke(ExecId([1; 16]), 0);
    invoke.command = "ui.hardware.done".into();
    invoke.view = Some(ViewRef {
        generation: first.generation,
        version: first.version,
    });
    let (click, mut answer) = UiClick::new(invoke, Deadline(u64::MAX));
    let views = slot.for_click(&click);
    let mut dispatched = false;
    click.dispatch(&views, Some(()), |()| dispatched = true);
    assert_eq!(
        answer.try_recv().unwrap(),
        refused("the view changed before the click arrived"),
        "a click from another generation must be refused"
    );
    assert!(!dispatched, "a previous generation's click must never run");
}

#[test]
fn t7_click_on_a_control_the_named_view_lacked_is_refused() {
    t7_click(
        0,
        vec![
            hardware_view("one", vec![]),
            hardware_view("two", vec![done_button("Done", true)]),
        ],
        1,
        refused("the control is unavailable"),
        0,
    );
}

#[test]
fn t7_disabled_click_is_refused_without_dispatch() {
    t7_click(
        0,
        vec![hardware_view("one", vec![done_button("Done", false)])],
        1,
        refused("the control is disabled"),
        0,
    );
}

#[test]
fn t7_expired_click_is_refused_without_dispatch() {
    let mut state = fixture_state();
    let id = ExecId([7; 16]);
    let mut invoke = fixture_invoke(id, 0);
    invoke.command = "ui.hardware.done".into();
    invoke.valid_for_ms = 0;
    let record = invoke_record(&invoke);
    let answer = state.queue_click_arrived(invoke, &record, &|_| {
        panic!("an expired click reached the support window")
    });
    assert_eq!(answer, expired("command expired before delivery"));
    assert!(state.clicks.is_empty(), "an expired click was queued");
}

#[test]
fn t7_received_click_survives_link_replacement_and_duplicates() {
    t7_click(
        0,
        vec![hardware_view("one", vec![done_button("Done", true)])],
        1,
        ExecState::Done,
        1,
    );
}

/// Shows `views` in order, then delivers a click that names `version`.
fn t7_click(
    age_ms: u64,
    views: Vec<support_wire::view::View>,
    version: u64,
    expected: ExecState,
    runs: usize,
) {
    use std::cell::RefCell;

    let mut state = fixture_state();
    let id = ExecId([1; 16]);
    let mut invoke = fixture_invoke(id, age_ms);
    invoke.command = "ui.hardware.done".into();
    invoke.valid_for_ms = exec::CLICK_MAX_AGE_MS.saturating_sub(age_ms);
    let mut slot = ViewSlot::default();
    let mut snapshots = views.into_iter().map(|view| {
        slot.update(view);
        slot.snapshot_at(Instant::now(), false).unwrap()
    });
    let generation = snapshots.next().unwrap().generation;
    snapshots.for_each(drop);
    invoke.view = Some(ViewRef {
        generation,
        version,
    });
    let record = invoke_record(&invoke);
    let pending = RefCell::new(None);
    state.submit(record.clone(), |state, record| {
        state.queue_click_arrived(invoke, record, &|event| {
            let Event::Click(click) = event else {
                panic!("expected a GUI click")
            };
            pending.replace(Some(click));
        })
    });
    assert_eq!(state.table.state(id), ExecState::Received);
    state.submit(record, |_, _| panic!("a duplicate entered the GUI queue"));
    let mut dispatched = 0;
    let click = pending.into_inner().unwrap();
    let views = slot.for_click(&click);
    click.dispatch(&views, Some(()), |_| dispatched += 1);
    state.collect_clicks(false);
    state.flush_records(true, &|_| {});
    assert_eq!(
        state.table.state(id),
        expected,
        "the named snapshot must determine the click outcome"
    );
    assert_eq!(
        dispatched, runs,
        "the click ran an unexpected number of times"
    );
    assert!(state.queue.is_empty(), "the click queued toolkit work");
}

#[test]
fn t7_an_unchanged_view_does_not_start_a_new_version() {
    let mut slot = ViewSlot::default();
    let view = hardware_view("one", vec![done_button("Done", true)]);
    slot.update(view.clone());
    assert_eq!(slot.snapshot_at(Instant::now(), false).unwrap().version, 1);
    slot.update(view.clone());
    slot.update(view);
    assert!(slot.snapshot_at(Instant::now(), false).is_none());
    slot.update(hardware_view("two", vec![done_button("Done", true)]));
    assert_eq!(slot.snapshot_at(Instant::now(), false).unwrap().version, 2);
}

#[test]
fn t7_a_version_stays_for_the_time_a_click_can_name_it() {
    let start = Instant::now();
    let mut slot = ViewSlot::default();
    slot.update(hardware_view("one", vec![]));
    let first = slot.snapshot_at(start, false).unwrap();
    let mut at = start;
    for heading in ["two", "three", "four"] {
        at += Duration::from_secs(1);
        slot.update(hardware_view(heading, vec![]));
        slot.snapshot_at(at, false).unwrap();
    }
    let kept = |slot: &ViewSlot, version| {
        slot.named(ViewRef {
            generation: first.generation,
            version,
        })
        .is_some()
    };
    assert!(
        kept(&slot, 1),
        "a version a click could still name was dropped"
    );
    at += Duration::from_millis(2 * exec::CLICK_MAX_AGE_MS + 1);
    slot.update(hardware_view("five", vec![]));
    slot.snapshot_at(at, false).unwrap();
    assert!(!kept(&slot, 1), "a version no click can name was kept");
    assert!(kept(&slot, 5), "the showing version was dropped");
}

#[test]
fn resuming_republishes_the_model_with_a_fresh_version_in_its_generation() {
    let mut slot = ViewSlot::default();
    let mut streams = Streams::default();
    slot.update(hardware_view("one", vec![]));
    let mut sent = BTreeMap::new();
    slot.publish(&mut streams);
    let first = match streams
        .after(&RelayCursors::default(), 0, &mut sent)
        .pop()
        .unwrap()
    {
        AppToRelay::ViewSnapshot(snapshot) => snapshot,
        _ => panic!("expected initial snapshot"),
    };
    streams.refresh_views();
    slot.publish(&mut streams);
    let resumed = match streams
        .after(&RelayCursors::default(), 0, &mut sent)
        .pop()
        .unwrap()
    {
        AppToRelay::ViewSnapshot(snapshot) => snapshot,
        _ => panic!("expected refreshed snapshot"),
    };
    assert_eq!(resumed.generation, first.generation);
    assert_eq!(
        resumed.version,
        first.version + 1,
        "resume must publish a rising version"
    );
    assert_eq!(resumed.view, first.view);
}

#[test]
fn t6a_notices_only_name_current_dependencies() {
    let notices = include_str!("../../THIRD_PARTY_NOTICES.md");
    for removed in ["axum", "reqwest", "jsonwebtoken"] {
        assert!(!notices.contains(removed), "stale notice for {removed}");
    }
}

#[test]
fn t6a_delivery_refusals_and_expirations_are_recorded() {
    let mut state = fixture_state();
    for (byte, age_ms, expected) in [
        (1, 0, ActionState::Refused),
        (2, 60_000, ActionState::Expired),
    ] {
        let id = ExecId([byte; 16]);
        let invoke = fixture_invoke(id, age_ms);
        state.submit(invoke_record(&invoke), |state, record| {
            state.invoke_arrived(invoke, record, true)
        });
        assert_eq!(state.table.state(id), ExecState::Received);
        assert!(!state.control.contains_key(&id));
        state.flush_records(true, &|_| {});
        let Some(AppToRelay::JournalEntries(page)) =
            state.journal.lock().unwrap().page(u64::from(byte - 1))
        else {
            panic!("missing journal record for {expected:?}");
        };
        assert_eq!(page.entries[0].record.state, expected);
        assert_eq!(page.entries[0].record.exec_id, Some(id));
    }
}

fn fixture_state() -> SessionState {
    SessionState::new(Arc::new(Mutex::new(ActionJournal::default())))
}

fn fixture_invoke(exec_id: ExecId, age_ms: u64) -> AppInvoke {
    AppInvoke {
        grant_id: GrantId([0; 16]),
        exec_id,
        actor: ClientActor::Operator,
        command: "os.version".into(),
        args: Vec::new(),
        view: None,
        // os.version's resend window is 60 s, and the tests name a click's age within it.
        valid_for_ms: 60_000u64.saturating_sub(age_ms),
    }
}

#[tokio::test]
async fn t6fix_worker_progress_precedes_the_final_record() {
    let mut state = fixture_state();
    let id = ExecId([0xad; 16]);
    let mut invoke = fixture_invoke(id, 0);
    invoke.command = "disk.free".into();
    state.submit(invoke_record(&invoke), |state, record| {
        state.invoke_arrived(invoke, record, false)
    });
    let deadline = Instant::now() + Duration::from_secs(5);
    state.start_next(deadline, &|_| {});
    timeout(Duration::from_secs(5), async {
        while state.running.is_some() {
            state.finish_ready().await;
            state.flush_records(true, &|_| {});
            tokio::task::yield_now().await;
        }
    })
    .await
    .unwrap();
    let snapshot = state.journal.lock().unwrap().snapshot();
    let entries: Vec<_> = snapshot.entries.iter().map(|entry| &entry.record).collect();
    assert_eq!(entries[0].state, ActionState::Running);
    assert!(entries.last().unwrap().state.is_final());
    assert!(entries[1..entries.len() - 1]
        .iter()
        .any(|record| record.exec_id == Some(id) && record.progress.is_some()));
}

#[tokio::test]
async fn t6fix_worker_slot_keeps_the_latest_update_during_backpressure() {
    let mut state = SessionState::new(Arc::new(Mutex::new(ActionJournal::new(2))));
    let id = ExecId([0xb1; 16]);
    let mut record = invoke_record(&fixture_invoke(id, 0));
    record.state = ActionState::Running;
    state.submit(record.clone(), |_, _| ExecState::Running);
    state
        .journal
        .lock()
        .unwrap()
        .append(record.clone(), true)
        .unwrap();

    let (first_sent, first_update) = oneshot::channel();
    let (continue_work, wait_for_poll) = oneshot::channel();
    let progress = Arc::new(Mutex::new(None));
    let worker_progress = progress.clone();
    let task = tokio::spawn(async move {
        let publish = |done| {
            *worker_progress.lock().unwrap() = Some(Progress {
                done,
                total: Some(3),
                ..Progress::default()
            });
        };
        publish(1);
        first_sent.send(()).unwrap();
        wait_for_poll.await.unwrap();
        publish(2);
        publish(3);
        (Instant::now(), Ok(Ran::Output("fixture done".into())))
    });
    state.running = Some(Running {
        id,
        record,
        cancel: Arc::default(),
        task,
        progress,
        deadline: Instant::now() + Duration::from_secs(5),
    });
    first_update.await.unwrap();
    state.finish_ready().await;
    state.flush_records(true, &|_| {});
    continue_work.send(()).unwrap();
    while !state.running.as_ref().unwrap().task.is_finished() {
        tokio::task::yield_now().await;
    }
    state.finish_ready().await;
    state.flush_records(true, &|_| {});
    assert_eq!(state.table.state(id), ExecState::Running);
    assert!(state.journal.lock().unwrap().acknowledge(2));
    state.flush_records(true, &|_| {});
    let snapshot = state.journal.lock().unwrap().snapshot();
    assert_eq!(
        snapshot.entries[0].record.progress.as_ref().unwrap().done,
        3
    );
    assert_eq!(snapshot.entries[1].record.state, ActionState::Done);
    assert_eq!(state.table.state(id), ExecState::Done);
}

#[tokio::test]
async fn t6fix_cancelled_collection_keeps_the_failed_worker_result() {
    use support_wire::session::Cancel;

    let mut state = fixture_state();
    let id = ExecId([0xaf; 16]);
    let cancel_id = ExecId([0xb0; 16]);
    let mut record = invoke_record(&fixture_invoke(id, 0));
    record.state = ActionState::Running;
    state.submit(record.clone(), |_, _| ExecState::Running);
    state
        .journal
        .lock()
        .unwrap()
        .append(record.clone(), true)
        .unwrap();
    let task = tokio::spawn(async {
        (
            Instant::now(),
            Ok(Ran::Failed("fixture worker failed".into())),
        )
    });
    while !task.is_finished() {
        tokio::task::yield_now().await;
    }
    state.running = Some(Running {
        id,
        record,
        cancel: Arc::new(AtomicBool::new(false)),
        task,
        deadline: Instant::now() + Duration::from_secs(60),
        progress: Arc::default(),
    });
    let cancel = Command::from_message(
        RelayToApp::Cancel(Cancel {
            exec_id: cancel_id,
            target_exec_id: id,
        }),
        run_clock_ms(),
    )
    .unwrap();
    state.deferred.push_back(cancel);
    while tokio::task::coop::has_budget_remaining() {
        tokio::task::coop::consume_budget().await;
    }
    assert!(futures_util::poll!(Box::pin(state.dispatch_next(false, &|_| {}))).is_pending());
    state.close(&|_| {}).await;
    let snapshot = state.journal.lock().unwrap().snapshot();
    assert_eq!(snapshot.entries.len(), 3);
    assert_eq!(snapshot.entries[1].record.state, ActionState::Failed);
    assert_eq!(
        snapshot.entries[1].record.error.as_ref().unwrap(),
        "fixture worker failed"
    );
    assert_eq!(snapshot.entries[2].record.exec_id, Some(cancel_id));
    assert_eq!(snapshot.entries[2].record.state, ActionState::Refused);
}

#[tokio::test]
async fn t6a_final_waits_for_journal_space_and_oversize_has_a_record() {
    let mut state = SessionState::new(Arc::new(Mutex::new(ActionJournal::new(1))));
    let id = ExecId([0xab; 16]);
    state.submit(invoke_record(&fixture_invoke(id, 0)), |_, _| {
        ExecState::Running
    });
    state.control.clear();
    let mut record = invoke_record(&fixture_invoke(id, 0));
    record.state = ActionState::Running;
    state
        .journal
        .lock()
        .unwrap()
        .append(record.clone(), true)
        .unwrap();
    record.command = Filtered::new(&"X".repeat(limits::CATCHUP_PAGE_MAX));
    let deadline = Instant::now() + Duration::from_secs(60);
    let task = tokio::spawn(async { (Instant::now(), Ok(Ran::Output("finished".into()))) });
    tokio::task::yield_now().await;
    state.running = Some(Running {
        id,
        record,
        cancel: Arc::new(AtomicBool::new(false)),
        task,
        deadline,
        progress: Arc::default(),
    });
    state.finish_ready().await;
    state.flush_records(true, &|_| {});
    assert_eq!(state.table.state(id), ExecState::Running);
    assert!(!state.control.contains_key(&id));
    assert_eq!(state.journal.lock().unwrap().snapshot().entries[0].index, 1);
    assert!(state.journal.lock().unwrap().acknowledge(1));
    state.flush_records(true, &|_| {});
    assert_eq!(state.control[&id], ExecState::Done);
    let snapshot = state.journal.lock().unwrap().snapshot();
    assert_eq!(snapshot.entries[0].index, 2);
    assert_eq!(snapshot.entries[0].record.state, ActionState::Done);
    assert!(snapshot.entries[0]
        .record
        .error
        .as_ref()
        .unwrap()
        .contains("could not be recorded"));
    assert_eq!(
        snapshot.dropped[0].retention,
        crate::action_journal::Retention::Acknowledged
    );
}

#[test]
fn t6a_relay_reported_refusal_is_recorded() {
    let mut state = fixture_state();
    state.paired = true;
    state.relay_refusal(None, &LinkError::Closed(1008, "admission refused".into()));
    state.relay_refusal(Some("support connection"), &LinkError::Dropped);
    state.relay_refusal(
        Some("support resume attempt"),
        &LinkError::Closed(1008, "resume authority refused".into()),
    );
    state.flush_records(false, &|_| {});
    let snapshot = state.journal.lock().unwrap().snapshot();
    assert_eq!(snapshot.entries.len(), 1);
    assert_eq!(snapshot.entries[0].record.state, ActionState::Refused);
    assert_eq!(snapshot.entries[0].record.command, "support resume attempt");
    assert_eq!(
        snapshot.entries[0].record.outcome.as_ref().unwrap(),
        "resume authority refused"
    );
}

#[tokio::test]
async fn t6a_late_cancel_preserves_a_completed_result() {
    use support_wire::session::Cancel;

    let mut state = fixture_state();
    let id = ExecId([0xab; 16]);
    let cancel_id = ExecId([0xac; 16]);
    let record = invoke_record(&fixture_invoke(id, 0));
    state.submit(record.clone(), |_, _| ExecState::Running);
    let task = tokio::spawn(async { (Instant::now(), Ok(Ran::Output("finished".into()))) });
    tokio::task::yield_now().await;
    assert!(task.is_finished());
    state.running = Some(Running {
        id,
        record,
        cancel: Arc::new(AtomicBool::new(false)),
        task,
        deadline: Instant::now() + Duration::from_secs(1),
        progress: Arc::default(),
    });
    let cancel = Command::from_message(
        RelayToApp::Cancel(Cancel {
            exec_id: cancel_id,
            target_exec_id: id,
        }),
        run_clock_ms(),
    )
    .unwrap();
    state.deferred.push_back(cancel);
    state.dispatch_next(false, &|_| {}).await;
    state.finish_ready().await;
    state.flush_records(true, &|_| {});
    assert_eq!(state.control[&id], ExecState::Done);
    assert_eq!(state.control[&cancel_id], ExecState::target_ended());
    let snapshot = state.journal.lock().unwrap().snapshot();
    assert_eq!(
        snapshot.entries[0].record.outcome.as_ref().unwrap(),
        "finished"
    );
}

#[test]
fn t6a_queued_and_deferred_commands_expire_under_backpressure() {
    let mut state = SessionState::new(Arc::new(Mutex::new(ActionJournal::new(2))));
    let queued = ExecId([0xab; 16]);
    let deferred = ExecId([0xac; 16]);
    let invoke = fixture_invoke(queued, 0);
    state.submit(invoke_record(&invoke), |state, record| {
        state.invoke_arrived(invoke, record, false)
    });
    let now = Instant::now();
    state.queue.front_mut().unwrap().expires = now;
    state.deferred.push_back(
        Command::from_message(
            RelayToApp::Invoke(fixture_invoke(deferred, 60_000)),
            run_clock_ms(),
        )
        .unwrap(),
    );
    for _ in 0..2 {
        state
            .journal
            .lock()
            .unwrap()
            .append(action("toolkit.fixture", "full"), true)
            .unwrap();
    }
    state.expire_commands(Instant::now());
    state.flush_records(true, &|_| {});
    assert_eq!(state.table.state(queued), ExecState::Received);
    assert!(state.queue.is_empty() && state.deferred.is_empty());
    assert!(state.journal.lock().unwrap().acknowledge(2));
    state.flush_records(true, &|_| {});
    assert!(matches!(state.control[&queued], ExecState::Expired { .. }));
    assert!(matches!(
        state.control[&deferred],
        ExecState::Expired { .. }
    ));
    assert!(state
        .journal
        .lock()
        .unwrap()
        .snapshot()
        .entries
        .iter()
        .all(|entry| { entry.record.state == ActionState::Expired }));
}

#[cfg(debug_assertions)]
#[tokio::test]
async fn t6a_deferred_command_has_a_final_record_after_the_link_closes() {
    use support_wire::session::KeepAwake;

    let mut state = SessionState::new(Arc::new(Mutex::new(ActionJournal::new(2))));
    state.paired = true;
    for _ in 0..2 {
        state
            .journal
            .lock()
            .unwrap()
            .append(action("toolkit.fixture", "full"), true)
            .unwrap();
    }
    let pending = ExecId([0xab; 16]);
    state.submit(invoke_record(&fixture_invoke(pending, 0)), |_, _| {
        refused("fixture")
    });
    let (_stop, stop_rx) = watch::channel(None);
    let local = LocalSession {
        stop: stop_rx,
        pause: Arc::new(AtomicBool::new(false)),
        streams: Arc::new(Mutex::new(Streams::default())),
        journal: state.journal.clone(),
        started: Instant::now(),
    };
    {
        let (writer, mut reader, _relay) = wire_pair().await;
        let mut link = LiveLink::new(&writer, &mut reader, RelayCursors::default());
        let deferred = ExecId([0xac; 16]);
        link.handle(
            RelayToApp::KeepAwake(KeepAwake {
                exec_id: deferred,
                on: false,
            }),
            run_clock_ms(),
            &mut state,
            &local,
            &|_| {},
        )
        .await
        .unwrap();
        assert_eq!(state.table.state(deferred), ExecState::Unknown);
    }
    state.close(&|_| {}).await;
    let snapshot = state.journal.lock().unwrap().snapshot();
    assert_eq!(snapshot.entries[1].record.command, "session.keep_awake");
    assert_eq!(snapshot.entries[1].record.state, ActionState::Refused);
}

#[test]
fn t6fix_report_lists_the_evicted_page_with_the_existing_unacknowledged_wording() {
    let mut journal = ActionJournal::new(2);
    for command in ["disk.free", "memory.total"] {
        let mut record = action(command, "fixture");
        record.kind = ActionKind::Check;
        journal.append(record, true).unwrap();
    }
    journal.note_offer(1);
    for _ in 0..2 {
        journal
            .append(action("os.version", "fixture"), false)
            .unwrap();
    }
    let lines = crate::report::action_lines(&journal.snapshot());
    assert_eq!(
        lines
            .iter()
            .filter(|line| line.contains("may not have"))
            .collect::<Vec<_>>(),
        [&"The support service may not have these actions.".to_owned()]
    );
    assert!(lines
        .iter()
        .any(|line| line.contains("#1") && line.contains("disk.free")));
    assert!(!lines.iter().any(|line| line.starts_with("#2 ")));
}

#[test]
fn t6fix_gap_ack_preserves_local_rows_across_resume_until_eviction() {
    use crate::action_journal::Retention;

    let mut journal = ActionJournal::new(2);
    for _ in 0..2 {
        journal
            .append(action("disk.free", "fixture"), true)
            .unwrap();
    }
    assert!(journal.acknowledge(1));
    assert!(journal.note_offer(2));
    journal.offer_gap_instead(false);
    assert!(journal.resume_from(2));
    let snapshot = journal.snapshot();
    assert_eq!(snapshot.entries.len(), 2);
    assert!(snapshot.dropped.is_empty());
    assert!(snapshot.summaries_only);
    assert!(crate::report::action_lines(&snapshot)
        .iter()
        .any(|line| line.starts_with("#2 ")));
    for _ in 0..2 {
        journal
            .append(action("disk.free", "fixture"), true)
            .unwrap();
    }
    let snapshot = journal.snapshot();
    assert!(!snapshot.summaries_only);
    assert_eq!(snapshot.dropped[0].retention, Retention::Acknowledged);
    assert_eq!(snapshot.dropped[1].retention, Retention::Gap);
    assert_eq!(snapshot.dropped[1].range.from, 2);
}

#[test]
fn t6fix_the_timeout_gap_cannot_overlap_or_discard_a_late_write() {
    let mut journal = ActionJournal::new(3);
    for _ in 0..3 {
        journal
            .append(action("disk.free", "fixture"), true)
            .unwrap();
    }
    assert!(journal.acknowledge(1));
    assert!(journal.note_offer(3));
    journal.offer_gap_instead(true);
    let Some(AppToRelay::JournalGap(gap)) = journal.page(1) else {
        panic!("expected a fallback gap");
    };
    assert_eq!((gap.from, gap.to), (2, 2));
    assert!(!journal.resume_from(2));
    assert_eq!(journal.snapshot().through, 1);
    assert!(journal.resume_from(3));
    let snapshot = journal.snapshot();
    assert_eq!(snapshot.entries.len(), 3);
    assert_eq!(snapshot.through, 3);
    assert!(!snapshot.summaries_only);
    assert!(snapshot.dropped.is_empty());
}

#[test]
fn t6a_report_distinguishes_unconfirmed_offers_from_unsent_drops() {
    let mut journal = ActionJournal::new(2);
    for _ in 0..2 {
        journal
            .append(action("toolkit.fixture", "initial"), true)
            .unwrap();
    }
    journal.note_offer(1);
    for _ in 0..2 {
        journal
            .append(action("toolkit.fixture", "after cut"), false)
            .unwrap();
    }
    let lines = crate::report::action_lines(&journal.snapshot());
    assert!(lines[0].contains("before the support service received them"));
    assert_eq!(lines[1], "The support service may not have these actions.");
    assert!(journal.resume_from(1));
    let lines = crate::report::action_lines(&journal.snapshot());
    assert!(lines[0].starts_with("Actions before"));
    assert!(lines[1].contains("were kept neither"));
}

#[cfg(debug_assertions)]
async fn wire_pair() -> (
    Writer,
    Reader,
    WebSocketStream<tokio_rustls::server::TlsStream<TcpStream>>,
) {
    let (endpoint, listener, server) = loopback_endpoint().await;
    let (client, server) = tokio::join!(endpoint.socket(), accept_relay(&listener, server));
    let (sink, reader) = client.unwrap().split();
    (Writer::start(sink, Arc::default()), reader, server)
}

#[cfg(debug_assertions)]
async fn loopback_endpoint() -> (Endpoint, tokio::net::TcpListener, Arc<ServerConfig>) {
    let listener = tokio::net::TcpListener::bind(("127.0.0.1", 0))
        .await
        .unwrap();
    let (server, cert) = fixture_tls();
    let mut endpoint = Endpoint::new("https://localhost")
        .unwrap()
        .with_test_root(cert);
    endpoint.address = Some(listener.local_addr().unwrap());
    (endpoint, listener, server)
}

#[cfg(debug_assertions)]
async fn accept_relay(
    listener: &tokio::net::TcpListener,
    server: Arc<ServerConfig>,
) -> WebSocketStream<tokio_rustls::server::TlsStream<TcpStream>> {
    let (stream, _) = listener.accept().await.unwrap();
    let tls = TlsAcceptor::from(server).accept(stream).await.unwrap();
    tokio_tungstenite::accept_async(tls).await.unwrap()
}

#[cfg(debug_assertions)]
#[tokio::test]
async fn t6fix_pairing_expiry_is_journaled_after_welcome() {
    use support_wire::{
        ids::SessionId,
        session::{Challenge, PairCode, SessionLimits},
    };
    use tokio_tungstenite::tungstenite::protocol::{frame::coding::CloseCode, CloseFrame};

    let (endpoint, listener, server) = loopback_endpoint().await;
    let (stop, stop_rx) = watch::channel(None);
    let journal = Arc::new(Mutex::new(ActionJournal::default()));
    let local = LocalSession {
        stop: stop_rx,
        pause: Arc::default(),
        streams: Arc::default(),
        journal: journal.clone(),
        started: Instant::now(),
    };
    let on_event = |_| {};
    let app = run_session(
        endpoint,
        Identity::fixture([7; 32]),
        seal::SessionSeal::generate().unwrap(),
        local,
        &on_event,
        false,
    );
    let relay = async {
        let mut relay = accept_relay(&listener, server).await;
        relay.next().await.unwrap().unwrap();
        let challenge = RelayToApp::Challenge(Challenge {
            nonce: Nonce([4; 32]),
        });
        relay
            .send(Message::Text(
                envelope::encode(&challenge).unwrap().as_str().into(),
            ))
            .await
            .unwrap();
        relay.next().await.unwrap().unwrap();
        let welcome = RelayToApp::Welcome(Welcome {
            session_id: SessionId([5; 16]),
            resume: ResumeToken::new([6; 32]),
            limits: SessionLimits {
                session_seconds: 60,
                warning_seconds: 0,
                grace_seconds: 0,
            },
            cursors: RelayCursors::default(),
        });
        let code = RelayToApp::PairCode(PairCode {
            code: "fixture code".into(),
            expires_ms: now_ms(),
        });
        for frame in [welcome, code] {
            relay
                .send(Message::Text(
                    envelope::encode(&frame).unwrap().as_str().into(),
                ))
                .await
                .unwrap();
        }
        relay
            .send(Message::Close(Some(CloseFrame {
                code: CloseCode::from(close::CODE_EXPIRED),
                reason: "Pairing code expired".into(),
            })))
            .await
            .unwrap();
        sleep(Duration::from_millis(100)).await;
        stop.send(Some(Stop {
            reason: None,
            at: Instant::now(),
        }))
        .unwrap();
    };
    timeout(Duration::from_secs(5), async { tokio::join!(app, relay) })
        .await
        .unwrap();
    let snapshot = journal.lock().unwrap().snapshot();
    assert_eq!(snapshot.entries.len(), 1);
    assert_eq!(snapshot.entries[0].record.state, ActionState::Refused);
    assert_eq!(
        snapshot.entries[0].record.outcome.as_ref().unwrap(),
        "Pairing code expired"
    );
}

#[cfg(debug_assertions)]
#[tokio::test]
async fn t6fix_nonadvancing_ack_retries_from_the_durable_cursor_then_sends_a_gap() {
    refused_upload(true).await;
}

#[cfg(debug_assertions)]
#[tokio::test]
async fn t6fix_heartbeats_do_not_extend_the_journal_ack_deadline() {
    refused_upload(false).await;
}

#[cfg(debug_assertions)]
async fn refused_upload(reply: bool) {
    use support_wire::{
        messages::JournalAck,
        session::{AppEnd, Ping},
    };

    let (writer, mut reader, mut relay) = wire_pair().await;
    let mut state = fixture_state();
    state.paired = true;
    let (_stop, stop_rx) = watch::channel(None);
    let now = Instant::now();
    let local = LocalSession {
        stop: stop_rx,
        pause: Arc::default(),
        streams: Arc::default(),
        journal: state.journal.clone(),
        started: now,
    };
    for _ in 0..2 {
        local
            .journal
            .lock()
            .unwrap()
            .append(action("disk.free", "fixture"), true)
            .unwrap();
    }
    let mut link = LiveLink::new(
        &writer,
        &mut reader,
        RelayCursors {
            journal_index: Some(1),
            ..RelayCursors::default()
        },
    );
    let mut warned = false;
    let app = link.drive(
        &mut state,
        &local,
        now + Duration::from_secs(30),
        &mut warned,
        &|_| {},
    );
    let relay = async {
        let mut heartbeats = tokio::time::interval(Duration::from_millis(25));
        let mut pages = Vec::new();
        let mut pongs = 0;
        let send =
            |body: RelayToApp| Message::Text(envelope::encode(&body).unwrap().as_str().into());
        loop {
            tokio::select! {
                _ = heartbeats.tick() => relay.send(send(RelayToApp::Ping(Ping { at_ms: 1 }))).await.unwrap(),
                frame = relay.next() => {
                    let frame = frame.unwrap().unwrap().into_text().unwrap();
                    match envelope::decode::<AppToRelay>(Link::Friend, &frame).unwrap().body {
                        AppToRelay::Pong(_) => pongs += 1,
                        AppToRelay::JournalEntries(page) => {
                            assert_eq!(page.from, 2);
                            assert_eq!(page.entries.last().unwrap().index, 2);
                            pages.push(TokioInstant::now());
                            if reply {
                                relay.send(send(RelayToApp::JournalAck(JournalAck { through: 1 }))).await.unwrap();
                            }
                        }
                        AppToRelay::JournalGap(gap) => {
                            assert_eq!((gap.from, gap.to), (2, 2));
                            assert_eq!(gap.counts[0].count, 1);
                            assert!(pages.len() > 1);
                            assert!(pages[1].duration_since(pages[0]) >= Duration::from_millis(25));
                            assert!(pongs > 1);
                            relay.send(send(RelayToApp::JournalAck(JournalAck { through: 2 }))).await.unwrap();
                            relay.send(send(RelayToApp::End(AppEnd { exec_id: None, reason: EndReason::EndedByOperator }))).await.unwrap();
                            return;
                        }
                        other => panic!("unexpected frame {other:?}"),
                    }
                }
            }
        }
    };
    let (result, ()) = timeout(Duration::from_secs(25), async { tokio::join!(app, relay) })
        .await
        .expect("relay did not receive a retry and gap despite exchanging heartbeats");
    if reply {
        assert_eq!(result, Ok(EndReason::EndedByOperator));
        assert_eq!(link.cursors.journal_index, Some(2));
    } else {
        assert_eq!(result, Err(LinkError::JournalStalled));
        assert_eq!(link.cursors.journal_index, Some(1));
    }
    let snapshot = local.journal.lock().unwrap().snapshot();
    assert!(snapshot.entries.iter().any(|entry| entry.index == 2));
}

#[test]
fn t6fix_console_frame_updates_writer_carry_without_changing_offsets() {
    use support_wire::{console::ConsoleOutput, filter::StreamFilter};

    let mut filter = OutboundFilter::new();
    writer_frame(&mut failure_frame(FIRST), &mut filter).unwrap();
    let output = ConsoleOutput {
        offset: 93,
        data: StreamFilter::new().push(b"ready"),
    };
    let frame = writer_frame(&mut AppToRelay::ConsoleOutput(output.clone()), &mut filter).unwrap();
    let decoded = envelope::decode::<AppToRelay>(Link::Friend, &frame).unwrap();
    assert!(matches!(decoded.body, AppToRelay::ConsoleOutput(sent) if sent == output));
    let ending = writer_frame(&mut failure_frame(LAST), &mut filter).unwrap();
    assert!(ending.contains(LAST));
}

#[test]
fn t6fix_console_carry_keeps_the_candidate_through_a_flood_of_complete_escapes() {
    use support_wire::{
        console::ConsoleOutput,
        filter::{StreamFilter, STRING_MAX},
    };

    let mut filter = OutboundFilter::new();
    writer_frame(&mut failure_frame(FIRST), &mut filter).unwrap();
    let escapes = "\x1b[0m".repeat(STRING_MAX / 4 + 1);
    let output = ConsoleOutput {
        offset: 0,
        data: StreamFilter::new().push(escapes.as_bytes()),
    };
    assert_eq!(output.data.as_str(), escapes);
    let frame = writer_frame(&mut AppToRelay::ConsoleOutput(output.clone()), &mut filter).unwrap();
    let decoded = envelope::decode::<AppToRelay>(Link::Friend, &frame).unwrap();
    assert!(matches!(decoded.body, AppToRelay::ConsoleOutput(sent) if sent == output));
    let ending = writer_frame(&mut failure_frame(LAST), &mut filter).unwrap();
    assert!(ending.contains(WITHHELD));
    assert!(!ending.contains(LAST));
}

#[cfg(debug_assertions)]
#[tokio::test]
async fn t6a_writer_task_carries_across_frames() {
    let (writer, _reader, mut relay) = wire_pair().await;
    let mut output = String::new();
    for text in [FIRST, LAST] {
        writer
            .send(AppToRelay::ExecState(ExecStates {
                answers: vec![ExecAnswer {
                    exec_id: ExecId([0xaa; 16]),
                    state: ExecState::Failed {
                        reason: text.into(),
                    },
                }],
            }))
            .await
            .unwrap();
        let frame = relay.next().await.unwrap().unwrap().into_text().unwrap();
        let AppToRelay::ExecState(states) =
            envelope::decode::<AppToRelay>(Link::Friend, frame.as_str())
                .unwrap()
                .body
        else {
            panic!("expected execution state");
        };
        let ExecState::Failed { reason } = &states.answers[0].state else {
            panic!("expected failure");
        };
        output.push_str(reason);
    }
    assert!(output.contains(WITHHELD));
    assert!(!support_wire::filter::contains_key(&output));
}

fn failure_frame(reason: &str) -> AppToRelay {
    AppToRelay::ExecState(ExecStates {
        answers: vec![ExecAnswer {
            exec_id: ExecId([0xa1; 16]),
            state: ExecState::Failed {
                reason: reason.into(),
            },
        }],
    })
}

#[cfg(debug_assertions)]
fn console_frame(offset: u64, text: &str) -> AppToRelay {
    use support_wire::{console::ConsoleOutput, filter::StreamFilter};

    let mut stream = StreamFilter::new();
    let head = stream.push(text.as_bytes());
    let tail = stream.finish();
    AppToRelay::ConsoleOutput(ConsoleOutput {
        offset,
        data: support_wire::text::StreamText::joined([&head, &tail]),
    })
}

#[cfg(debug_assertions)]
async fn outbound_frames(messages: impl IntoIterator<Item = AppToRelay>) -> Vec<AppToRelay> {
    let (writer, _reader, mut relay) = wire_pair().await;
    let mut bodies = Vec::new();
    for message in messages {
        writer.send(message).await.unwrap();
        let frame = relay.next().await.unwrap().unwrap().into_text().unwrap();
        bodies.push(
            envelope::decode::<AppToRelay>(Link::Friend, frame.as_str())
                .unwrap()
                .body,
        );
    }
    bodies
}

#[cfg(debug_assertions)]
fn outbound_text(body: &AppToRelay) -> &str {
    match body {
        AppToRelay::ConsoleOutput(output) => output.data.as_str(),
        AppToRelay::ExecState(states) => match &states.answers[0].state {
            ExecState::Failed { reason } => reason.as_str(),
            _ => panic!("expected failure"),
        },
        AppToRelay::JournalEntries(page) => page.entries[0]
            .record
            .progress
            .as_ref()
            .unwrap()
            .item
            .as_deref()
            .unwrap(),
        _ => panic!("expected text-bearing app frame"),
    }
}

#[cfg(debug_assertions)]
#[tokio::test]
async fn t6afilter_failure_then_console() {
    let bodies = outbound_frames([failure_frame(FIRST), console_frame(0, LAST)]).await;
    assert_eq!(outbound_text(&bodies[0]), FIRST);
    assert!(
        !support_wire::filter::contains_key(&format!(
            "{}{}",
            outbound_text(&bodies[0]),
            outbound_text(&bodies[1]),
        )),
        "failure and console reconstructed a recovery key"
    );
}

#[cfg(debug_assertions)]
#[tokio::test]
async fn t6afilter_console_then_failure() {
    // The second reading joins fields at the omitted group separator.
    let first = FIRST.trim_end_matches('-');
    let bodies = outbound_frames([console_frame(0, first), failure_frame(LAST)]).await;
    assert_eq!(outbound_text(&bodies[0]), first);
    assert!(
        !support_wire::filter::contains_key(&format!(
            "{} {}",
            outbound_text(&bodies[0]),
            outbound_text(&bodies[1]),
        )),
        "console and failure reconstructed a recovery key"
    );
}

#[cfg(debug_assertions)]
#[tokio::test]
async fn t6afilter_console_splits_at_every_group_boundary() {
    let mut leaked = Vec::new();
    for group in 1..8 {
        let cut = 7 * group;
        let (first, last) = KEY.split_at(cut);
        let bodies =
            outbound_frames([console_frame(0, first), console_frame(cut as u64, last)]).await;
        assert_eq!(outbound_text(&bodies[0]), first);
        if support_wire::filter::contains_key(&format!(
            "{}{}",
            outbound_text(&bodies[0]),
            outbound_text(&bodies[1]),
        )) {
            leaked.push(group);
        }
    }
    assert!(leaked.is_empty(), "key leaked after groups {leaked:?}");
}

#[cfg(debug_assertions)]
#[tokio::test]
async fn t6afilter_progress_then_console() {
    let mut journal = ActionJournal::default();
    let mut record = action("toolkit.fixture", "running");
    record.state = ActionState::Running;
    record.progress = Some(Progress {
        item: Some(FIRST.into()),
        ..Progress::default()
    });
    journal.append(record, true).unwrap();
    let bodies = outbound_frames([journal.page(0).unwrap(), console_frame(0, LAST)]).await;
    assert_eq!(outbound_text(&bodies[0]), FIRST);
    assert!(
        !support_wire::filter::contains_key(&format!(
            "{}{}",
            outbound_text(&bodies[0]),
            outbound_text(&bodies[1]),
        )),
        "progress and console reconstructed a recovery key"
    );
}

#[cfg(debug_assertions)]
#[tokio::test]
async fn t6afilter_mask_keeps_console_byte_offsets() {
    let tail = format!("{LAST} tail \u{03bb}\r\n");
    let offset = 93;
    let next = offset + tail.len() as u64;
    let bodies = outbound_frames([
        failure_frame(FIRST),
        console_frame(offset, &tail),
        console_frame(next, "next"),
    ])
    .await;
    let [_, AppToRelay::ConsoleOutput(masked), AppToRelay::ConsoleOutput(after)] =
        bodies.as_slice()
    else {
        panic!("expected two console frames");
    };
    assert_eq!(masked.offset, offset);
    assert_eq!(masked.data.len(), tail.len());
    assert_eq!(after.offset, masked.offset + masked.data.len() as u64);
    assert_eq!(after.data.as_str(), "next");
    assert!(masked.data.ends_with(" tail \u{03bb}\r\n"));
    assert!(
        !masked.data.contains(LAST),
        "console kept the key suffix at unchanged offsets"
    );
}

#[cfg(debug_assertions)]
type FixtureRelay = WebSocketStream<tokio_rustls::server::TlsStream<TcpStream>>;

#[cfg(debug_assertions)]
async fn send_relay(relay: &mut FixtureRelay, body: RelayToApp) {
    relay
        .send(Message::Text(
            envelope::encode(&body).unwrap().as_str().into(),
        ))
        .await
        .unwrap();
}

#[cfg(debug_assertions)]
async fn read_app(relay: &mut FixtureRelay) -> AppToRelay {
    let frame = relay.next().await.unwrap().unwrap().into_text().unwrap();
    envelope::decode::<AppToRelay>(Link::Friend, frame.as_str())
        .unwrap()
        .body
}

#[cfg(debug_assertions)]
async fn admit_console(
    relay: &mut FixtureRelay,
    session: u8,
    offset: u64,
    resume: Option<&ResumeToken>,
) -> ResumeToken {
    admit_hello(relay, session, offset, resume).await.0
}

/// Admits the app as `admit_console` does, and returns its hello too.
#[cfg(debug_assertions)]
async fn admit_hello(
    relay: &mut FixtureRelay,
    session: u8,
    offset: u64,
    resume: Option<&ResumeToken>,
) -> (ResumeToken, support_wire::session::AppHello) {
    use support_wire::{
        ids::{ConnectionId, SessionId},
        session::{Challenge, PairCode, Paired, SessionLimits},
    };

    let AppToRelay::Hello(hello) = read_app(relay).await else {
        panic!("expected hello");
    };
    match (&hello.resume, resume) {
        (None, None) => {}
        (Some(actual), Some(expected)) => assert!(actual.same_as(expected)),
        _ => panic!("unexpected resume token presence"),
    }
    let exchange = if resume.is_some() { 2 } else { 1 };
    send_relay(
        relay,
        RelayToApp::Challenge(Challenge {
            nonce: Nonce([exchange; 32]),
        }),
    )
    .await;
    assert!(matches!(read_app(relay).await, AppToRelay::Proof(_)));
    let token = ResumeToken::new([exchange; 32]);
    send_relay(
        relay,
        RelayToApp::Welcome(Welcome {
            session_id: SessionId([session; 16]),
            resume: ResumeToken::new(*token.as_bytes()),
            limits: SessionLimits {
                session_seconds: 60,
                warning_seconds: 0,
                grace_seconds: 0,
            },
            cursors: RelayCursors {
                console_offset: offset,
                ..RelayCursors::default()
            },
        }),
    )
    .await;
    if resume.is_none() {
        send_relay(
            relay,
            RelayToApp::PairCode(PairCode {
                code: "fixture code".into(),
                expires_ms: now_ms() + 60_000,
            }),
        )
        .await;
        send_relay(
            relay,
            RelayToApp::Paired(Paired {
                connection_id: ConnectionId([session; 16]),
                operator: "fixture technician".into(),
            }),
        )
        .await;
    }
    (token, hello)
}

#[cfg(debug_assertions)]
fn append_console(streams: &Mutex<Streams>, text: &str) {
    let mut streams = streams.lock().unwrap();
    assert!(streams.console_bytes(text.as_bytes()));
    streams.finish_console();
}

#[cfg(debug_assertions)]
async fn read_console(relay: &mut FixtureRelay, offset: u64, expected: &str) {
    let AppToRelay::ConsoleOutput(output) = read_app(relay).await else {
        panic!("expected console output");
    };
    assert_eq!(output.offset, offset);
    assert_eq!(output.data.as_str(), expected);
}

#[cfg(debug_assertions)]
async fn end_console_session(relay: &mut FixtureRelay) {
    send_relay(
        relay,
        RelayToApp::End(support_wire::session::AppEnd {
            exec_id: None,
            reason: EndReason::EndedByOperator,
        }),
    )
    .await;
}

#[cfg(debug_assertions)]
fn console_session(
    stop: watch::Receiver<Option<Stop>>,
    streams: Arc<Mutex<Streams>>,
) -> LocalSession {
    LocalSession {
        stop,
        pause: Arc::default(),
        streams,
        journal: Arc::default(),
        started: Instant::now(),
    }
}

#[cfg(debug_assertions)]
async fn console_across_sockets(
    close_frame: Option<tokio_tungstenite::tungstenite::protocol::CloseFrame>,
) {
    let (endpoint, listener, server) = loopback_endpoint().await;
    let (_stop, stop_rx) = watch::channel(None);
    let streams = Arc::new(Mutex::new(Streams::default()));
    append_console(&streams, FIRST);
    let app = run_session(
        endpoint,
        Identity::fixture([7; 32]),
        seal::SessionSeal::generate().unwrap(),
        console_session(stop_rx, streams.clone()),
        &|_| {},
        false,
    );
    let relay = async {
        let mut relay = accept_relay(&listener, server.clone()).await;
        let token = admit_console(&mut relay, 5, 0, None).await;
        read_console(&mut relay, 0, FIRST).await;
        if let Some(frame) = close_frame {
            relay.send(Message::Close(Some(frame))).await.unwrap();
        }
        drop(relay);

        let mut relay = accept_relay(&listener, server).await;
        let offset = FIRST.len() as u64;
        admit_console(&mut relay, 5, offset, Some(&token)).await;
        append_console(&streams, LAST);
        read_console(&mut relay, offset, &"*".repeat(LAST.len())).await;
        end_console_session(&mut relay).await;
    };
    let (result, ()) = timeout(Duration::from_secs(10), async { tokio::join!(app, relay) })
        .await
        .expect("relay did not receive console output on both sockets");
    assert_eq!(result, "The technician ended the session");
}

#[cfg(debug_assertions)]
#[tokio::test]
async fn t6a_carry_masks_console_after_socket_drop() {
    console_across_sockets(None).await;
}

#[cfg(debug_assertions)]
#[tokio::test]
async fn t6a_carry_masks_console_after_resume() {
    use tokio_tungstenite::tungstenite::protocol::{frame::coding::CloseCode, CloseFrame};

    console_across_sockets(Some(CloseFrame {
        code: CloseCode::Restart,
        reason: "".into(),
    }))
    .await;
}

#[cfg(debug_assertions)]
#[tokio::test]
async fn t6a_carry_starts_empty_on_new_pairing() {
    for (session, text) in [(5, FIRST), (6, LAST)] {
        let (endpoint, listener, server) = loopback_endpoint().await;
        let (_stop, stop_rx) = watch::channel(None);
        let streams = Arc::new(Mutex::new(Streams::default()));
        append_console(&streams, text);
        let app = run_session(
            endpoint,
            Identity::fixture([7; 32]),
            seal::SessionSeal::generate().unwrap(),
            console_session(stop_rx, streams),
            &|_| {},
            false,
        );
        let relay = async {
            let mut relay = accept_relay(&listener, server).await;
            admit_console(&mut relay, session, 0, None).await;
            read_console(&mut relay, 0, text).await;
            end_console_session(&mut relay).await;
        };
        let (result, ()) = timeout(Duration::from_secs(10), async { tokio::join!(app, relay) })
            .await
            .expect("relay did not receive console output after pairing");
        assert_eq!(result, "The technician ended the session");
    }
}

#[cfg(debug_assertions)]
#[tokio::test]
async fn t6a_cut_during_upload_partitions_entries_and_gaps() {
    use std::collections::BTreeSet;

    let mut journal = ActionJournal::default();
    let limit = limits::JOURNAL_ENTRIES as u64;
    for _ in 0..limit {
        journal
            .append(action("toolkit.fixture", "ok"), true)
            .unwrap();
    }
    assert!(journal
        .append(action("toolkit.fixture", "full"), true)
        .is_none());
    let (writer, reader, mut relay) = wire_pair().await;
    let Some(AppToRelay::JournalEntries(mut first_page)) = journal.page(0) else {
        panic!("expected a journal page");
    };
    first_page.entries.truncate(3);
    let offered = writer
        .send(AppToRelay::JournalEntries(first_page))
        .await
        .unwrap()
        .unwrap();
    journal.note_offer(offered);
    let frame = relay.next().await.unwrap().unwrap().into_text().unwrap();
    let AppToRelay::JournalEntries(page) =
        envelope::decode::<AppToRelay>(Link::Friend, frame.as_str())
            .unwrap()
            .body
    else {
        panic!("expected a page before the cut");
    };
    assert_eq!(page.entries.len(), 3);
    let mut stored: BTreeSet<_> = page
        .entries
        .iter()
        .take(2)
        .map(|entry| entry.index)
        .collect();
    drop((relay, reader, writer));
    for _ in 0..4 {
        journal
            .append(action("toolkit.fixture", "offline"), false)
            .unwrap();
    }
    let mut cursor = 2;
    assert!(journal.resume_from(cursor));
    let (writer, _reader, mut relay) = wire_pair().await;
    let mut gaps = BTreeSet::new();
    while let Some(body) = journal.page(cursor) {
        writer.send(body).await.unwrap();
        let frame = relay.next().await.unwrap().unwrap().into_text().unwrap();
        match envelope::decode::<AppToRelay>(Link::Friend, frame.as_str())
            .unwrap()
            .body
        {
            AppToRelay::JournalGap(gap) => {
                assert_eq!(gap.from, cursor + 1);
                assert_eq!(
                    gap.counts.iter().map(|count| count.count).sum::<u64>(),
                    gap.to - gap.from + 1
                );
                for index in gap.from..=gap.to {
                    assert!(gaps.insert(index));
                }
                cursor = gap.to;
            }
            AppToRelay::JournalEntries(page) => {
                assert_eq!(page.from, cursor + 1);
                for entry in page.entries {
                    assert!(stored.insert(entry.index));
                    cursor = entry.index;
                }
            }
            _ => panic!("expected journal upload"),
        }
        assert!(journal.acknowledge(cursor));
    }
    assert_eq!(gaps, BTreeSet::from([4]));
    assert!(stored.is_disjoint(&gaps));
    assert_eq!(
        stored.union(&gaps).copied().collect::<Vec<_>>(),
        (1..=limit + 4).collect::<Vec<_>>()
    );
}

fn action(command: &str, outcome: &str) -> ActionRecord {
    let mut record = ActionRecord {
        action_id: ActionId([0xaa; 16]),
        exec_id: None,
        actor: Actor::App,
        kind: ActionKind::Console,
        command: command.into(),
        args: Default::default(),
        started_ms: None,
        ended_ms: None,
        state: ActionState::Done,
        outcome: None,
        error: None,
        progress: None,
    };
    record.set_outcome(outcome);
    record
}

#[test]
fn execution_is_received_before_queue_and_evicts_only_acknowledged_finals() {
    let mut state = fixture_state();
    state.table = ExecutionTable::new(2);
    let first = ExecId([1; 16]);
    let second = ExecId([2; 16]);
    let third = ExecId([3; 16]);
    let invoke = fixture_invoke(first, 0);
    let action = |id| invoke_record(&fixture_invoke(id, 0));
    state.submit(action(first), |state, record| {
        assert!(state.queue.is_empty());
        assert_eq!(state.table.state(first), ExecState::Received);
        state.invoke_arrived(invoke, record, false)
    });
    assert_eq!(state.queue.len(), 1);
    assert_eq!(state.table.state(first), ExecState::Received);
    state.submit(action(first), |_, _| panic!("duplicate queued"));
    state.table.acknowledge(first);
    state.submit(action(second), |_, _| ExecState::Done);
    state.submit(action(third), |_, _| panic!("full table queued a command"));
    state.flush_records(true, &|_| {});
    assert_eq!(state.control[&third], ExecState::table_full());
    assert_eq!(state.table.state(third), ExecState::Unknown);
    state.table.acknowledge(second);
    state.submit(action(third), |_, _| ExecState::Received);
    assert_eq!(state.table.state(first), ExecState::Received);
    assert_eq!(state.table.state(second), ExecState::Unknown);
    assert_eq!(state.table.state(third), ExecState::Received);
    assert_eq!(state.cancel(first), ExecState::Done);
    assert!(state.queue.is_empty());
    assert_eq!(state.cancel(first), ExecState::target_ended());
}

#[test]
fn action_filter_runs_before_journal() {
    let mut journal = ActionJournal::default();
    let record = journal.append(action("console.line", KEY), true).unwrap();
    assert_eq!(record.outcome.as_ref().unwrap(), WITHHELD);
    journal.append(action("console.line", FIRST), true).unwrap();
    let record = journal.append(action(LAST, "finished"), true).unwrap();
    assert_eq!(record.command, WITHHELD);
    let half = "000011".repeat(4);
    let mut same_record = action(&half, "finished");
    same_record.args = [(
        "command",
        ArgValue::Text {
            value: Filtered::new(&half),
        },
    )]
    .into_iter()
    .collect();
    let mut single_record = ActionJournal::default();
    let record = single_record.append(same_record, true).unwrap();
    assert_eq!(record.command, WITHHELD);
    assert!(!serde_json::to_string(record).unwrap().contains(&half));
}

#[test]
fn writer_carries_between_messages() {
    // Separate messages sent without the journal still cross the writer boundary.
    let message = |reason: &str| {
        AppToRelay::ExecState(ExecStates {
            answers: vec![ExecAnswer {
                exec_id: ExecId([0xaa; 16]),
                state: ExecState::Failed {
                    reason: Filtered::new(reason),
                },
            }],
        })
    };
    let mut filter = OutboundFilter::new();
    let first = writer_frame(&mut message(FIRST), &mut filter).unwrap();
    let second = writer_frame(&mut message(LAST), &mut filter).unwrap();
    assert!(first.as_str().contains(FIRST));
    assert!(!second.as_str().contains(LAST));
    assert!(second.as_str().contains(WITHHELD));
}

#[test]
fn journal_pages_resume_after_the_last_durable_index() {
    let mut journal = ActionJournal::default();
    for i in 1..=100 {
        let record = action("toolkit.fixture", &format!("{i} {}", "\"".repeat(4000)));
        journal.append(record, true).unwrap();
    }
    let mut after = 0;
    let mut pages = 0;
    let mut filter = OutboundFilter::new();
    while let Some(mut body) = journal.page(after) {
        let frame = writer_frame(&mut body, &mut filter).unwrap();
        assert!(frame.len() <= limits::CATCHUP_PAGE_MAX);
        let AppToRelay::JournalEntries(page) = body else {
            panic!("expected records")
        };
        assert_eq!(page.from, after + 1);
        let last = page.entries.last().unwrap().index;
        assert!(journal.acknowledge(last));
        after = last;
        pages += 1;
    }
    assert_eq!(after, 100);
    assert!(pages > 2);
}

#[test]
fn t6a_journal_keeps_ordered_action_states_and_summarizes_only_evictions() {
    use crate::action_journal::Retention;
    use support_wire::action::Progress;

    let mut journal = ActionJournal::new(3);
    let mut record = action("toolkit.fixture", "result");
    record.state = ActionState::Running;
    journal.append(record.clone(), true).unwrap();
    record.progress = Some(Progress {
        done: 2,
        total: Some(3),
        ..Progress::default()
    });
    journal.append(record.clone(), true).unwrap();
    record.state = ActionState::Failed;
    record.progress = None;
    journal.append(record.clone(), true).unwrap();
    let snapshot = journal.snapshot();
    assert_eq!(
        snapshot
            .entries
            .iter()
            .map(|entry| entry.index)
            .collect::<Vec<_>>(),
        [1, 2, 3]
    );
    assert_eq!(
        snapshot.entries[1].record.progress.as_ref().unwrap().done,
        2
    );
    assert!(snapshot
        .entries
        .iter()
        .all(|entry| entry.record.action_id == record.action_id));
    assert!(journal.append(record.clone(), true).is_none());
    assert!(journal.acknowledge(2));
    journal.append(record.clone(), true).unwrap();
    journal.append(record.clone(), true).unwrap();
    assert!(journal.append(record.clone(), true).is_none());
    journal.append(record, false).unwrap();
    let snapshot = journal.snapshot();
    assert_eq!(
        snapshot
            .entries
            .iter()
            .map(|entry| entry.index)
            .collect::<Vec<_>>(),
        [4, 5, 6]
    );
    let acknowledged = &snapshot.dropped[0];
    assert_eq!(acknowledged.retention, Retention::Acknowledged);
    assert_eq!((acknowledged.range.from, acknowledged.range.to), (1, 2));
    assert!(acknowledged.range.counts.is_empty());
    let offline = &snapshot.dropped[1];
    assert_eq!(offline.retention, Retention::Offline);
    assert_eq!((offline.range.from, offline.range.to), (3, 3));
    assert_eq!(offline.range.counts[0].state, ActionState::Failed);
    assert_eq!(offline.range.counts[0].count, 1);
}

#[test]
fn console_reconnect_uses_filtered_utf8_offsets() {
    for cut in 0..KEY.len() {
        let mut streams = Streams::default();
        assert!(streams.console_bytes(b"first\r\n"));
        let first_end = streams
            .after(&RelayCursors::default(), 0, &mut BTreeMap::new())
            .len();
        assert_eq!(first_end, 1);
        assert!(streams.acknowledge_console(7));
        assert!(streams.console_bytes(&KEY.as_bytes()[..cut]));
        let sent = streams.after(&RelayCursors::default(), 7, &mut BTreeMap::new());
        assert!(sent.is_empty());
        assert!(streams.console_bytes(&KEY.as_bytes()[cut..]));
        assert!(streams.console_bytes(" tail λ\r\n".as_bytes()));
        let mut offset = 7;
        let mut output = String::new();
        let mut filter = OutboundFilter::new();
        while let Some(mut chunk) = streams
            .after(&RelayCursors::default(), offset, &mut BTreeMap::new())
            .pop()
        {
            let frame = writer_frame(&mut chunk, &mut filter).unwrap();
            let AppToRelay::ConsoleOutput(chunk) =
                envelope::decode::<AppToRelay>(Link::Friend, &frame)
                    .unwrap()
                    .body
            else {
                panic!("expected console data");
            };
            assert_eq!(chunk.offset, offset);
            offset += chunk.data.len() as u64;
            output.push_str(&chunk.data);
        }
        assert_eq!(output, format!("{WITHHELD} tail λ\r\n"));
        assert!(streams.acknowledge_console(offset));
        assert!(streams
            .after(&RelayCursors::default(), offset, &mut BTreeMap::new())
            .is_empty());
    }
}

#[test]
fn machine_identity_is_dpapi_persisted_and_signs_each_challenge() {
    let dir = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("target/test-data")
        .join(format!(
            "identity-{}",
            u64::from_ne_bytes(identity::random().unwrap())
        ));
    let file = dir.join("machine.key");
    let first = Identity::from_path(&file).unwrap();
    let reload = Identity::from_path(&file).unwrap();
    assert_eq!(first.public(), reload.public());
    let saved = std::fs::read(&file).unwrap();
    assert!(saved.len() > 32, "file is not a plaintext seed");
    let key = ring::signature::UnparsedPublicKey::new(&ring::signature::ED25519, reload.public().0);
    let first_nonce = Nonce([31; 32]);
    let fresh_nonce = Nonce([32; 32]);
    let proof = first.proof(first_nonce);
    assert!(key.verify(&first_nonce.0, &proof.signature.0).is_ok());
    assert!(key.verify(&fresh_nonce.0, &proof.signature.0).is_err());
    assert!(key
        .verify(&fresh_nonce.0, &reload.proof(fresh_nonce).signature.0)
        .is_ok());
    let words = first.words();
    let list = bip0039::language::English::words();
    let decoded = words
        .split(' ')
        .map(|w| list.binary_search(&w).unwrap())
        .collect::<Vec<_>>();
    assert_eq!(decoded.len(), 5);
    let five = decoded
        .into_iter()
        .fold(0u64, |all, n| (all << 11) | n as u64);
    let hash = ring::digest::digest(&ring::digest::SHA256, &first.public().0);
    assert_eq!(
        five,
        u64::from_be_bytes(hash.as_ref()[..8].try_into().unwrap()) >> 9
    );
    std::fs::remove_file(file).unwrap();
    std::fs::remove_dir(dir).unwrap();
}

fn fixture_tls() -> (Arc<ServerConfig>, CertificateDer<'static>) {
    let CertifiedKey { cert, signing_key } =
        generate_simple_self_signed(vec!["localhost".to_string()]).unwrap();
    let cert = cert.der().clone();
    let private = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(signing_key.serialize_der()));
    let server =
        ServerConfig::builder_with_provider(Arc::new(rustls::crypto::ring::default_provider()))
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_no_client_auth()
            .with_single_cert(vec![cert.clone()], private)
            .unwrap();
    (Arc::new(server), cert)
}

async fn verify_tls(endpoint: Endpoint, server: Arc<ServerConfig>) -> std::io::Result<()> {
    let (client_io, server_io) = tokio::io::duplex(32 * 1024);
    let accept = TlsAcceptor::from(server);
    let connect = TlsConnector::from(endpoint.tls);
    let host = ServerName::try_from(endpoint.host).unwrap();
    let (client, _) = tokio::join!(connect.connect(host, client_io), accept.accept(server_io));
    client.map(|_| ())
}

#[tokio::test]
async fn production_tls_refuses_the_test_root() {
    let (server, _root) = fixture_tls();
    let endpoint = Endpoint::new("https://localhost").unwrap();
    let error = verify_tls(endpoint, server.clone()).await.unwrap_err();
    assert!(matches!(
        error
            .get_ref()
            .and_then(|error| error.downcast_ref::<rustls::Error>()),
        Some(rustls::Error::InvalidCertificate(
            rustls::CertificateError::UnknownIssuer
        ))
    ));
    #[cfg(debug_assertions)]
    verify_tls(
        Endpoint::new("https://localhost")
            .unwrap()
            .with_test_root(_root),
        server,
    )
    .await
    .expect("debug test root must work against the same server");
}

#[test]
fn websocket_target_agrees_with_the_build_and_has_no_redirect_path() {
    for origin in ["https://localhost", "https://relay.fixture.invalid"] {
        assert_eq!(
            Endpoint::new(origin).unwrap().url,
            format!("{}/friend/ws", origin.replacen("https", "wss", 1))
        );
    }
    for bad in [
        "http://localhost",
        "https://localhost:443",
        "https://localhost@",
        "https://localhost/?x=1",
        "https://localhost/",
    ] {
        assert!(Endpoint::new(bad).is_err(), "{bad}");
    }
}

#[cfg(debug_assertions)]
#[tokio::test]
#[ignore = "requires the reviewed relay fixture built and running in WSL"]
async fn windows_app_link_resumes_against_the_reviewed_relay() {
    tokio::time::timeout(Duration::from_secs(30), reviewed_relay())
        .await
        .unwrap();
}

#[cfg(debug_assertions)]
async fn reviewed_relay() {
    let target: std::net::SocketAddr = std::env::var("T6_RELAY_ADDR").unwrap().parse().unwrap();
    assert!(target.ip().is_loopback());
    let listener = tokio::net::TcpListener::bind(("127.0.0.1", 0))
        .await
        .unwrap();
    let (server, cert) = fixture_tls();
    let mut endpoint = Endpoint::new("https://localhost")
        .unwrap()
        .with_test_root(cert);
    endpoint.address = Some(listener.local_addr().unwrap());
    let proxy = tokio::spawn(async move {
        let tls = TlsAcceptor::from(server);
        while let Ok((socket, _)) = listener.accept().await {
            let tls = tls.clone();
            tokio::spawn(async move {
                if let (Ok(mut socket), Ok(mut relay)) =
                    (tls.accept(socket).await, TcpStream::connect(target).await)
                {
                    let _ = tokio::io::copy_bidirectional(&mut socket, &mut relay).await;
                }
            });
        }
    });

    let identity = Identity::fixture([7; 32]);
    let wrong = Identity::fixture([8; 32]);
    let sealing = seal::SessionSeal::generate().unwrap().public();
    println!("Using enrolled synthetic machine {}", identity.public());
    let filter = Arc::<Mutex<OutboundFilter>>::default();
    let (writer, mut reader, welcome) =
        authenticate(&endpoint, &identity, sealing, None, filter.clone())
            .await
            .unwrap();
    assert!(matches!(
        receive(&mut reader).await.unwrap().1,
        RelayToApp::Paired(_)
    ));
    let id = welcome.session_id;
    let token = welcome.resume;
    let (stop, stop_rx) = watch::channel(None);
    let local = LocalSession {
        stop: stop_rx,
        pause: Arc::new(AtomicBool::new(false)),
        streams: Arc::new(Mutex::new(Streams::default())),
        journal: Arc::new(Mutex::new(ActionJournal::new(64))),
        started: Instant::now(),
    };
    let mut state = SessionState::new(local.journal.clone());
    state.paired = true;
    for i in 1..=64 {
        let mut record = action(
            "toolkit.fixture",
            &format!("{i}:{} {KEY}", "\"".repeat(3900)),
        );
        record.action_id = ActionId([i; 16]);
        assert!(state.journal.lock().unwrap().append(record, true).is_some());
    }
    {
        let mut streams = local.streams.lock().unwrap();
        assert!(streams.console_bytes(b"start\r\n"));
        assert!(streams.console_bytes(FIRST.as_bytes()));
    }
    let mut link = LiveLink::new(&writer, &mut reader, welcome.cursors);
    link.upload(&mut state, &local).await.unwrap();
    let page_end = link.journal_pending.as_ref().unwrap().through;
    assert!(page_end < 64);
    // Let the relay commit the page and console bytes, then cut before applying either ACK.
    loop {
        match receive(&mut reader).await.unwrap().1 {
            RelayToApp::ConsoleAck(ack) => {
                assert_eq!(ack.offset, 7);
                break;
            }
            RelayToApp::JournalAck(ack) => assert_eq!(ack.through, page_end),
            RelayToApp::KeepAwake(_) => {}
            other => panic!("unexpected initial response {other:?}"),
        }
    }
    drop((reader, writer));
    let offline_evictions = page_end + 2;
    let last_fixture = 64 + offline_evictions;
    for index in 65..=last_fixture {
        let mut record = action("toolkit.fixture", "recorded offline");
        record.action_id = ActionId([u8::try_from(index).unwrap(); 16]);
        assert!(state
            .journal
            .lock()
            .unwrap()
            .append(record, false)
            .is_some());
    }

    let (sink, mut stranger) = endpoint.socket().await.unwrap().split();
    let stranger_writer = Writer::start(sink, Arc::default());
    stranger_writer
        .send(AppToRelay::Hello(identity.hello(sealing, Some(&token))))
        .await
        .unwrap();
    let RelayToApp::Challenge(challenge) = receive(&mut stranger).await.unwrap().1 else {
        panic!("expected challenge")
    };
    stranger_writer
        .send(AppToRelay::Proof(wrong.proof(challenge.nonce)))
        .await
        .unwrap();
    assert!(matches!(
        receive(&mut stranger).await,
        Err(LinkError::Closed(1008, _))
    ));

    let (writer, mut reader, resumed) =
        authenticate(&endpoint, &identity, sealing, Some(&token), filter)
            .await
            .unwrap();
    assert_eq!(resumed.session_id, id);
    assert!(!resumed.resume.same_as(&token));
    assert_eq!(resumed.cursors.journal_index, Some(page_end));
    assert_eq!(resumed.cursors.console_offset, 7);
    assert!(matches!(
        authenticate(&endpoint, &identity, sealing, Some(&token), Arc::default()).await,
        Err(LinkError::Closed(1008, _))
    ));
    assert!(local.streams.lock().unwrap().acknowledge_console(7));
    assert!(state.journal.lock().unwrap().resume_from(page_end));
    assert!(local
        .streams
        .lock()
        .unwrap()
        .console_bytes(format!("{LAST} end\r\n").as_bytes()));

    let mut link = LiveLink::new(&writer, &mut reader, resumed.cursors);
    let mut console = 7;
    while link.cursors.journal_index.unwrap_or(0) < last_fixture || console == 7 {
        link.upload(&mut state, &local).await.unwrap();
        let (arrived_ms, frame) = receive(link.reader).await.unwrap();
        if let RelayToApp::ConsoleAck(ack) = &frame {
            console = ack.offset;
        }
        link.handle(frame, arrived_ms, &mut state, &local, &|_| {})
            .await
            .unwrap();
    }
    assert_eq!(console, 7 + format!("{WITHHELD} end\r\n").len() as u64);
    writer
        .send(AppToRelay::Bye(Bye {
            reason: ByeReason::FriendClosed,
        }))
        .await
        .unwrap();
    loop {
        match receive(link.reader).await.map(|(_, frame)| frame) {
            Err(LinkError::Closed(1000, _) | LinkError::Dropped) => break,
            Ok(RelayToApp::ExecFinalAck(_) | RelayToApp::Ping(_) | RelayToApp::JournalAck(_)) => {}
            other => panic!("unexpected response after Bye: {other:?}"),
        }
    }
    assert!(matches!(
        authenticate(
            &endpoint,
            &identity,
            sealing,
            Some(&resumed.resume),
            Arc::default()
        )
        .await,
        Err(LinkError::Closed(1008, _))
    ));

    let data = std::path::PathBuf::from(std::env::var_os("T6_RELAY_DATA").unwrap());
    let session_file = id.to_hex();
    let mut files = vec![data];
    let mut closed = false;
    let mut withheld = false;
    let mut persisted = BTreeSet::new();
    let mut gap = None;
    while let Some(path) = files.pop() {
        if path.is_dir() {
            files.extend(
                std::fs::read_dir(path)
                    .unwrap()
                    .map(|item| item.unwrap().path()),
            );
        } else {
            let bytes = std::fs::read(&path).unwrap();
            let text = String::from_utf8_lossy(&bytes);
            assert!(
                !support_wire::filter::contains_key(&text),
                "relay data contains a recovery key"
            );
            if path.file_stem().and_then(|name| name.to_str()) == Some(&session_file) {
                closed |= text.contains("closed_by_friend");
                withheld |= text.contains(WITHHELD);
                for line in text.lines() {
                    let Ok(line) = serde_json::from_str::<serde_json::Value>(line) else {
                        continue;
                    };
                    let row = &line["record"]["row"]["row"];
                    if row["command"] == "toolkit.fixture" {
                        assert!(persisted.insert(row["action_id"].as_str().unwrap().to_owned()));
                    }
                    if row["row"] == "gap" {
                        let range = (row["from"].as_u64().unwrap(), row["to"].as_u64().unwrap());
                        assert!(gap.replace(range).is_none());
                    }
                }
            }
        }
    }
    assert!(closed, "the relay persisted the friend_closed lifecycle");
    assert_eq!(gap, Some((page_end + 1, offline_evictions)));
    let expected = (1..=last_fixture)
        .filter(|index| !(page_end + 1..=offline_evictions).contains(index))
        .map(|index| ActionId([u8::try_from(index).unwrap(); 16]).to_hex())
        .collect::<BTreeSet<_>>();
    assert_eq!(persisted, expected);
    assert!(
        withheld,
        "the persisted journal contains the filtered marker"
    );
    drop(stop);
    proxy.abort();
}

#[cfg(feature = "e2e")]
mod e2e_overrides {
    use super::*;
    use base64::Engine;

    fn pem(der: &CertificateDer<'_>) -> String {
        let body = base64::engine::general_purpose::STANDARD.encode(der.as_ref());
        let lines: Vec<_> = body
            .as_bytes()
            .chunks(64)
            .map(|c| std::str::from_utf8(c).unwrap())
            .collect();
        format!(
            "-----BEGIN CERTIFICATE-----\n{}\n-----END CERTIFICATE-----\n",
            lines.join("\n")
        )
    }

    fn scratch(name: &str) -> std::path::PathBuf {
        let dir = std::env::temp_dir().join(format!("dt-e2e-{name}-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        dir
    }

    #[tokio::test]
    async fn env_values_connect_to_a_loopback_test_front() {
        let (server, cert) = fixture_tls();
        let listener = tokio::net::TcpListener::bind(("127.0.0.1", 0))
            .await
            .unwrap();
        let dir = scratch("front");
        std::fs::write(dir.join("root.pem"), pem(&cert)).unwrap();
        std::env::set_var("DT_E2E_ROOT", dir.join("root.pem"));
        std::env::set_var("DT_E2E_ADDR", listener.local_addr().unwrap().to_string());
        let front = tokio::spawn(async move {
            let (socket, _) = listener.accept().await.unwrap();
            let tls = TlsAcceptor::from(server).accept(socket).await.unwrap();
            tokio_tungstenite::accept_async(tls).await.map(|_| ())
        });
        let endpoint = Endpoint::for_run("https://localhost").unwrap();
        assert_eq!(endpoint.socket().await.map(|_| ()), Ok(()));
        front.await.unwrap().unwrap();
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn address_override_is_loopback_only() {
        for good in ["127.0.0.1:9", "[::1]:9"] {
            let parsed = e2e::Overrides::parse(None, Some(good.into()));
            assert_eq!(
                parsed.ok().and_then(|o| o.address),
                good.parse().ok(),
                "{good}"
            );
        }
        for bad in [
            "192.0.2.1:443",
            "[2001:db8::1]:443",
            "0.0.0.0:9",
            "localhost:9",
            "127.0.0.2:9",
            "9",
        ] {
            assert!(
                e2e::Overrides::parse(None, Some(bad.into())).is_err(),
                "{bad}"
            );
        }
    }

    #[test]
    fn overrides_apply_to_the_localhost_origin_only() {
        let (_, cert) = fixture_tls();
        let overrides = e2e::Overrides {
            root: Some(cert),
            address: None,
        };
        let endpoint = Endpoint::new("https://relay.fixture.invalid").unwrap();
        assert!(endpoint.with_e2e(overrides).is_err());
    }

    #[test]
    fn key_dir_holds_the_machine_key() {
        let dir = scratch("keys");
        std::env::set_var("DT_E2E_KEY_DIR", &dir);
        let first = Identity::load().unwrap().public();
        assert!(
            dir.join("machine.key").is_file(),
            "no machine.key in {dir:?}"
        );
        assert_eq!(Identity::load().unwrap().public(), first);
        std::fs::remove_dir_all(dir).unwrap();
    }
}

/// The deadline a command gets on arrival now, for tests that hand an invoke straight in.
fn arrived(invoke: &AppInvoke) -> Option<Deadline> {
    invoke_bound_ms(invoke).map(|bound| Deadline::after(run_clock_ms(), invoke.valid_for_ms, bound))
}

impl SessionState {
    fn invoke_arrived(
        &mut self,
        invoke: AppInvoke,
        record: &ActionRecord,
        paused: bool,
    ) -> ExecState {
        let deadline = arrived(&invoke);
        self.dispatch_invoke(invoke, deadline, record, paused, &|_| {})
    }

    fn queue_click_arrived(
        &mut self,
        invoke: AppInvoke,
        record: &ActionRecord,
        events: &impl Fn(Event),
    ) -> ExecState {
        let deadline = arrived(&invoke);
        self.dispatch_invoke(invoke, deadline, record, false, events)
    }
}

#[test]
fn a_bounded_invoke_gets_one_deadline_capped_at_arrival() {
    let mut open = fixture_invoke(ExecId([1; 16]), 0);
    open.command = "console.open".into();
    open.valid_for_ms = 30_000;
    let command = Command::from_message(RelayToApp::Invoke(open), 1_000).unwrap();
    assert_eq!(
        command.deadline,
        Some(Deadline(1_000 + exec::CLICK_MAX_AGE_MS)),
        "a console open must be capped at the click age from its arrival, not after queueing"
    );
    let resend = Command::from_message(
        RelayToApp::Invoke(fixture_invoke(ExecId([2; 16]), 0)),
        1_000,
    )
    .unwrap();
    assert_eq!(resend.deadline, Some(Deadline(61_000)));
    let mut unbounded = fixture_invoke(ExecId([3; 16]), 0);
    unbounded.command = "action.unbounded".into();
    let unbounded = Command::from_message(RelayToApp::Invoke(unbounded), 1_000).unwrap();
    assert_eq!(unbounded.deadline, None);
    assert!(
        Command::from_message(RelayToApp::Invoke(fixture_invoke(ExecId([4; 16]), 0)), 0)
            .unwrap()
            .deadline
            .is_some_and(|deadline| deadline.0 == 60_000)
    );
}
