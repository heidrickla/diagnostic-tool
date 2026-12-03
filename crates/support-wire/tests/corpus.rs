//! The versioned corpus (`tests/corpus/v<major>.<minor>/`): one envelope per message kind and
//! direction. A build reads every supported version's files, from the oldest minor of its
//! major to its own, as the version they were written in, and writes each back keeping every
//! field it had; its own output equals its own version's files only. A minor version only
//! adds optional fields, so a newer build still reads every older minor's files, and an older
//! build reads a newer minor's.
//!
//! `SUPPORT_WIRE_WRITE_CORPUS=1 cargo test -p support-wire --test corpus` writes this
//! version's files from the samples below; a released version's files are never rewritten.
use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};

use serde_json::Value;
use support_wire::action::*;
use support_wire::console::*;
use support_wire::envelope::{decode, encode, Body, Frame, WireError, WireVersion, WIRE_VERSION};
use support_wire::exec::*;
use support_wire::filter::{OutboundFilter, StreamFilter};
use support_wire::ids::*;
use support_wire::messages::*;
use support_wire::request::*;
use support_wire::seal::*;
use support_wire::session::*;
use support_wire::text::{Filtered, StreamText};
use support_wire::view::*;
use zeroize::Zeroizing;

const SESSION: SessionId = SessionId([0x11; 16]);
const EXEC: ExecId = ExecId([0x22; 16]);
const ACTION: ActionId = ActionId([0x33; 16]);
const CONNECTION: ConnectionId = ConnectionId([0x44; 16]);
const MACHINE: Fingerprint = Fingerprint([0x55; 32]);
const SCRIPT: ScriptId = ScriptId([0x66; 16]);
const VIEW_GENERATION: ViewGeneration = ViewGeneration([0x77; 16]);
const AT: Millis = 1_794_000_000_000;
const CONSOLE: ConsoleId = ConsoleId([0x77; 16]);

/// Console output whose text is `text` whole, as the stream filter releases it.
fn piece(text: &str) -> StreamText {
    let mut filter = StreamFilter::new();
    let first = filter.push(text.as_bytes());
    StreamText::joined([&first, &filter.finish()])
}

fn corpus() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/corpus")
}

fn record() -> ActionRecord {
    ActionRecord {
        action_id: ACTION,
        exec_id: Some(EXEC),
        actor: Actor::Agent,
        kind: ActionKind::Toolkit,
        command: "toolkit.crashes".into(),
        args: [(
            "args",
            ArgValue::Tokens {
                value: vec!["--days".into(), "30".into()],
            },
        )]
        .into_iter()
        .collect(),
        started_ms: Some(AT),
        ended_ms: Some(AT + 1500),
        state: ActionState::Done,
        outcome: Some("2 stop codes".into()),
        error: None,
        progress: None,
    }
}

fn unlock_record() -> ActionRecord {
    ActionRecord {
        action_id: ActionId([0x34; 16]),
        exec_id: Some(ExecId([0x23; 16])),
        actor: Actor::Operator,
        kind: ActionKind::Session,
        command: "bitlocker.unlock".into(),
        args: [
            ("volume", ArgValue::Text { value: "D:".into() }),
            ("key", ArgValue::RecoveryKeyWithheld),
            ("password", ArgValue::Withheld { chars: 12 }),
        ]
        .into_iter()
        .collect(),
        started_ms: Some(AT),
        ended_ms: None,
        state: ActionState::Running,
        outcome: None,
        error: None,
        progress: Some(Progress {
            phase: Some("unlocking".into()),
            done: 1,
            total: Some(2),
            item: None,
        }),
    }
}

fn gap() -> JournalGap {
    JournalGap {
        from: 10,
        to: 19,
        first_ms: AT,
        last_ms: AT + 60_000,
        counts: vec![GapCount {
            kind: ActionKind::Console,
            state: ActionState::Failed,
            count: 3,
        }],
    }
}

fn main_view() -> MainView {
    MainView {
        title: "Diagnostic Tool".into(),
        badge: Badge {
            tone: Tone::Running,
            text: "Checking".into(),
        },
        subtitle: "Read-only checks are running. You can keep using your computer.".into(),
        progress: ProgressBar {
            done: 3,
            total: 14,
            left: "3 of 14".into(),
            right: "about 2 minutes left".into(),
        },
        rows: vec![Row {
            id: "disk.free".into(),
            label: "Windows drive space".into(),
            result: "41 GB free of 512 GB".into(),
            tone: Tone::Ok,
            opens_tool: Some("space".into()),
        }],
        rows_page: Page {
            offset: 0,
            total: 14,
        },
        message: Message {
            tone: Tone::Neutral,
            text: Filtered::default(),
        },
        buttons: vec![
            Button {
                action: "ui.main.pause".into(),
                caption: "Pause".into(),
                enabled: true,
            },
            Button {
                action: "ui.main.hardware".into(),
                caption: "View hardware".into(),
                enabled: false,
            },
        ],
        remote: RemoteStatus {
            link: LinkStatus::Paired,
            operator: Some("Technician".into()),
            keep_awake: true,
            console_open: true,
        },
    }
}

fn hardware_view() -> HardwareView {
    HardwareView {
        title: "Hardware - Diagnostic Tool".into(),
        heading: "Hardware at a glance".into(),
        intro: "Reported by Windows.".into(),
        sections: vec![Section {
            heading: Some("Memory modules".into()),
            items: vec![
                Item::Pair {
                    label: "Slot A1".into(),
                    value: "16 GB DDR4 3200".into(),
                },
                Item::Para {
                    text: "Two slots are empty.".into(),
                },
            ],
        }],
        sections_page: Page {
            offset: 0,
            total: 1,
        },
        buttons: vec![Button {
            action: "ui.hardware.copy".into(),
            caption: "Copy all".into(),
            enabled: true,
        }],
    }
}

fn summary() -> SessionSummary {
    SessionSummary {
        session_id: SESSION,
        connection_id: Some(CONNECTION),
        machine: Some(MACHINE),
        lifecycle: Lifecycle::Reconnecting {
            grace_left_seconds: 540,
            attempts: 3,
        },
        started_ms: AT,
        expires_ms: AT + 8 * 3_600_000,
        progress: Some(SurveyProgress {
            done: 3,
            total: 14,
            running: Some("Event logs".into()),
            phase: "checking".into(),
        }),
        link: LinkStats {
            rtt_ms: Some(48),
            up_bytes_per_s: 2048,
            down_bytes_per_s: 512,
            reconnects: 1,
        },
        keep_awake: Some(KeepAwakeState {
            held: true,
            since_ms: Some(AT),
        }),
        console_open: true,
        pair_code: None,
    }
}

fn connection() -> Connection {
    Connection {
        id: CONNECTION,
        name: "Rivers".into(),
        notes: "Twins' desktop".into(),
        auto_connect: false,
        keep_awake: true,
        created_ms: AT,
        machines: vec![Machine {
            fingerprint: MACHINE,
            public_key: MachineKey([0x77; 32]),
            label: "Test desktop".into(),
            windows_version: Some("10.0.26100".into()),
            app_version: Some("1.0.0".into()),
            first_contact_ms: AT,
            last_contact_ms: AT + 1000,
            removal_ms: AT + 30 * 86_400_000,
        }],
    }
}

fn unlock() -> UnlockKey {
    UnlockKey {
        exec_id: ExecId([0x23; 16]),
        session_id: SESSION,
        machine: MACHINE,
        volume: "\\\\?\\Volume{3f2e1d0c-0000-0000-0000-100000000000}\\".into(),
        sealed: SealedKey {
            ephemeral: SealingKey([0x04; 65]),
            nonce: [0x0c; 12],
            ciphertext: Zeroizing::new(vec![0xa5; 71]),
        },
    }
}

fn monitor() -> MonitorSample {
    MonitorSample {
        at_ms: AT,
        cpu_percent: Some(12.5),
        memory_percent: Some(61.25),
        disk_active_percent: Some(3.0),
        disk_bytes_per_s: Some(1_048_576),
        net_bytes_per_s: None,
    }
}

fn console_state() -> ConsoleState {
    ConsoleState {
        console_id: Some(CONSOLE),
        epoch: 2,
        running_action_id: Some(ACTION),
        status: ConsoleStatus::Open,
        held_back: 13,
    }
}

fn app_to_relay() -> Vec<AppToRelay> {
    vec![
        AppToRelay::ExecutionReady(ExecutionReady {
            exec_id: EXEC,
            grant_id: GrantId([0x28; 16]),
        }),
        AppToRelay::Hello(AppHello {
            wire: WIRE_VERSION,
            app_version: "1.0.0".into(),
            machine_key: MachineKey([0x77; 32]),
            instance_id: InstanceId([0x88; 16]),
            boot_ms: AT - 3_600_000,
            resume: Some(ResumeToken::new([0x99; 32])),
            sealing_key: SealingKey([0x04; 65]),
        }),
        AppToRelay::Proof(Proof {
            signature: Signature([0xaa; 64]),
        }),
        AppToRelay::Bye(Bye {
            reason: ByeReason::FriendClosed,
        }),
        AppToRelay::JournalEntries(JournalEntries {
            from: 41,
            entries: vec![
                JournalEntry {
                    index: 41,
                    at_ms: AT,
                    record: record(),
                },
                JournalEntry {
                    index: 42,
                    at_ms: AT + 10,
                    record: unlock_record(),
                },
            ],
        }),
        AppToRelay::JournalGap(gap()),
        AppToRelay::ViewSnapshot(ViewSnapshot {
            generation: VIEW_GENERATION,
            version: 7,
            view: View::Main(main_view()),
        }),
        AppToRelay::ConsoleOutput(ConsoleOutput {
            offset: 1_048_576,
            data: piece("PS C:\\> Get-Date\r\n"),
        }),
        AppToRelay::ConsoleState(console_state()),
        AppToRelay::ConsoleWritten(ConsoleWritten {
            epoch: 2,
            offset: 4096,
        }),
        AppToRelay::InputSkipped(InputSkipped {
            epoch: 1,
            from: 3000,
            to: 3256,
            by: SkippedBy::Helper,
        }),
        AppToRelay::ExecState(ExecStates {
            answers: vec![
                ExecAnswer {
                    exec_id: EXEC,
                    state: ExecState::Running,
                },
                ExecAnswer {
                    exec_id: ExecId([0x24; 16]),
                    state: ExecState::Refused {
                        reason: "stale view".into(),
                    },
                },
            ],
        }),
        AppToRelay::UnlockAck(UnlockAck {
            exec_id: ExecId([0x23; 16]),
            result: UnlockResult::Refused {
                reason: "no unlock engine in this build".into(),
            },
        }),
        AppToRelay::MonitorSample(monitor()),
        AppToRelay::KeepAwakeState(KeepAwakeState {
            held: true,
            since_ms: Some(AT),
        }),
        AppToRelay::Pong(Ping { at_ms: AT }),
    ]
}

#[test]
fn outbound_identifiers_do_not_complete_or_consume_pending_content() {
    let id = "222222aaaaaaaaaaaaaaaaaaaaaaaaaa";
    let key = "123453234564345675456786567897678997111111";
    let mut snapshot = app_to_relay()
        .into_iter()
        .find_map(|message| match message {
            AppToRelay::ViewSnapshot(snapshot) => Some(snapshot),
            _ => None,
        })
        .unwrap();
    let View::Main(main) = &mut snapshot.view else {
        unreachable!();
    };
    main.title = "Ready".into();
    snapshot.generation = ViewGeneration::parse(id).unwrap();
    let fingerprint = Fingerprint::parse(&format!("{id}{id}")).unwrap();
    let machine_key = MachineKey(fingerprint.0);

    for message in [
        AppToRelay::ConsoleState(ConsoleState {
            console_id: ConsoleId::parse(id),
            running_action_id: ActionId::parse(id),
            ..console_state()
        }),
        AppToRelay::ViewSnapshot(snapshot),
        AppToRelay::ExecState(ExecStates {
            answers: vec![ExecAnswer {
                exec_id: ExecId::parse(id).unwrap(),
                state: ExecState::Running,
            }],
        }),
        AppToRelay::Hello(AppHello {
            wire: WIRE_VERSION,
            app_version: "".into(),
            machine_key,
            instance_id: InstanceId::parse(id).unwrap(),
            boot_ms: AT,
            resume: Some(ResumeToken::new(fingerprint.0)),
            sealing_key: SealingKey([0x04; 65]),
        }),
    ] {
        let mut filter = OutboundFilter::new();
        let piece_at = |offset, data| {
            AppToRelay::ConsoleOutput(ConsoleOutput {
                offset,
                data: piece(data),
            })
        };
        filter.encode(&piece_at(0, key)).unwrap();
        let kind = message.kind();
        let frame = filter
            .encode(&message)
            .unwrap_or_else(|_| panic!("pending content made the filter refuse {kind}"));
        let decoded = decode::<AppToRelay>(Link::Friend, &frame).unwrap();
        let fresh = OutboundFilter::new().encode(&decoded.body).unwrap();
        let original = OutboundFilter::new().encode(&message).unwrap();
        assert_eq!(
            frame.as_str(),
            original.as_str(),
            "{kind} changed on encode"
        );
        assert_eq!(
            fresh.as_str(),
            original.as_str(),
            "{kind} changed on decode"
        );
        if matches!(kind, "console_state" | "exec_state" | "hello") {
            let after = filter
                .encode(&piece_at(key.len() as u64, "222222 done"))
                .unwrap();
            let value: Value = serde_json::from_str(&after).unwrap();
            assert_eq!(
                value["body"]["data"], "****** done",
                "{kind} consumed the carry"
            );
        }
    }

    let mut connection = connection();
    connection.machines[0].fingerprint = fingerprint;
    let state = RelayToOperator::State(State {
        connections: vec![connection],
        sessions: vec![],
        unpaired: UnpairedSlots {
            held: 0,
            total: 0,
            addresses: 0,
        },
    });
    let frame = encode(&state).unwrap();
    let value: Value = serde_json::from_str(&frame).unwrap();
    assert_eq!(
        value["body"]["connections"][0]["machines"][0]["fingerprint"],
        fingerprint.to_hex()
    );
    let decoded = decode::<RelayToOperator>(Link::Operator, &frame).unwrap();
    assert_eq!(encode(&decoded.body).unwrap().as_str(), frame.as_str());
}

fn relay_to_app() -> Vec<RelayToApp> {
    vec![
        RelayToApp::ExecutionPrepare(ExecutionPrepare { exec_id: EXEC }),
        RelayToApp::Welcome(Welcome {
            session_id: SESSION,
            resume: ResumeToken::new([0x9a; 32]),
            limits: SessionLimits {
                session_seconds: 28_800,
                warning_seconds: 300,
                grace_seconds: 600,
            },
            cursors: RelayCursors {
                journal_index: Some(40),
                console_offset: 1_048_576,
                monitor_ms: Some(AT - 1000),
            },
        }),
        RelayToApp::Challenge(Challenge {
            nonce: Nonce([0xbb; 32]),
        }),
        RelayToApp::PairCode(PairCode {
            code: "482 913".into(),
            expires_ms: AT + 120_000,
        }),
        RelayToApp::Paired(Paired {
            connection_id: CONNECTION,
            operator: "Technician".into(),
        }),
        RelayToApp::Invoke(AppInvoke {
            grant_id: GrantId([0x28; 16]),
            exec_id: EXEC,
            actor: ClientActor::Agent,
            command: "toolkit.crashes".into(),
            args: vec!["--days".into(), "30".into()],
            view: None,
            valid_for_ms: 9_960,
        }),
        RelayToApp::ScriptRun(AppScriptRun {
            grant_id: GrantId([0x28; 16]),
            exec_id: EXEC,
            actor: ClientActor::Operator,
            session_id: SESSION,
            machine: MACHINE,
            console: ScriptConsole {
                id: CONSOLE,
                epoch: 2,
            },
            script_id: SCRIPT,
            version: 3,
            name: "Flush DNS".into(),
            body: "param($Verbose)\nipconfig /flushdns\n".into(),
            params: [("Verbose", "1".into())].into_iter().collect(),
            secret_params: vec![],
            valid_for_ms: 58_500,
        }),
        RelayToApp::Cancel(Cancel {
            exec_id: ExecId([0x25; 16]),
            target_exec_id: EXEC,
        }),
        RelayToApp::ConsoleInput(ConsoleInput {
            epoch: 2,
            offset: 4096,
            data: "Get-Date\r".into(),
        }),
        RelayToApp::ConsoleSignal(ConsoleSignal {
            exec_id: ExecId([0x26; 16]),
            target_action_id: ACTION,
            epoch: 2,
            signal: Signal::Interrupt,
        }),
        RelayToApp::ConsoleResize(ConsoleResize {
            cols: 120,
            rows: 30,
        }),
        RelayToApp::KeepAwake(KeepAwake {
            exec_id: ExecId([0x27; 16]),
            on: true,
        }),
        RelayToApp::UnlockKey(unlock()),
        RelayToApp::ExecQuery(ExecIds { ids: vec![EXEC] }),
        RelayToApp::ExecFinalAck(ExecIds { ids: vec![EXEC] }),
        RelayToApp::JournalAck(JournalAck { through: 42 }),
        RelayToApp::End(AppEnd {
            exec_id: Some(ExecId([0x28; 16])),
            reason: EndReason::EndedByOperator,
        }),
        RelayToApp::Ping(Ping { at_ms: AT }),
        RelayToApp::ConsoleAck(ConsoleAck { offset: 1_052_672 }),
        RelayToApp::ScriptSuperseded(ScriptSuperseded {
            script_id: SCRIPT,
            version: 4,
        }),
    ]
}

fn operator_to_relay() -> Vec<OperatorToRelay> {
    vec![
        OperatorToRelay::Hello(OperatorHello {
            wire: WIRE_VERSION,
            actor: ClientActor::Operator,
            client: "dashboard 1.0.0".into(),
        }),
        OperatorToRelay::Subscribe(Subscribe {
            session_id: SESSION,
            cursors: DashboardCursors {
                log_index: Some(120),
                console_offset: Some(0),
                monitor_ms: None,
            },
        }),
        OperatorToRelay::CatchupAck(CatchupAck {
            session_id: SESSION,
            stream: Stream::Actions,
            through: 180,
        }),
        OperatorToRelay::Invoke(Invoke {
            exec_id: EXEC,
            session_id: SESSION,
            command: "ui.main.pause".into(),
            args: vec![],
            view: Some(ViewRef {
                generation: VIEW_GENERATION,
                version: 7,
            }),
            expires_ms: Some(AT + 10_000),
        }),
        OperatorToRelay::ScriptRun(ScriptRun {
            exec_id: EXEC,
            session_id: SESSION,
            machine: MACHINE,
            script_id: SCRIPT,
            version: 3,
            console: ScriptConsole {
                id: CONSOLE,
                epoch: 2,
            },
            expires_ms: AT + 60_000,
            params: [("Verbose", "1".into())].into_iter().collect(),
        }),
        OperatorToRelay::KeepAwake(Scoped {
            session_id: SESSION,
            body: KeepAwake {
                exec_id: ExecId([0x27; 16]),
                on: false,
            },
        }),
        OperatorToRelay::Cancel(Scoped {
            session_id: SESSION,
            body: Cancel {
                exec_id: ExecId([0x25; 16]),
                target_exec_id: EXEC,
            },
        }),
        OperatorToRelay::ConsoleSignal(Scoped {
            session_id: SESSION,
            body: ConsoleSignal {
                exec_id: ExecId([0x26; 16]),
                target_action_id: ACTION,
                epoch: 2,
                signal: Signal::Interrupt,
            },
        }),
        OperatorToRelay::End(Scoped {
            session_id: SESSION,
            body: End {
                exec_id: ExecId([0x28; 16]),
            },
        }),
        OperatorToRelay::UnlockKey(unlock()),
        OperatorToRelay::ConsoleInput(ConsoleType {
            session_id: SESSION,
            epoch: 2,
            data: "Get-Date\r".into(),
        }),
        OperatorToRelay::ConsoleResize(Scoped {
            session_id: SESSION,
            body: ConsoleResize {
                cols: 160,
                rows: 48,
            },
        }),
        OperatorToRelay::Request(Request {
            request_id: 9,
            op: RequestOp::SaveScript {
                script: ScriptDraft {
                    id: Some(SCRIPT),
                    version: Some(3),
                    name: "Flush DNS".into(),
                    description: "Clears the DNS cache".into(),
                    body: "ipconfig /flushdns".into(),
                    parameters: vec![
                        ScriptParam {
                            name: "Verbose".into(),
                            kind: ParamKind::Choice {
                                options: vec!["0".into(), "1".into()],
                            },
                            default: Some("0".into()),
                        },
                        ScriptParam {
                            name: "Password".into(),
                            kind: ParamKind::Secret,
                            default: None,
                        },
                    ],
                },
            },
        }),
        OperatorToRelay::Pong(Ping { at_ms: AT }),
        OperatorToRelay::UnlockReconcile(Scoped {
            session_id: SESSION,
            body: UnlockReconcile {
                exec_ids: vec![EXEC],
            },
        }),
    ]
}

fn relay_to_operator() -> Vec<RelayToOperator> {
    vec![
        RelayToOperator::State(State {
            connections: vec![connection()],
            sessions: vec![summary()],
            unpaired: UnpairedSlots {
                held: 32,
                total: 32,
                addresses: 16,
            },
        }),
        RelayToOperator::SessionState(SessionState {
            session: summary(),
            heads: DashboardCursors {
                log_index: Some(181),
                console_offset: Some(1_052_672),
                monitor_ms: Some(AT),
            },
        }),
        RelayToOperator::Action(ActionUpdate {
            session_id: SESSION,
            entry: LogEntry {
                log_index: 181,
                row: LogRow::Action(record()),
            },
        }),
        RelayToOperator::ViewSnapshot(Scoped {
            session_id: SESSION,
            body: ViewSnapshot {
                generation: VIEW_GENERATION,
                version: 2,
                view: View::Hardware(hardware_view()),
            },
        }),
        RelayToOperator::ViewInvalidated(Scoped {
            session_id: SESSION,
            body: ViewInvalidated {
                window: ViewWindow::Main,
                generation: VIEW_GENERATION,
            },
        }),
        RelayToOperator::ConsoleOutput(SessionConsoleOutput {
            session_id: SESSION,
            offset: 1_048_576,
            data: piece("PS C:\\> "),
        }),
        RelayToOperator::ConsoleState(Scoped {
            session_id: SESSION,
            body: ConsoleState {
                console_id: None,
                epoch: 3,
                running_action_id: None,
                status: ConsoleStatus::Closed { exit_code: Some(3) },
                held_back: 0,
            },
        }),
        RelayToOperator::MonitorSample(Scoped {
            session_id: SESSION,
            body: monitor(),
        }),
        RelayToOperator::Lifecycle(LifecycleEvent {
            session_id: SESSION,
            at_ms: AT,
            lifecycle: Lifecycle::Lost {
                since_ms: AT - 600_000,
            },
        }),
        RelayToOperator::ExecState(Scoped {
            session_id: SESSION,
            body: ExecStates {
                answers: vec![ExecAnswer {
                    exec_id: EXEC,
                    state: ExecState::Expired {
                        reason: "click older than 10 s".into(),
                    },
                }],
            },
        }),
        RelayToOperator::UnlockState(UnlockState {
            session_id: SESSION,
            exec_id: ExecId([0x23; 16]),
            delivery: UnlockDelivery::NotConfirmed,
        }),
        RelayToOperator::CatchupPage(CatchupPage::Actions {
            session_id: SESSION,
            from: 120,
            to: 121,
            entries: vec![
                LogEntry {
                    log_index: 120,
                    row: LogRow::Gap(gap()),
                },
                LogEntry {
                    log_index: 121,
                    row: LogRow::Action(unlock_record()),
                },
            ],
        }),
        RelayToOperator::Reply(Reply {
            request_id: 9,
            outcome: ReplyOutcome::Refused {
                reason: "the script changed since version 3".into(),
            },
        }),
        RelayToOperator::Ping(Ping { at_ms: AT }),
    ]
}

/// Each sample encoded, by file name.
fn samples() -> BTreeMap<String, Value> {
    fn add<B: Body>(
        out: &mut BTreeMap<String, Value>,
        prefix: &str,
        bodies: Vec<B>,
        encode: impl Fn(&B) -> Result<Frame, WireError>,
    ) {
        for body in bodies {
            let name = format!("{prefix}.{}.json", body.kind());
            let frame = encode(&body).unwrap();
            assert!(
                out.insert(name.clone(), serde_json::from_str(&frame).unwrap())
                    .is_none(),
                "{name} twice"
            );
        }
    }
    let mut out = BTreeMap::new();
    add(&mut out, "app_to_relay", app_to_relay(), |body| {
        OutboundFilter::new().encode(body)
    });
    add(&mut out, "relay_to_app", relay_to_app(), encode);
    add(&mut out, "operator_to_relay", operator_to_relay(), encode);
    add(&mut out, "relay_to_operator", relay_to_operator(), encode);
    out
}

fn expected_names() -> BTreeSet<String> {
    let mut names = BTreeSet::new();
    for (prefix, kinds) in [
        ("app_to_relay", AppToRelay::KINDS),
        ("relay_to_app", RelayToApp::KINDS),
        ("operator_to_relay", OperatorToRelay::KINDS),
        ("relay_to_operator", RelayToOperator::KINDS),
    ] {
        for kind in kinds {
            names.insert(format!("{prefix}.{kind}.json"));
        }
    }
    names
}

/// Reads a corpus frame as this build does, as its direction, and writes its body again:
/// the version it was read as, and the frame written.
fn reread(name: &str, frame: &Value) -> Result<(WireVersion, Value), String> {
    fn again<B: Body>(
        text: &str,
        encode: impl FnOnce(&B) -> Result<Frame, WireError>,
    ) -> Result<(WireVersion, Value), String> {
        let envelope = decode::<B>(B::LINK, text).map_err(|error| error.to_string())?;
        let frame = encode(&envelope.body).map_err(|error| error.to_string())?;
        Ok((envelope.v, serde_json::from_str(&frame).unwrap()))
    }
    let text = frame.to_string();
    match name.split('.').next() {
        Some("app_to_relay") => again(&text, |body| OutboundFilter::new().encode(body)),
        Some("relay_to_app") => again(&text, encode::<RelayToApp>),
        Some("operator_to_relay") => again(&text, encode::<OperatorToRelay>),
        Some("relay_to_operator") => again(&text, encode::<RelayToOperator>),
        _ => Err(format!("{name} names no direction")),
    }
}

/// Every frame of a corpus, by version and file name.
type Corpus = BTreeMap<WireVersion, BTreeMap<String, Value>>;

/// A build's reader: a corpus frame read and written again, and the version it was read as.
type Reread<'a> = &'a dyn Fn(&str, &Value) -> Result<(WireVersion, Value), String>;

fn load() -> Corpus {
    let mut out = Corpus::new();
    for dir in std::fs::read_dir(corpus()).unwrap() {
        let dir = dir.unwrap().path();
        let tag = dir.file_name().unwrap().to_string_lossy().into_owned();
        let (major, minor) = tag.trim_start_matches('v').split_once('.').unwrap();
        let version = WireVersion {
            major: major.parse().unwrap(),
            minor: minor.parse().unwrap(),
        };
        let files = out.entry(version).or_default();
        for file in std::fs::read_dir(&dir).unwrap() {
            let path = file.unwrap().path();
            let name = path.file_name().unwrap().to_string_lossy().into_owned();
            let text = std::fs::read_to_string(&path).unwrap();
            files.insert(name, serde_json::from_str(&text).unwrap());
        }
    }
    out
}

/// Whether `new` keeps everything `old` holds: each field of an object with a value that
/// keeps the old one, each item of an array in its place. `new` may hold more.
fn keeps(old: &Value, new: &Value) -> bool {
    match (old, new) {
        (Value::Object(old), Value::Object(new)) => old
            .iter()
            .all(|(key, value)| new.get(key).is_some_and(|kept| keeps(value, kept))),
        (Value::Array(old), Value::Array(new)) => {
            old.len() == new.len() && old.iter().zip(new).all(|(a, b)| keeps(a, b))
        }
        _ => old == new,
    }
}

/// The corpus rule for a build at `current`, whose own output is `own` and whose reader is
/// `reread`: its own version's files are its output, and every file of its major from the
/// oldest minor to its own is read as the version it was written in and written back
/// keeping every field it had. The number of files read.
fn check(
    corpus: &Corpus,
    current: WireVersion,
    own: &BTreeMap<String, Value>,
    reread: Reread<'_>,
) -> Result<usize, String> {
    let committed = corpus
        .get(&current)
        .ok_or(format!("no corpus for {current:?}"))?;
    for (name, value) in own {
        if committed.get(name) != Some(value) {
            return Err(format!(
                "{name}: this build's output is not its committed file"
            ));
        }
    }
    if committed.len() != own.len() {
        return Err("the committed files are not this build's kinds".into());
    }
    let mut read = 0;
    for (version, files) in corpus.range(..=current) {
        if version.major != current.major {
            continue;
        }
        for (name, frame) in files {
            let (seen, again) =
                reread(name, frame).map_err(|e| format!("{version:?}/{name}: {e}"))?;
            if seen != *version {
                return Err(format!("{version:?}/{name} was read as {seen:?}"));
            }
            if frame["ch"] != again["ch"] || !keeps(&frame["body"], &again["body"]) {
                return Err(format!("{version:?}/{name} lost a field written back"));
            }
            read += 1;
        }
    }
    Ok(read)
}

#[test]
fn every_message_kind_has_a_sample() {
    let names: BTreeSet<String> = samples().into_keys().collect();
    assert_eq!(names, expected_names());
}

#[test]
fn this_versions_output_equals_its_committed_corpus() {
    let dir = corpus().join(format!("v{}.{}", WIRE_VERSION.major, WIRE_VERSION.minor));
    let samples = samples();
    if std::env::var_os("SUPPORT_WIRE_WRITE_CORPUS").is_some() {
        std::fs::create_dir_all(&dir).unwrap();
        for (name, value) in &samples {
            let text = serde_json::to_string_pretty(value).unwrap() + "\n";
            std::fs::write(dir.join(name), text).unwrap();
        }
    }
    let files: BTreeSet<String> = std::fs::read_dir(&dir)
        .unwrap()
        .map(|entry| entry.unwrap().file_name().to_string_lossy().into_owned())
        .collect();
    assert_eq!(files, expected_names(), "the corpus files are the kinds");
    for (name, value) in samples {
        let text = std::fs::read_to_string(dir.join(&name)).unwrap();
        let committed: Value = serde_json::from_str(&text).unwrap();
        assert_eq!(committed, value, "{name}");
    }
}

#[test]
fn every_supported_versions_corpus_is_read_and_this_versions_is_written() {
    let read = check(&load(), WIRE_VERSION, &samples(), &reread).unwrap();
    assert!(read >= expected_names().len(), "{read} files read");
}

/// A minor version that adds an optional field, simulated: the corpus gains the next minor,
/// its files this version's at the new version number with a new field in `console_state`;
/// the next build writes that field and its version, and keeps the field when it reads it.
/// The rule holds for that build over both versions, this build still holds it with the
/// newer files present, and this build reads every newer file.
#[test]
fn a_minor_version_that_adds_an_optional_field_keeps_the_rule() {
    let next = WireVersion {
        major: WIRE_VERSION.major,
        minor: WIRE_VERSION.minor + 1,
    };
    let at_next = |name: &str, frame: &mut Value| {
        frame["v"] = serde_json::json!([next.major, next.minor]);
        if name == "app_to_relay.console_state.json" {
            frame["body"]["prompt_ms"] = serde_json::json!(250);
        }
    };
    let mut corpus = load();
    let mut newer = corpus[&WIRE_VERSION].clone();
    for (name, frame) in &mut newer {
        at_next(name, frame);
    }
    corpus.insert(next, newer.clone());
    let mut own = samples();
    for (name, frame) in &mut own {
        at_next(name, frame);
    }
    let reread_next = |name: &str, frame: &Value| -> Result<(WireVersion, Value), String> {
        let (seen, mut again) = reread(name, frame)?;
        again["v"] = serde_json::json!([next.major, next.minor]);
        if let Some(added) = frame["body"].get("prompt_ms") {
            again["body"]["prompt_ms"] = added.clone();
        }
        Ok((seen, again))
    };
    let read = check(&corpus, next, &own, &reread_next).unwrap();
    assert_eq!(read, 2 * expected_names().len());
    check(&corpus, WIRE_VERSION, &samples(), &reread).unwrap();
    for (name, frame) in &newer {
        let (seen, _) = reread(name, frame).unwrap_or_else(|e| panic!("{name}: {e}"));
        assert_eq!(seen, next, "{name}");
    }
}

fn read(name: &str) -> String {
    std::fs::read_to_string(
        corpus()
            .join(format!("v{}.{}", WIRE_VERSION.major, WIRE_VERSION.minor))
            .join(name),
    )
    .unwrap()
}

#[test]
fn a_script_run_without_its_console_or_expiry_is_refused() {
    for field in ["console", "expires_ms"] {
        let mut frame: Value =
            serde_json::from_str(&read("operator_to_relay.script_run.json")).unwrap();
        frame["body"].as_object_mut().unwrap().remove(field);
        assert!(
            decode_inbound(Link::Operator, &frame.to_string()).is_err(),
            "a script run without {field} was accepted"
        );
    }
}

#[test]
fn v2_requires_ready_nonces_and_refuses_legacy_receipt_relative_grants() {
    for name in ["relay_to_app.invoke.json", "relay_to_app.script_run.json"] {
        let mut frame: Value = serde_json::from_str(&read(name)).unwrap();
        frame["body"].as_object_mut().unwrap().remove("grant_id");
        assert!(
            decode::<RelayToApp>(Link::Friend, &frame.to_string()).is_err(),
            "{name}"
        );
        let legacy = std::fs::read_to_string(corpus().join("v1.0").join(name)).unwrap();
        assert_eq!(
            decode::<RelayToApp>(Link::Friend, &legacy)
                .unwrap_err()
                .close_code(),
            4426
        );
    }
}

#[test]
fn a_link_refuses_the_other_links_types_and_wrong_channels() {
    let invoke = read("operator_to_relay.invoke.json");
    // An operator command arriving on a friend link.
    let error = decode_inbound(Link::Friend, &invoke).unwrap_err();
    assert_eq!(error.close_code(), 4003, "{error}");
    let hello = read("app_to_relay.hello.json");
    assert!(matches!(
        decode_inbound(Link::Friend, &hello),
        Ok(Inbound::Friend(_))
    ));
    let moved = hello.replace("\"control\"", "\"console\"");
    assert_eq!(
        decode_inbound(Link::Friend, &moved)
            .unwrap_err()
            .close_code(),
        4003
    );
    let mut newer: Value = serde_json::from_str(&hello).unwrap();
    newer["v"] = serde_json::json!([WIRE_VERSION.major + 1, 0]);
    let error = decode_inbound(Link::Friend, &newer.to_string()).unwrap_err();
    assert_eq!(error.close_code(), 4426);
    // A newer minor version is read.
    newer["v"] = serde_json::json!([WIRE_VERSION.major, 7]);
    newer["body"]["added_in_1_7"] = serde_json::json!("ignored");
    assert!(decode_inbound(Link::Friend, &newer.to_string()).is_ok());
    assert_eq!(
        decode_inbound(Link::Friend, "{").unwrap_err().close_code(),
        1007
    );
    assert_eq!(Link::Friend.inbound(), AppToRelay::KINDS);
    assert_eq!(Link::Operator.outbound(), RelayToOperator::KINDS);
}

/// The guard: the link a frame is read as comes from the connection, and no frame is valid
/// on both inbound links. The only type name both inbound directions carry is listed in
/// `SHARED_INBOUND`; each link reads it as its own, and refuses the other link's frame of it.
/// Every other frame of either inbound direction is refused on the other link.
#[test]
fn a_frame_is_read_as_the_link_it_arrived_on() {
    let shared: Vec<&str> = OperatorToRelay::KINDS
        .iter()
        .filter(|kind| AppToRelay::KINDS.contains(kind))
        .copied()
        .collect();
    assert_eq!(
        shared, SHARED_INBOUND,
        "a type name both inbound links carry, unlisted"
    );
    for (link, other, prefix, kinds) in [
        (
            Link::Friend,
            Link::Operator,
            "app_to_relay",
            AppToRelay::KINDS,
        ),
        (
            Link::Operator,
            Link::Friend,
            "operator_to_relay",
            OperatorToRelay::KINDS,
        ),
    ] {
        for kind in kinds {
            let file = format!("{prefix}.{kind}.json");
            let text = read(&file);
            match (link, decode_inbound(link, &text)) {
                (Link::Friend, Ok(Inbound::Friend(_)))
                | (Link::Operator, Ok(Inbound::Operator(_))) => {}
                (link, other) => panic!("{file} on {link:?}: {other:?}"),
            }
            let refused = decode_inbound(other, &text).unwrap_err();
            let expected = if SHARED_INBOUND.contains(kind) {
                1007
            } else {
                4003
            };
            assert_eq!(
                refused.close_code(),
                expected,
                "{file} on {other:?}: {refused}"
            );
        }
    }
    // A direction asked of the wrong link reads nothing, not even a type it shares.
    let hello = read("app_to_relay.hello.json");
    let error = decode::<AppToRelay>(Link::Operator, &hello).unwrap_err();
    assert_eq!(error.close_code(), 4003, "{error}");
    let ping = read("relay_to_app.ping.json");
    let error = decode::<RelayToApp>(Link::Operator, &ping).unwrap_err();
    assert_eq!(error.close_code(), 4003, "{error}");
}

/// The guard: a refused frame's error holds no text of the frame. A key sent as a message
/// type, as a value of the wrong shape, as an unknown field and as broken JSON appears in
/// neither the error's Display nor its Debug.
#[test]
fn wire_errors_keep_no_text_of_the_frame() {
    let key = "123453-234564-345675-456786-567897-678997-111111-222222";
    let hello: Value = serde_json::from_str(&read("app_to_relay.hello.json")).unwrap();
    let mut as_type = hello.clone();
    as_type["body"]["type"] = Value::String(key.into());
    let mut as_value = hello.clone();
    as_value["body"]["boot_ms"] = Value::String(key.into());
    let mut as_enum = serde_json::from_str::<Value>(&read("app_to_relay.bye.json")).unwrap();
    as_enum["body"]["reason"] = Value::String(key.into());
    let mut as_hex = hello.clone();
    as_hex["body"]["instance_id"] = Value::String(key.into());
    let frames = [
        as_type.to_string(),
        as_value.to_string(),
        as_enum.to_string(),
        as_hex.to_string(),
        format!(
            "{{\"v\":[{},0],\"ch\":\"control\",\"body\":{{\"type\":\"hello\",{key}",
            WIRE_VERSION.major
        ),
        format!("{{\"v\":\"{key}\"}}"),
    ];
    for frame in frames {
        let error = decode_inbound(Link::Friend, &frame).unwrap_err();
        for shown in [error.to_string(), format!("{error:?}")] {
            assert!(!shown.contains("123453"), "{shown}");
            assert!(!shown.contains("2345"), "{shown}");
        }
    }
}

#[test]
fn a_sender_refuses_an_envelope_over_its_cap() {
    let view = AppToRelay::ViewSnapshot(ViewSnapshot {
        generation: VIEW_GENERATION,
        version: 1,
        view: View::Main(MainView {
            subtitle: "x".repeat(70 * 1024).as_str().into(),
            ..main_view()
        }),
    });
    assert!(OutboundFilter::new()
        .encode(&view)
        .unwrap_err()
        .to_string()
        .contains("65536 byte cap"));
    let escaped = OperatorToRelay::ScriptRun(ScriptRun {
        params: [("Text", Filtered::new(&"\u{1}".repeat(40 * 1024)))]
            .into_iter()
            .collect(),
        ..match operator_to_relay().remove(4) {
            OperatorToRelay::ScriptRun(run) => run,
            _ => unreachable!(),
        }
    });
    // 40 KiB of text escapes to 240 KiB: over the script run cap.
    assert_eq!(encode(&escaped).unwrap_err().close_code(), 1009);
}

#[test]
fn secrets_stay_out_of_debug() {
    let hello = app_to_relay()
        .into_iter()
        .find(|body| matches!(body, AppToRelay::Hello(_)))
        .unwrap();
    let text = format!("{hello:?}");
    assert!(text.contains("ResumeToken(withheld)"), "{text}");
    assert!(!text.contains(&"99".repeat(8)), "{text}");
    let unlock = format!(
        "{:?}",
        relay_to_app()
            .into_iter()
            .find(|body| matches!(body, RelayToApp::UnlockKey(_)))
            .unwrap()
    );
    assert_eq!(
        unlock,
        format!("UnlockKey(UnlockKey {{ exec_id: {} }})", "23".repeat(16))
    );
}
