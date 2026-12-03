//! The agent adapter end to end: `operator_mcp` runs as an MCP server over stdio, as the
//! technician's agent starts it, against the e2e relay through the front, beside a dashboard that
//! paired the friend. Both tests open the console, so the harness runs elevated.
use std::collections::HashMap;
use std::future::Future;
use std::os::windows::io::OwnedHandle;
use std::process::{Child, Command, Stdio};
use std::time::Duration;

use rmcp::{model::CallToolRequestParams, service::RunningService, RoleClient, ServiceExt};
use serde_json::{json, Value};
use support_wire::{
    action::{ActionRecord, LogRow},
    console::ConsoleStatus,
    ids::{ExecId, ScriptId, SessionId},
    request::{ReplyOutcome, RequestOp, Script, ScriptDraft},
};

use crate::console::{lines_so_far, wait_line};
use crate::harness::{Dashboard, Next};
use crate::rig::{run, Rig, LIMIT};

const FRIEND_PATH: &str = "/friend/ws";
/// The frames the relay sends a friend for a command a dashboard or the agent issued.
const COMMAND_FRAMES: &[&str] = &[
    "invoke",
    "keep_awake",
    "script_run",
    "console_input",
    "console_signal",
    "cancel",
];
/// Fields that name who sent a command or which one it was, or a position the relay or the app
/// assigns (an input offset, a console epoch, the version of the view a click was made on, which
/// rises with every change to the window), or the validity the relay measures at its write;
/// every other field must match.
const FRAME_IDS: &[&str] = &[
    "actor",
    "exec_id",
    "session_id",
    "target_action_id",
    "offset",
    "epoch",
    "view",
    "valid_for_ms",
];
/// A row's identity, its issuer and its clock times; every other field must match.
const ROW_IDS: &[&str] = &["action_id", "exec_id", "actor", "started_ms", "ended_ms"];

/// `operator_mcp` started with the e2e test token, and the MCP client session on its stdio.
struct Adapter {
    client: RunningService<RoleClient, ()>,
    child: Child,
}

impl Adapter {
    async fn start(rig: &Rig, token: &str) -> Adapter {
        let mut child = Command::new(env!("CARGO_BIN_EXE_operator_mcp"))
            .args(["--relay", "https://localhost"])
            .current_dir(&rig.dir)
            .env("DT_E2E_ROOT", &rig.front.root_pem)
            .env("DT_E2E_ADDR", rig.front.addr.to_string())
            .env("DT_E2E_ACCESS_TOKEN", rig.relay.token(token))
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .spawn()
            .expect("operator_mcp starts");
        let read = std::fs::File::from(OwnedHandle::from(child.stdout.take().unwrap()));
        let write = std::fs::File::from(OwnedHandle::from(child.stdin.take().unwrap()));
        let transport = (
            tokio::fs::File::from_std(read),
            tokio::fs::File::from_std(write),
        );
        let client = ().serve(transport).await.expect("the MCP handshake");
        Adapter { client, child }
    }

    /// One tool call's text answer.
    async fn call(&self, tool: &'static str, arguments: Value) -> String {
        let Value::Object(arguments) = arguments else {
            panic!("tool arguments are an object")
        };
        let mut params = CallToolRequestParams::new(tool);
        params.arguments = Some(arguments);
        let result = self
            .client
            .call_tool(params)
            .await
            .unwrap_or_else(|error| panic!("{tool} call failed: {error}"));
        result
            .content
            .iter()
            .filter_map(|block| block.as_text().map(|text| text.text.clone()))
            .collect()
    }

    async fn json(&self, tool: &'static str, arguments: Value) -> Value {
        let text = self.call(tool, arguments).await;
        serde_json::from_str(&text).unwrap_or_else(|_| panic!("{tool} answered {text}"))
    }
}

impl Drop for Adapter {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

/// Runs `call` while the dashboard keeps reading, so its socket answers pings and catch-up.
async fn pumping<T>(dash: &mut Dashboard, call: impl Future<Output = T>) -> T {
    tokio::pin!(call);
    loop {
        tokio::select! {
            out = &mut call => return out,
            next = dash.next(Duration::from_millis(200)) => match next {
                Next::Closed(code) => panic!("operator socket closed ({code:?})"),
                Next::Gone => panic!("operator socket dropped"),
                Next::Body(_) | Next::Quiet => {}
            },
        }
    }
}

async fn save_script(dash: &mut Dashboard, name: &str, body: &str) -> Script {
    let outcome = dash
        .request(RequestOp::SaveScript {
            script: ScriptDraft {
                id: None,
                version: None,
                name: name.into(),
                description: "".into(),
                body: body.into(),
                parameters: Vec::new(),
            },
        })
        .await;
    let ReplyOutcome::Ok { value } = outcome else {
        panic!("the relay refused the script: {outcome:?}")
    };
    serde_json::from_value(value.as_value().clone()).unwrap()
}

async fn final_answer(dash: &mut Dashboard, exec: ExecId, what: &str) {
    dash.wait(what, LIMIT, |dash| {
        dash.answers
            .iter()
            .any(|answer| answer.exec_id == exec && answer.state.is_final())
    })
    .await;
}

async fn console_is(dash: &mut Dashboard, session: SessionId, open: bool) {
    dash.wait("the console state", Duration::from_secs(60), |dash| {
        dash.console_states.get(&session).is_some_and(|state| {
            matches!(state.status, ConsoleStatus::Open) == open
                && (open || matches!(state.status, ConsoleStatus::Closed { .. }))
        })
    })
    .await;
}

async fn running_line(dash: &mut Dashboard, session: SessionId) {
    dash.wait("a running console line", LIMIT, |dash| {
        dash.console_states
            .get(&session)
            .is_some_and(|state| state.running_action_id.is_some())
    })
    .await;
}

/// The dashboard's half: every phase 1 command, as the dashboard page sends it.
async fn dashboard_phase(
    rig: &mut Rig,
    dash: &mut Dashboard,
    session: SessionId,
    script: &Script,
) -> u64 {
    for command in ["os.version", "toolkit.battery"] {
        let exec = dash.invoke(session, command, &[]).await;
        final_answer(dash, exec, command).await;
    }
    for on in [true, false] {
        let exec = dash.set_keep_awake(session, on).await;
        final_answer(dash, exec, "keep awake").await;
    }
    rig.press_console(dash, session).await;
    let lines = lines_so_far(dash, session);
    dash.type_text(session, "Write-Output same-path\r").await;
    wait_line(dash, session, lines, LIMIT, |row| row.state.is_final()).await;
    let machine = dash.sessions[&session].machine.expect("a machine");
    let script_epoch = dash.console_states[&session].epoch;
    let exec = dash.script_run(session, machine, script.id).await;
    final_answer(dash, exec, "the script run").await;
    let lines = lines_so_far(dash, session);
    dash.type_text(session, "Start-Sleep 30\r").await;
    running_line(dash, session).await;
    let state = dash.console_states[&session].clone();
    let exec = dash
        .interrupt(session, state.epoch, state.running_action_id.unwrap())
        .await;
    final_answer(dash, exec, "the interrupt").await;
    wait_line(dash, session, lines, LIMIT, |row| row.state.is_final()).await;
    dash.type_text(session, "exit\r").await;
    console_is(dash, session, false).await;
    script_epoch
}

/// The adapter's half: the same commands through its tools.
async fn adapter_phase(
    adapter: &Adapter,
    dash: &mut Dashboard,
    session: SessionId,
    script: &Script,
    answers: &mut Vec<String>,
) -> u64 {
    let on = |arguments: Value| {
        let mut arguments = arguments;
        arguments["session"] = json!(session.to_hex());
        arguments
    };
    for command in ["os.version", "toolkit.battery"] {
        let args = on(json!({"command_id": command}));
        answers.push(pumping(dash, adapter.call("run_command", args)).await);
    }
    for value in [true, false] {
        let args = on(json!({"on": value}));
        answers.push(pumping(dash, adapter.call("set_keep_awake", args)).await);
    }
    answers.push(pumping(dash, adapter.call("console_open", on(json!({})))).await);
    console_is(dash, session, true).await;
    let lines = lines_so_far(dash, session);
    let args = on(json!({"line": "Write-Output same-path"}));
    answers.push(pumping(dash, adapter.call("console_send_line", args)).await);
    wait_line(dash, session, lines, LIMIT, |row| row.state.is_final()).await;
    let script_epoch = dash.console_states[&session].epoch;
    let args = on(json!({"script_id": script.id.to_hex()}));
    answers.push(pumping(dash, adapter.call("run_script", args)).await);
    let lines = lines_so_far(dash, session);
    let args = on(json!({"line": "Start-Sleep 30"}));
    answers.push(pumping(dash, adapter.call("console_send_line", args)).await);
    running_line(dash, session).await;
    answers.push(interrupt(adapter, dash, session).await);
    wait_line(dash, session, lines, LIMIT, |row| row.state.is_final()).await;
    let args = on(json!({"line": "exit"}));
    answers.push(pumping(dash, adapter.call("console_send_line", args)).await);
    console_is(dash, session, false).await;
    script_epoch
}

/// The adapter's interrupt, tried again while its own view has not yet seen the line running.
async fn interrupt(adapter: &Adapter, dash: &mut Dashboard, session: SessionId) -> String {
    for _ in 0..50 {
        let args = json!({"session": session.to_hex()});
        let answer = pumping(dash, adapter.call("console_interrupt", args)).await;
        if !answer.contains("no line is running") {
            return answer;
        }
        pumping(dash, tokio::time::sleep(Duration::from_millis(100))).await;
    }
    panic!("the adapter never saw the line running")
}

/// The command frames the friend received, with each script epoch checked against its console.
fn friend_commands(rig: &Rig, from: usize, to: usize, script_epoch: u64) -> Vec<Value> {
    let mut commands: Vec<_> = rig.front.bodies(FRIEND_PATH, false)[from..to]
        .iter()
        .filter(|(_, body)| COMMAND_FRAMES.contains(&body["type"].as_str().unwrap_or_default()))
        .map(|(_, body)| without(body.clone(), FRAME_IDS))
        .collect();
    let mut script_runs = commands
        .iter_mut()
        .filter(|body| body["type"] == "script_run");
    let run = script_runs
        .next()
        .expect("each phase must deliver a script run");
    let console = run
        .as_object_mut()
        .unwrap()
        .remove("console")
        .expect("the script run must name its console");
    assert_eq!(
        console["epoch"],
        json!(script_epoch),
        "the script run must carry the open console's epoch"
    );
    assert!(
        console["id"].as_str().is_some_and(|id| id.len() == 32),
        "the script run must carry the open console's id: {console}"
    );
    assert!(
        script_runs.next().is_none(),
        "each phase must deliver exactly one script run"
    );
    commands
}

/// The newest main view read through the adapter once it offers `control`.
async fn main_view_offering(
    dash: &mut Dashboard,
    adapter: &Adapter,
    session: &str,
    control: &str,
) -> Value {
    for _ in 0..100 {
        let main = pumping(
            dash,
            adapter.json("read_view", json!({"session": session, "window": "main"})),
        )
        .await;
        let offered = main["view"]["buttons"]
            .as_array()
            .is_some_and(|buttons| buttons.iter().any(|button| button["action"] == control));
        if offered {
            return main;
        }
        pumping(dash, tokio::time::sleep(Duration::from_millis(100))).await;
    }
    panic!("the main view never offered {control}")
}

fn without(mut value: Value, fields: &[&str]) -> Value {
    if let Value::Object(map) = &mut value {
        map.retain(|name, _| !fields.contains(&name.as_str()));
    }
    value
}

/// The final version of each action row logged after `after` and up to `through`, in the order
/// the rows first appeared.
fn final_rows(dash: &Dashboard, session: SessionId, after: u64, through: u64) -> Vec<ActionRecord> {
    let mut order = Vec::new();
    let mut newest: HashMap<_, ActionRecord> = HashMap::new();
    for entry in dash.logs.get(&session).into_iter().flatten() {
        if entry.log_index <= after || entry.log_index > through {
            continue;
        }
        if let LogRow::Action(row) = &entry.row {
            if !newest.contains_key(&row.action_id) {
                order.push(row.action_id);
            }
            newest.insert(row.action_id, row.clone());
        }
    }
    order.iter().map(|id| newest.remove(id).unwrap()).collect()
}

fn compared(rows: &[ActionRecord]) -> Vec<Value> {
    rows.iter()
        .map(|row| without(serde_json::to_value(row).unwrap(), ROW_IDS))
        .collect()
}

fn actors(rows: &[ActionRecord]) -> Vec<String> {
    rows.iter()
        .map(|row| format!("{} {:?}", row.command, row.actor))
        .collect()
}

#[test]
#[ignore = "needs E2E=1, WSL Debian, the t15-1 relay example and an elevated harness"]
fn e2e_adapter_drives_the_same_command_path_as_the_dashboard() {
    run(async {
        let mut rig = Rig::start_console("adapter-same-path").await;
        let mut paired = rig.pair().await;
        let (session, dash) = (paired.session, &mut paired.dash);
        dash.subscribe(session, None).await;
        let script = save_script(dash, "same path", "Write-Output 'script-ran'").await;
        let adapter = Adapter::start(&rig, "valid").await;
        // Rows the session logged before the phases (its first keep awake state) arrive first.
        pumping(dash, tokio::time::sleep(Duration::from_secs(3))).await;

        let frames_before = rig.front.bodies(FRIEND_PATH, false).len();
        let log_before = dash.cursor();
        let dashboard_epoch = dashboard_phase(&mut rig, dash, session, &script).await;
        pumping(dash, tokio::time::sleep(Duration::from_secs(1))).await;
        let frames_between = rig.front.bodies(FRIEND_PATH, false).len();
        let log_between = dash.cursor();

        let mut answers = Vec::new();
        let adapter_epoch = adapter_phase(&adapter, dash, session, &script, &mut answers).await;
        pumping(dash, tokio::time::sleep(Duration::from_secs(1))).await;
        let frames_after = rig.front.bodies(FRIEND_PATH, false).len();
        let log_after = dash.cursor();
        for answer in &answers {
            rig.evidence.note(format!("adapter answered: {answer}"));
        }

        let by_dashboard = friend_commands(&rig, frames_before, frames_between, dashboard_epoch);
        let by_adapter = friend_commands(&rig, frames_between, frames_after, adapter_epoch);
        rig.evidence.note(format!(
            "friend A received {} command frames from the dashboard and {} from the adapter",
            by_dashboard.len(),
            by_adapter.len()
        ));
        for (dash_frame, agent_frame) in by_dashboard.iter().zip(&by_adapter) {
            rig.evidence.note(format!(
                "frame: dashboard {dash_frame} | adapter {agent_frame}"
            ));
        }
        assert_eq!(
            by_dashboard, by_adapter,
            "the frames friend A received differ"
        );
        let frame_actors: Vec<_> = rig.front.bodies(FRIEND_PATH, false)
            [frames_before..frames_after]
            .iter()
            .filter_map(|(_, body)| body.get("actor").cloned())
            .collect();
        rig.evidence.note(format!(
            "actor on the friend's command frames, in order: {frame_actors:?}"
        ));

        let dash_rows = final_rows(dash, session, log_before, log_between);
        let agent_rows = final_rows(dash, session, log_between, log_after);
        rig.evidence.note(format!(
            "action rows: dashboard {:?}; adapter {:?}",
            actors(&dash_rows),
            actors(&agent_rows)
        ));
        for (dash_row, agent_row) in compared(&dash_rows).iter().zip(compared(&agent_rows)) {
            rig.evidence
                .note(format!("row: dashboard {dash_row} | adapter {agent_row}"));
        }
        assert_eq!(
            compared(&dash_rows),
            compared(&agent_rows),
            "the action records differ"
        );
        assert!(!by_adapter.is_empty() && !agent_rows.is_empty());
        rig.evidence.note(
            "same command path: friend frames and action records match field by field except \
             actor, ids, stream positions and clock times",
        );
        drop(adapter);
        rig.finish();
    });
}

#[test]
#[ignore = "needs E2E=1, WSL Debian, the t15-1 relay example and an elevated harness"]
fn e2e_adapter_answers_every_phase_1_tool() {
    run(async {
        let mut rig = Rig::start_console("adapter-tools").await;
        let mut paired = rig.pair().await;
        let (session, dash) = (paired.session, &mut paired.dash);
        dash.subscribe(session, None).await;
        let script = save_script(dash, "adapter tools", "Write-Output 'adapter-script'").await;
        let adapter = Adapter::start(&rig, "valid").await;
        let id = session.to_hex();
        let mut answered = Vec::new();
        let mut note = |tool: &str, answer: &str| {
            let short: String = answer.chars().take(400).collect();
            answered.push(tool.to_owned());
            rig.evidence.note(format!("{tool}: {short}"));
        };

        let catalog = pumping(dash, adapter.call("command_catalog", json!({}))).await;
        assert!(catalog.contains("toolkit.battery"), "{catalog}");
        note("command_catalog", &catalog);
        let listed = pumping(dash, adapter.json("list_sessions", json!({}))).await;
        let sessions = listed["sessions"].as_array().expect("a session list");
        assert!(
            sessions.iter().any(|s| s["session_id"] == id.as_str()),
            "{listed}"
        );
        note("list_sessions", &listed.to_string());
        // A click must name a view that shows its control, so read until the paired view does.
        let main = main_view_offering(dash, &adapter, &id, "ui.main.console_open").await;
        assert_eq!(main["view"]["window"], "main", "{main}");
        note("read_view main", &main.to_string());
        let hardware = pumping(
            dash,
            adapter.call("read_view", json!({"session": id, "window": "hardware"})),
        )
        .await;
        assert!(!hardware.is_empty());
        note("read_view hardware", &hardware);

        let control = pumping(
            dash,
            adapter.json(
                "invoke_control",
                json!({"session": id, "control": "ui.main.console_open", "view_ref": main["view_ref"]}),
            ),
        )
        .await;
        assert_eq!(control["state"]["state"], "done", "{control}");
        note("invoke_control", &control.to_string());
        console_is(dash, session, true).await;
        let sent = pumping(
            dash,
            adapter.json(
                "console_send_line",
                json!({"session": id, "line": "Write-Output adapter-tools"}),
            ),
        )
        .await;
        assert!(sent["bytes"].as_u64().is_some(), "{sent}");
        note("console_send_line", &sent.to_string());
        let mut output = Value::Null;
        for _ in 0..100 {
            output = pumping(
                dash,
                adapter.json(
                    "console_read",
                    json!({"session": id, "from_offset": 0, "max_bytes": 65536}),
                ),
            )
            .await;
            if output["text"]
                .as_str()
                .is_some_and(|text| text.matches("adapter-tools").count() >= 2)
            {
                break;
            }
            pumping(dash, tokio::time::sleep(Duration::from_millis(200))).await;
        }
        assert!(
            output["text"]
                .as_str()
                .unwrap()
                .matches("adapter-tools")
                .count()
                >= 2,
            "{output}"
        );
        note("console_read", &output.to_string());

        let lines = lines_so_far(dash, session);
        pumping(
            dash,
            adapter.call(
                "console_send_line",
                json!({"session": id, "line": "Start-Sleep 30"}),
            ),
        )
        .await;
        running_line(dash, session).await;
        let stopped = interrupt(&adapter, dash, session).await;
        assert!(stopped.contains("\"done\""), "{stopped}");
        note("console_interrupt", &stopped);
        wait_line(dash, session, lines, LIMIT, |row| row.state.is_final()).await;

        let scripts = pumping(dash, adapter.json("list_scripts", json!({}))).await;
        let listed_id = ScriptId::parse(scripts[0]["script"]["id"].as_str().unwrap()).unwrap();
        assert_eq!(listed_id, script.id, "{scripts}");
        note("list_scripts", &scripts.to_string());
        let ran = pumping(
            dash,
            adapter.json(
                "run_script",
                json!({"session": id, "script_id": script.id.to_hex()}),
            ),
        )
        .await;
        assert_eq!(ran["state"]["state"], "done", "{ran}");
        note("run_script", &ran.to_string());

        pumping(
            dash,
            adapter.call("console_send_line", json!({"session": id, "line": "exit"})),
        )
        .await;
        console_is(dash, session, false).await;
        let opened = pumping(dash, adapter.json("console_open", json!({"session": id}))).await;
        assert_eq!(opened["console"]["status"], "open", "{opened}");
        note("console_open", &opened.to_string());

        let command = pumping(
            dash,
            adapter.json(
                "run_command",
                json!({"session": id, "command_id": "os.version"}),
            ),
        )
        .await;
        assert_eq!(command["state"]["state"], "done", "{command}");
        assert!(
            command["row"]["outcome"]
                .as_str()
                .is_some_and(|o| !o.is_empty()),
            "{command}"
        );
        note("run_command", &command.to_string());
        for on in [true, false] {
            let kept = pumping(
                dash,
                adapter.json("set_keep_awake", json!({"session": id, "on": on})),
            )
            .await;
            assert_eq!(kept["state"]["state"], "done", "{kept}");
            note("set_keep_awake", &kept.to_string());
        }
        let actions = pumping(
            dash,
            adapter.json(
                "read_actions",
                json!({"session": id, "after_log_index": 0, "max": 200}),
            ),
        )
        .await;
        let entries = actions["entries"].as_array().expect("entries");
        assert!(
            entries.iter().any(|e| e["row"]["actor"] == "agent"),
            "{actions}"
        );
        note(
            "read_actions",
            &format!("{} entries, head {}", entries.len(), actions["head"]),
        );

        // A dropped link: the adapter reconnects with the same token and answers again.
        // The cut drops the dashboard's socket too, so nothing pumps it from here.
        rig.front.cut();
        // The friend takes a second to retry; a command sent before it is back is refused as not live.
        rig.friend.expect("paired", LIMIT);
        let again = adapter
            .json(
                "run_command",
                json!({"session": id, "command_id": "memory.total"}),
            )
            .await;
        assert_eq!(again["state"]["state"], "done", "{again}");
        note("run_command after a cut", &again.to_string());
        rig.evidence
            .note(format!("every phase 1 tool answered: {answered:?}"));
        drop(adapter);
        rig.finish();
    });
}
