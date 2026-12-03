//! Each tool against a relay link with no socket: a test reads the frames a tool sends and feeds
//! the relay's answers, as the socket task would.
use std::time::{Duration, Instant};

use rmcp::handler::server::wrapper::Parameters;
use serde_json::{json, Value};
use support_wire::{envelope, messages::RelayToOperator};
use tokio::sync::mpsc;
use tokio::task::JoinHandle;

use super::*;

const SESSION: &str = "07070707070707070707070707070707";
const CONSOLE_ID: &str = "0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b";
const MACHINE: &str = "0909090909090909090909090909090909090909090909090909090909090909";
const SCRIPT_ID: &str = "05050505050505050505050505050505";
const ACTION: &str = "0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a";
const MAIN_GENERATION: &str = "11111111111111111111111111111111";

fn summary(session: &str, machine: Option<&str>) -> Value {
    let mut summary = json!({
        "session_id": session, "lifecycle": {"state": "live"}, "started_ms": 1,
        "expires_ms": 2, "link": {"up_bytes_per_s": 0, "down_bytes_per_s": 0, "reconnects": 0},
        "console_open": false,
    });
    if let Some(machine) = machine {
        summary["machine"] = json!(machine);
    }
    summary
}

fn main_view(version: u64, buttons: &[&str]) -> Value {
    let buttons: Vec<Value> = buttons
        .iter()
        .map(|action| json!({"action": action, "caption": "Open", "enabled": true}))
        .collect();
    json!({"type": "view_snapshot", "session_id": SESSION, "generation": MAIN_GENERATION, "version": version, "view": {
        "window": "main", "title": "Diagnostic Tool", "badge": {"tone": "neutral", "text": ""},
        "subtitle": "", "progress": {"done": 0, "total": 0, "left": "", "right": ""},
        "rows": [], "rows_page": {"offset": 0, "total": 0},
        "message": {"tone": "neutral", "text": ""}, "buttons": buttons,
        "remote": {"link": "paired", "keep_awake": false, "console_open": false},
    }})
}

fn row(exec: &str, command: &str, state: &str, outcome: Option<&str>) -> Value {
    let mut row = json!({
        "row": "action", "action_id": exec, "exec_id": exec, "actor": "agent",
        "kind": "toolkit", "command": command, "state": state,
    });
    if let Some(outcome) = outcome {
        row["outcome"] = json!(outcome);
    }
    row
}

fn done(exec: &str) -> Value {
    json!({"type": "exec_state", "session_id": SESSION, "answers": [{"exec_id": exec, "state": "done"}]})
}

fn frame(body: Value) -> String {
    let body: RelayToOperator = serde_json::from_value(body).expect("a relay frame body");
    envelope::encode(&body).unwrap().as_str().to_owned()
}

fn session() -> String {
    SESSION.to_owned()
}

struct Rig {
    relay: Relay,
    sent: mpsc::UnboundedReceiver<String>,
    tools: AgentTools,
}

impl Rig {
    /// A relay link that has said hello and holds one live session on a known machine.
    fn new() -> Rig {
        let relay = Relay::new();
        let (outbox, sent) = mpsc::unbounded_channel();
        relay.attach(outbox);
        let mut rig = Rig {
            tools: AgentTools::new(relay.clone()),
            relay,
            sent,
        };
        let hello = rig.take();
        assert_eq!(hello["body"]["type"], "hello", "{hello}");
        assert_eq!(hello["body"]["actor"], "agent", "{hello}");
        rig.feed(json!({"type": "state", "connections": [], "sessions": [summary(SESSION, Some(MACHINE))],
            "unpaired": {"held": 0, "total": 32, "addresses": 0}}));
        rig
    }

    fn feed(&self, body: Value) {
        self.relay.receive(&frame(body)).unwrap();
    }

    /// The next frame already sent.
    fn take(&mut self) -> Value {
        self.outbound_at(Instant::now()).expect("a frame was sent")
    }

    fn outbound_at(&mut self, now: Instant) -> Option<Value> {
        self.outbound(|| now)
    }

    fn outbound(&mut self, now: impl Fn() -> Instant) -> Option<Value> {
        self.relay
            .try_outbound(&mut self.sent, now)
            .unwrap()
            .map(|text| serde_json::from_str(&text).unwrap())
    }

    /// The next frame the tool sends, within five seconds.
    async fn next(&mut self) -> Value {
        let text = tokio::time::timeout(
            Duration::from_secs(5),
            self.relay.next_outbound(&mut self.sent),
        )
        .await
        .expect("the tool sent a frame")
        .expect("the outbox is open");
        serde_json::from_str(&text).unwrap()
    }

    fn quiet(&mut self) {
        assert!(
            self.outbound_at(Instant::now()).is_none(),
            "a frame was sent"
        );
    }

    /// Answers the subscribe the first tool on a session sends, with the stream heads given.
    async fn follow(&mut self, heads: Value) {
        let subscribe = self.next().await;
        assert_eq!(subscribe["body"]["type"], "subscribe", "{subscribe}");
        assert_eq!(subscribe["body"]["session_id"], SESSION);
        self.confirm_session(heads);
    }

    fn confirm_session(&self, heads: Value) {
        self.feed(json!({"type": "session_state", "session": summary(SESSION, Some(MACHINE)), "heads": heads}));
    }

    fn console(&self, epoch: u64) {
        self.feed(json!({"type": "console_state", "session_id": SESSION, "console_id": CONSOLE_ID, "epoch": epoch, "status": "open"}));
    }

    fn reconnect(&mut self) -> Value {
        self.relay.detach("the test dropped the link");
        let (outbox, sent) = mpsc::unbounded_channel();
        self.relay.attach(outbox);
        self.sent = sent;
        assert_eq!(self.take()["body"]["type"], "hello");
        let subscribe = self.take();
        assert_eq!(subscribe["body"]["type"], "subscribe");
        subscribe
    }

    fn submit_script(&self, epoch: u64) -> ExecId {
        let id = SessionId::parse(SESSION).unwrap();
        self.relay.follow(id);
        self.confirm_session(json!({}));
        self.console(epoch);
        let script = fixture_script();
        self.relay
            .submit(|mirror| {
                let target = mirror.script_target(id)?;
                mirror.script_run(target, &script, &BTreeMap::new())
            })
            .unwrap()
    }

    fn assert_expired(&self, exec: ExecId, reason: &str) {
        let state = self.relay.with(|mirror| mirror.answer(exec).cloned());
        assert_eq!(
            state,
            Some(ExecState::Expired {
                reason: reason.into()
            }),
            "{exec}"
        );
    }
}

fn fixture_script() -> Script {
    serde_json::from_value(json!({
        "id": SCRIPT_ID, "name": "Echo", "description": "", "body": "Write-Output $name",
        "parameters": [{"name": "name", "kind": "text"}], "created_ms": 1, "updated_ms": 1,
        "version": 3
    }))
    .unwrap()
}

async fn answer(task: JoinHandle<String>) -> Value {
    let text = tokio::time::timeout(Duration::from_secs(10), task)
        .await
        .expect("the tool answered")
        .unwrap();
    serde_json::from_str(&text).unwrap_or_else(|_| json!({"text": text}))
}

fn exec_of(sent: &Value) -> String {
    let exec = sent["body"]["exec_id"]
        .as_str()
        .expect("an exec_id")
        .to_owned();
    assert_eq!(exec.len(), 32, "{exec}");
    exec
}

#[tokio::test]
async fn hello_names_the_agent_on_the_operator_link() {
    let mut rig = Rig::new();
    rig.quiet();
    let (outbox, mut sent) = mpsc::unbounded_channel();
    rig.relay.attach(outbox);
    let hello: Value = serde_json::from_str(&sent.try_recv().unwrap()).unwrap();
    assert_eq!(hello["ch"], "control");
    assert_eq!(
        hello["v"],
        serde_json::to_value(envelope::WIRE_VERSION).unwrap()
    );
    assert_eq!(hello["body"]["actor"], "agent");
    assert!(hello["body"]["client"]
        .as_str()
        .unwrap()
        .starts_with("operator_mcp "));
}

#[tokio::test]
async fn list_sessions_answers_from_the_relay_state() {
    let mut rig = Rig::new();
    let tools = rig.tools.clone();
    let listed = answer(tokio::spawn(async move { tools.list_sessions().await })).await;
    rig.quiet();
    assert_eq!(listed["sessions"][0]["session_id"], SESSION, "{listed}");
    assert_eq!(listed["sessions"][0]["lifecycle"]["state"], "live");
    assert_eq!(listed["sessions"][0]["machine"], MACHINE);
}

#[tokio::test]
async fn read_view_subscribes_once_and_answers_each_window() {
    let mut rig = Rig::new();
    let tools = rig.tools.clone();
    let task = tokio::spawn(async move {
        tools
            .read_view(Parameters(ViewArgs {
                session: session(),
                window: "main".into(),
            }))
            .await
    });
    rig.follow(json!({})).await;
    rig.feed(main_view(3, &["ui.main.pause"]));
    let main = answer(task).await;
    assert_eq!(main["version"], 3, "{main}");
    assert_eq!(main["view_ref"], format!("{MAIN_GENERATION}:3"));
    assert_eq!(main["view"]["window"], "main");

    let mut hardware = main_view(8, &["ui.hardware.done"]);
    hardware["generation"] = json!("22222222222222222222222222222222");
    hardware["view"] = json!({"window": "hardware", "title": "Hardware", "heading": "", "intro": "",
        "sections": [], "sections_page": {"offset": 0, "total": 0},
        "buttons": [{"action": "ui.hardware.done", "caption": "Done", "enabled": true}]});
    rig.feed(hardware);
    let tools = rig.tools.clone();
    let hardware = answer(tokio::spawn(async move {
        tools
            .read_view(Parameters(ViewArgs {
                session: session(),
                window: "hardware".into(),
            }))
            .await
    }))
    .await;
    assert_eq!(hardware["version"], 8, "{hardware}");
    assert_eq!(hardware["view"]["window"], "hardware");
    rig.quiet();
}

#[tokio::test]
async fn invoke_control_sends_the_click_on_its_windows_version() {
    let mut rig = Rig::new();
    let tools = rig.tools.clone();
    let refused = answer(tokio::spawn(async move {
        tools
            .invoke_control(Parameters(ControlArgs {
                session: session(),
                control: "toolkit.events".into(),
                view_ref: format!("{MAIN_GENERATION}:5"),
            }))
            .await
    }))
    .await;
    assert!(
        refused["text"]
            .as_str()
            .unwrap()
            .contains("not a replica control"),
        "{refused}"
    );
    rig.quiet();

    let tools = rig.tools.clone();
    let read = tokio::spawn(async move {
        tools
            .read_view(Parameters(ViewArgs {
                session: session(),
                window: "main".into(),
            }))
            .await
    });
    rig.follow(json!({})).await;
    rig.feed(main_view(5, &["ui.main.pause"]));
    let observed = answer(read).await;
    let tools = rig.tools.clone();
    let task = tokio::spawn(async move {
        tools
            .invoke_control(Parameters(ControlArgs {
                session: session(),
                control: "ui.main.pause".into(),
                view_ref: observed["view_ref"].as_str().unwrap().to_owned(),
            }))
            .await
    });
    let invoke = rig.next().await;
    assert_eq!(invoke["body"]["type"], "invoke", "{invoke}");
    assert_eq!(invoke["body"]["session_id"], SESSION);
    assert_eq!(invoke["body"]["command"], "ui.main.pause");
    assert_eq!(
        invoke["body"]["view"],
        json!({"generation": MAIN_GENERATION, "version": 5})
    );
    assert!(invoke["body"].get("args").is_none(), "{invoke}");
    let exec = exec_of(&invoke);
    rig.feed(done(&exec));
    let answered = answer(task).await;
    assert_eq!(answered["exec_id"], exec.as_str(), "{answered}");
    assert_eq!(answered["state"]["state"], "done");
}

#[tokio::test]
async fn replica_clicks_require_a_reference_returned_for_the_session_and_window() {
    let mut rig = Rig::new();
    let tools = rig.tools.clone();
    let read = tokio::spawn(async move {
        tools
            .read_view(Parameters(ViewArgs {
                session: session(),
                window: "main".into(),
            }))
            .await
    });
    rig.follow(json!({})).await;
    rig.feed(main_view(4, &["ui.main.pause"]));
    let observed = answer(read).await;
    rig.feed(main_view(5, &["ui.main.pause"]));

    for (session, control, view_ref, message) in [
        (
            SESSION,
            "ui.main.pause",
            format!("{MAIN_GENERATION}:5"),
            "a snapshot the adapter received but never returned must be refused before queuing",
        ),
        (
            SESSION,
            "ui.hardware.done",
            observed["view_ref"].as_str().unwrap().to_owned(),
            "a reference from another window must be refused before queuing",
        ),
        (
            "18181818181818181818181818181818",
            "ui.main.pause",
            observed["view_ref"].as_str().unwrap().to_owned(),
            "a reference from another session must be refused before queuing",
        ),
    ] {
        let clicked = rig.tools.invoke_control(Parameters(ControlArgs {
            session: session.into(),
            control: control.into(),
            view_ref,
        }));
        let reason = tokio::time::timeout(Duration::from_millis(100), clicked).await;
        assert_eq!(
            reason.as_deref(),
            Ok("Not sent: read the view first and use its reference for this session and window"),
            "{message}"
        );
        rig.quiet();
    }
}

#[tokio::test]
async fn a_click_keeps_the_version_the_agent_read_after_the_caption_changes() {
    let mut rig = Rig::new();
    let tools = rig.tools.clone();
    let read = tokio::spawn(async move {
        tools
            .read_view(Parameters(ViewArgs {
                session: session(),
                window: "main".into(),
            }))
            .await
    });
    rig.follow(json!({})).await;
    rig.feed(main_view(4, &["ui.main.pause"]));
    let observed = answer(read).await;
    assert_eq!(observed["view"]["buttons"][0]["caption"], "Open");

    let mut updated = main_view(5, &["ui.main.pause"]);
    updated["view"]["buttons"][0]["caption"] = json!("Resume");
    rig.feed(updated);
    let args: ControlArgs = serde_json::from_value(json!({
        "session": SESSION, "control": "ui.main.pause", "view_ref": observed["view_ref"]
    }))
    .unwrap();
    let tools = rig.tools.clone();
    let task = tokio::spawn(async move { tools.invoke_control(Parameters(args)).await });
    let click = rig.next().await;
    assert_eq!(
        click["body"]["view"],
        json!({"generation": observed["generation"], "version": observed["version"]}),
        "a replica click must carry the reference the caller read"
    );
    let exec = exec_of(&click);
    rig.reconnect();
    rig.confirm_session(json!({}));
    assert_eq!(rig.take(), click, "retry must keep the original click");
    rig.feed(done(&exec));
    assert_eq!(answer(task).await["state"]["state"], "done");
}

#[tokio::test]
async fn read_actions_pages_from_a_log_index_and_acknowledges_catch_up() {
    let mut rig = Rig::new();
    let tools = rig.tools.clone();
    let task = tokio::spawn(async move {
        tools
            .read_actions(Parameters(ActionsArgs {
                session: session(),
                after_log_index: Some(1),
                max: None,
            }))
            .await
    });
    rig.follow(json!({"log_index": 3})).await;
    let entries: Vec<Value> = (1..=3)
        .map(|index| json!({"log_index": index, "row": row(ACTION, "os.version", "done", None)}))
        .collect();
    rig.feed(
        json!({"type": "catchup_page", "stream": "actions", "session_id": SESSION,
        "from": 1, "to": 3, "entries": entries}),
    );
    let ack = rig.next().await;
    assert_eq!(ack["body"]["type"], "catchup_ack", "{ack}");
    assert_eq!(ack["body"]["stream"], "actions");
    assert_eq!(ack["body"]["through"], 3);
    let read = answer(task).await;
    let indexes: Vec<_> = read["entries"]
        .as_array()
        .unwrap()
        .iter()
        .map(|entry| entry["log_index"].as_u64().unwrap())
        .collect();
    assert_eq!(indexes, [2, 3], "{read}");
    assert_eq!(read["head"], 3);
}

#[tokio::test]
async fn run_command_checks_the_catalog_then_reads_the_final_row() {
    let mut rig = Rig::new();
    let ask = |command: &str, args: &[&str]| {
        Parameters(CommandArgs {
            session: session(),
            command_id: command.into(),
            args: args.iter().map(|arg| arg.to_string()).collect(),
        })
    };
    for (command, args, why) in [
        ("toolkit.shell", &[][..], "outside the reviewed catalog"),
        ("toolkit.perf", &["--seconds", "301"][..], "refused"),
        ("disk.free", &["--all"][..], "refused"),
    ] {
        let tools = rig.tools.clone();
        let request = ask(command, args);
        let text = answer(tokio::spawn(
            async move { tools.run_command(request).await },
        ))
        .await;
        assert!(
            text["text"].as_str().unwrap().contains(why),
            "{command} {text}"
        );
    }
    rig.quiet();

    let tools = rig.tools.clone();
    let request = ask("toolkit.perf", &["--seconds", "5"]);
    let task = tokio::spawn(async move { tools.run_command(request).await });
    rig.follow(json!({})).await;
    let invoke = rig.next().await;
    assert_eq!(invoke["body"]["type"], "invoke", "{invoke}");
    assert_eq!(invoke["body"]["command"], "toolkit.perf");
    assert_eq!(invoke["body"]["args"], json!(["--seconds", "5"]));
    assert!(invoke["body"].get("view").is_none(), "{invoke}");
    let exec = exec_of(&invoke);
    rig.feed(
        json!({"type": "action", "session_id": SESSION, "entry": {"log_index": 1,
        "row": row(&exec, "toolkit.perf", "done", Some("cpu 3%"))}}),
    );
    rig.feed(done(&exec));
    let answered = answer(task).await;
    assert_eq!(answered["state"]["state"], "done", "{answered}");
    assert_eq!(answered["row"]["outcome"], "cpu 3%");
}

#[tokio::test]
async fn console_open_clicks_the_replica_button_and_waits_for_the_console() {
    let mut rig = Rig::new();
    let tools = rig.tools.clone();
    let task = tokio::spawn(async move {
        tools
            .console_open(Parameters(SessionArgs { session: session() }))
            .await
    });
    rig.follow(json!({})).await;
    rig.feed(main_view(2, &["ui.main.console_open"]));
    let invoke = rig.next().await;
    assert_eq!(
        invoke["body"]["command"], "ui.main.console_open",
        "{invoke}"
    );
    assert_eq!(
        invoke["body"]["view"],
        json!({"generation": MAIN_GENERATION, "version": 2})
    );
    let exec = exec_of(&invoke);
    rig.feed(done(&exec));
    rig.feed(json!({"type": "console_state", "session_id": SESSION, "console_id": CONSOLE_ID, "epoch": 1, "status": "open"}));
    let answered = answer(task).await;
    assert_eq!(answered["state"]["state"], "done", "{answered}");
    assert_eq!(answered["console"]["status"], "open");
    assert_eq!(answered["console"]["epoch"], 1);
}

#[tokio::test]
async fn console_open_does_not_authorize_an_unreturned_view_reference() {
    let mut rig = Rig::new();
    let tools = rig.tools.clone();
    let open = tokio::spawn(async move {
        tools
            .console_open(Parameters(SessionArgs { session: session() }))
            .await
    });
    rig.follow(json!({})).await;
    rig.feed(main_view(2, &["ui.main.console_open", "ui.main.pause"]));
    let invoke = rig.next().await;
    rig.feed(done(&exec_of(&invoke)));
    rig.feed(json!({"type": "console_state", "session_id": SESSION, "console_id": CONSOLE_ID, "epoch": 1, "status": "open"}));
    assert_eq!(answer(open).await["state"]["state"], "done");

    let tools = rig.tools.clone();
    let mut click = tokio::spawn(async move {
        tools
            .invoke_control(Parameters(ControlArgs {
                session: session(),
                control: "ui.main.pause".into(),
                view_ref: format!("{MAIN_GENERATION}:2"),
            }))
            .await
    });
    let result = tokio::select! {
        reply = &mut click => reply.unwrap(),
        invoke = rig.next() => {
            rig.feed(done(&exec_of(&invoke)));
            click.await.unwrap()
        }
    };
    assert!(
        result.contains(READ_VIEW_FIRST),
        "a view reference seen only by console_open must require read_view: {result}"
    );
}

#[tokio::test]
async fn console_send_line_types_the_line_at_the_epoch_seen() {
    let mut rig = Rig::new();
    let line = |text: String| {
        Parameters(LineArgs {
            session: session(),
            line: text,
        })
    };
    let tools = rig.tools.clone();
    let task = tokio::spawn(async move { tools.console_send_line(line("Get-Date".into())).await });
    rig.follow(json!({})).await;
    let closed = answer(task).await;
    assert!(
        closed["text"]
            .as_str()
            .unwrap()
            .contains("console is not open"),
        "{closed}"
    );
    rig.quiet();

    rig.feed(json!({"type": "console_state", "session_id": SESSION, "console_id": CONSOLE_ID, "epoch": 4, "status": "open"}));
    let tools = rig.tools.clone();
    let long = "x".repeat(16 * 1024);
    let refused = answer(tokio::spawn(async move {
        tools.console_send_line(line(long)).await
    }))
    .await;
    assert!(
        refused["text"].as_str().unwrap().contains("16384"),
        "{refused}"
    );
    rig.quiet();

    let tools = rig.tools.clone();
    let sent = answer(tokio::spawn(async move {
        tools.console_send_line(line("Get-Date".into())).await
    }))
    .await;
    let input = rig.next().await;
    assert_eq!(input["ch"], "console", "{input}");
    assert_eq!(input["body"]["type"], "console_input");
    assert_eq!(input["body"]["session_id"], SESSION);
    assert_eq!(input["body"]["epoch"], 4);
    assert_eq!(input["body"]["data"], "Get-Date\r");
    assert!(input["body"].get("exec_id").is_none(), "{input}");
    assert_eq!(sent["epoch"], 4, "{sent}");
    assert_eq!(sent["bytes"], 9);
}

#[tokio::test]
async fn console_interrupt_targets_the_running_line_in_its_epoch() {
    let mut rig = Rig::new();
    let tools = rig.tools.clone();
    let task = tokio::spawn(async move {
        tools
            .console_interrupt(Parameters(SessionArgs { session: session() }))
            .await
    });
    rig.follow(json!({})).await;
    let idle = answer(task).await;
    assert!(
        idle["text"]
            .as_str()
            .unwrap()
            .contains("no line is running"),
        "{idle}"
    );
    rig.quiet();

    rig.feed(
        json!({"type": "console_state", "session_id": SESSION, "console_id": CONSOLE_ID, "epoch": 2,
        "running_action_id": ACTION, "status": "open"}),
    );
    let tools = rig.tools.clone();
    let task = tokio::spawn(async move {
        tools
            .console_interrupt(Parameters(SessionArgs { session: session() }))
            .await
    });
    let signal = rig.next().await;
    assert_eq!(signal["body"]["type"], "console_signal", "{signal}");
    assert_eq!(signal["body"]["session_id"], SESSION);
    assert_eq!(signal["body"]["target_action_id"], ACTION);
    assert_eq!(signal["body"]["epoch"], 2);
    assert_eq!(signal["body"]["signal"], "interrupt");
    let exec = exec_of(&signal);
    rig.feed(done(&exec));
    let answered = answer(task).await;
    assert_eq!(answered["state"]["state"], "done", "{answered}");
}

#[tokio::test]
async fn console_read_returns_output_from_an_offset() {
    let mut rig = Rig::new();
    let tools = rig.tools.clone();
    let read = |from: u64| {
        Parameters(ConsoleReadArgs {
            session: session(),
            from_offset: Some(from),
            max_bytes: None,
        })
    };
    let task = tokio::spawn(async move {
        tools
            .console_read(Parameters(ConsoleReadArgs {
                session: session(),
                from_offset: None,
                max_bytes: Some(4),
            }))
            .await
    });
    rig.follow(json!({"console_offset": 6})).await;
    rig.feed(
        json!({"type": "catchup_page", "stream": "console", "session_id": SESSION,
        "from": 0, "to": 3, "data": "abc", "earlier_not_shown": 0}),
    );
    assert_eq!(rig.next().await["body"]["through"], 3);
    rig.feed(json!({"type": "console_output", "session_id": SESSION, "offset": 3, "data": "def"}));
    let first = answer(task).await;
    assert_eq!(first["from"], 0, "{first}");
    assert_eq!(first["text"], "abcd");
    assert_eq!(first["next_offset"], 4);
    let tools = rig.tools.clone();
    let rest = answer(tokio::spawn(
        async move { tools.console_read(read(4)).await },
    ))
    .await;
    assert_eq!(rest["text"], "ef", "{rest}");
    assert_eq!(rest["next_offset"], 6);
}

#[tokio::test]
async fn list_scripts_asks_the_relay_and_returns_its_reply() {
    let mut rig = Rig::new();
    let tools = rig.tools.clone();
    let task = tokio::spawn(async move { tools.list_scripts().await });
    let request = rig.next().await;
    assert_eq!(request["body"]["type"], "request", "{request}");
    assert_eq!(request["body"]["op"], "list_scripts");
    let id = request["body"]["request_id"].as_u64().unwrap();
    rig.feed(json!({"type": "reply", "request_id": id, "outcome": "ok",
        "value": [{"script": {"id": SCRIPT_ID, "name": "Flush DNS", "description": "", "body": "ipconfig /flushdns",
            "parameters": [], "created_ms": 1, "updated_ms": 1, "version": 3}, "text_bytes": 17, "encoded_bytes": 19}]}));
    let listed = answer(task).await;
    assert_eq!(listed[0]["script"]["name"], "Flush DNS", "{listed}");
    assert_eq!(listed[0]["script"]["version"], 3);
}

#[tokio::test]
async fn run_script_binds_the_session_machine_and_the_script_version() {
    let mut rig = Rig::new();
    let tools = rig.tools.clone();
    let task = tokio::spawn(async move {
        tools
            .run_script(Parameters(ScriptArgs {
                session: session(),
                script_id: SCRIPT_ID.into(),
                params: [("name".to_owned(), "x".to_owned())].into_iter().collect(),
            }))
            .await
    });
    rig.follow(json!({})).await;
    rig.console(7);
    let request = rig.next().await;
    assert_eq!(request["body"]["op"], "list_scripts", "{request}");
    let id = request["body"]["request_id"].as_u64().unwrap();
    rig.feed(json!({"type": "reply", "request_id": id, "outcome": "ok",
        "value": [{"script": fixture_script(), "text_bytes": 18, "encoded_bytes": 20}]}));
    let run = rig.next().await;
    assert_eq!(run["ch"], "console", "{run}");
    assert_eq!(run["body"]["type"], "script_run");
    assert_eq!(run["body"]["session_id"], SESSION);
    assert_eq!(run["body"]["machine"], MACHINE);
    assert_eq!(run["body"]["script_id"], SCRIPT_ID);
    assert_eq!(run["body"]["version"], 3);
    assert_eq!(run["body"]["params"], json!({"name": "x"}));
    let exec = exec_of(&run);
    rig.feed(done(&exec));
    let answered = answer(task).await;
    assert_eq!(answered["state"]["state"], "done", "{answered}");
}

#[test]
fn a_script_waits_for_fresh_console_state_after_reconnect() {
    let mut rig = Rig::new();
    let exec = rig.submit_script(7);
    assert_eq!(rig.take()["body"]["type"], "subscribe");
    let first = rig.take();
    assert_eq!(exec_of(&first), exec.to_hex());
    rig.reconnect();
    assert!(
        rig.outbound_at(Instant::now()).is_none(),
        "a replacement socket must wait for fresh target state before replaying a script"
    );
    rig.confirm_session(json!({}));
    assert!(
        rig.outbound_at(Instant::now()).is_none(),
        "a replacement socket must wait for fresh target state before replaying a script"
    );
    rig.console(8);
    assert!(
        rig.outbound_at(Instant::now()).is_none(),
        "a script must not be replayed to a different console epoch"
    );
    rig.assert_expired(exec, "delivery unconfirmed: script target console changed");
}

#[test]
fn a_script_replay_expires_at_its_original_deadline() {
    let mut rig = Rig::new();
    let before_issue = Instant::now();
    let exec = rig.submit_script(7);
    let deadline = rig.relay.with(|mirror| mirror.delivery_deadline()).unwrap();
    let window = Duration::from_secs(60);
    assert!((before_issue + window..=Instant::now() + window).contains(&deadline));
    assert_eq!(rig.take()["body"]["type"], "subscribe");
    assert_eq!(exec_of(&rig.take()), exec.to_hex());
    rig.reconnect();
    rig.confirm_session(json!({}));
    rig.console(7);
    assert!(
        rig.outbound_at(deadline).is_none(),
        "a script must not be replayed at its original delivery deadline"
    );
    rig.assert_expired(exec, "delivery unconfirmed: delivery deadline elapsed");
}

#[test]
fn a_script_checks_the_console_on_its_first_send_too() {
    let mut rig = Rig::new();
    let exec = rig.submit_script(7);
    assert_eq!(rig.take()["body"]["type"], "subscribe");
    rig.console(8);
    assert!(
        rig.outbound_at(Instant::now()).is_none(),
        "a queued script must not make its first send after its console changes"
    );
    rig.assert_expired(exec, "delivery unconfirmed: script target console changed");
}

#[test]
fn a_script_is_not_sent_to_a_replaced_console_at_the_same_epoch() {
    let mut rig = Rig::new();
    let exec = rig.submit_script(7);
    assert_eq!(rig.take()["body"]["type"], "subscribe");
    rig.feed(json!({"type": "console_state", "session_id": SESSION,
        "console_id": "0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c", "epoch": 7, "status": "open"}));
    assert!(
        rig.outbound_at(Instant::now()).is_none(),
        "a script must not reach a console started after the one it named"
    );
    rig.assert_expired(exec, "delivery unconfirmed: script target console changed");
}

#[test]
fn a_script_run_names_the_console_it_read_and_expires_within_a_minute() {
    let mut rig = Rig::new();
    rig.submit_script(7);
    assert_eq!(rig.take()["body"]["type"], "subscribe");
    let frame = rig.outbound_at(Instant::now()).unwrap();
    let body = &frame["body"];
    assert_eq!(body["console"], json!({"id": CONSOLE_ID, "epoch": 7}));
    let left = body["expires_ms"].as_u64().unwrap() - crate::action_journal::now_ms();
    assert!(
        left <= support_wire::limits::SCRIPT_RUN_VALID_MS && left > 50_000,
        "{left}"
    );
}

#[test]
fn a_script_that_expires_during_admission_is_never_sent() {
    let mut rig = Rig::new();
    let exec = rig.submit_script(7);
    let deadline = rig.relay.with(|mirror| mirror.delivery_deadline()).unwrap();
    assert_eq!(rig.take()["body"]["type"], "subscribe");
    let now = std::cell::Cell::new(deadline - Duration::from_millis(1));
    assert!(
        rig.outbound(|| now.replace(deadline)).is_none(),
        "a script must still be within its delivery deadline when the socket takes it"
    );
    rig.assert_expired(exec, "delivery unconfirmed: delivery deadline elapsed");
}

#[test]
fn an_oversized_script_frame_is_refused_before_it_can_be_retried() {
    let mut rig = Rig::new();
    let session = SessionId::parse(SESSION).unwrap();
    rig.relay.follow(session);
    rig.confirm_session(json!({}));
    rig.console(7);
    assert_eq!(rig.take()["body"]["type"], "subscribe");
    let params = BTreeMap::from([(
        "name".into(),
        "x".repeat(support_wire::limits::SCRIPT_RUN_MAX + 1),
    )]);
    let refusal = rig.relay.submit(|mirror| {
        let target = mirror.script_target(session)?;
        mirror.script_run(target, &fixture_script(), &params)
    });
    assert!(
        refusal
            .unwrap_err()
            .starts_with("frame refused before sending"),
        "an oversized script frame must be rejected before it enters the queue"
    );
    rig.quiet();
}

#[test]
fn a_script_replays_unchanged_to_its_original_console_before_the_deadline() {
    let mut rig = Rig::new();
    rig.submit_script(7);
    let deadline = rig.relay.with(|mirror| mirror.delivery_deadline()).unwrap();
    assert_eq!(rig.take()["body"]["type"], "subscribe");
    let first = rig.take();
    rig.reconnect();
    rig.confirm_session(json!({}));
    rig.console(7);
    assert_eq!(
        rig.outbound_at(deadline - Duration::from_millis(1)),
        Some(first),
        "a script replay must preserve the original frame and execution ID"
    );
    rig.quiet();
}

#[test]
fn an_interrupt_never_crosses_to_a_replacement_socket() {
    let mut rig = Rig::new();
    let session = SessionId::parse(SESSION).unwrap();
    rig.relay.follow(session);
    rig.confirm_session(json!({}));
    let console = json!({"type": "console_state", "session_id": SESSION, "console_id": CONSOLE_ID, "epoch": 7,
        "status": "open", "running_action_id": ACTION});
    rig.feed(console.clone());
    let exec = rig
        .relay
        .submit(|mirror| mirror.interrupt(session))
        .unwrap();
    assert_eq!(rig.take()["body"]["type"], "subscribe");
    assert_eq!(exec_of(&rig.take()), exec.to_hex());
    rig.reconnect();
    rig.confirm_session(json!({}));
    rig.feed(console);
    assert!(
        rig.outbound_at(Instant::now()).is_none(),
        "an interrupt must never be retried"
    );
    rig.assert_expired(exec, "delivery unconfirmed: the command's link closed");
}

#[test]
fn only_the_newest_keep_awake_setting_is_retried() {
    let mut rig = Rig::new();
    let session = SessionId::parse(SESSION).unwrap();
    rig.relay.follow(session);
    rig.confirm_session(json!({}));
    assert_eq!(rig.take()["body"]["type"], "subscribe");
    let older = rig
        .relay
        .submit(|mirror| mirror.keep_awake(session, true))
        .unwrap();
    assert_eq!(exec_of(&rig.take()), older.to_hex());
    let latest = rig
        .relay
        .submit(|mirror| mirror.keep_awake(session, false))
        .unwrap();
    let setting = rig.take();
    assert_eq!(exec_of(&setting), latest.to_hex());
    rig.reconnect();
    rig.confirm_session(json!({}));
    assert_eq!(
        rig.take(),
        setting,
        "only the newest keep-awake setting may be retried"
    );
    rig.quiet();
}

#[tokio::test]
async fn set_keep_awake_sends_each_setting_under_a_fresh_exec_id() {
    let mut rig = Rig::new();
    let mut execs = Vec::new();
    for on in [true, false] {
        let tools = rig.tools.clone();
        let task = tokio::spawn(async move {
            tools
                .set_keep_awake(Parameters(KeepAwakeArgs {
                    session: session(),
                    on,
                }))
                .await
        });
        if on {
            rig.follow(json!({})).await;
        }
        let sent = rig.next().await;
        assert_eq!(sent["body"]["type"], "keep_awake", "{sent}");
        assert_eq!(sent["body"]["session_id"], SESSION);
        assert_eq!(sent["body"]["on"], on);
        let exec = exec_of(&sent);
        rig.feed(done(&exec));
        assert_eq!(answer(task).await["state"]["state"], "done");
        execs.push(exec);
    }
    assert_ne!(execs[0], execs[1]);
}

#[tokio::test]
async fn a_session_id_that_is_not_one_is_refused_before_anything_is_sent() {
    let mut rig = Rig::new();
    let tools = rig.tools.clone();
    let text = answer(tokio::spawn(async move {
        tools
            .set_keep_awake(Parameters(KeepAwakeArgs {
                session: "zz".into(),
                on: true,
            }))
            .await
    }))
    .await;
    assert!(
        text["text"].as_str().unwrap().contains("not a session id"),
        "{text}"
    );
    rig.quiet();
}

#[tokio::test]
async fn a_resend_after_a_new_link_keeps_each_exec_id_and_drops_the_answered() {
    let mut rig = Rig::new();
    let mut sent = Vec::new();
    for command in ["os.version", "memory.total"] {
        let tools = rig.tools.clone();
        let request = Parameters(CommandArgs {
            session: session(),
            command_id: command.into(),
            args: Vec::new(),
        });
        tokio::spawn(async move { tools.run_command(request).await });
        if command == "os.version" {
            rig.follow(json!({})).await;
        }
        sent.push(rig.next().await);
    }
    let (first, second) = (exec_of(&sent[0]), exec_of(&sent[1]));
    assert_ne!(first, second, "each command has its own exec_id");
    rig.feed(done(&first));
    rig.feed(
        json!({"type": "action", "session_id": SESSION, "entry": {"log_index": 4,
        "row": row(&first, "os.version", "done", Some("Windows 11"))}}),
    );

    let subscribe = rig.reconnect();
    assert_eq!(subscribe["body"]["cursors"]["log_index"], 4);
    rig.quiet();
    rig.confirm_session(json!({"log_index": 4}));
    assert_eq!(
        rig.take(),
        sent[1],
        "the resend is the same frame, exec_id included"
    );
    rig.quiet();
}

#[tokio::test]
async fn pings_are_answered_and_retained_replies_acknowledged() {
    let mut rig = Rig::new();
    rig.feed(json!({"type": "operator_ping", "at_ms": 42}));
    let pong = rig.take();
    assert_eq!(pong["body"]["type"], "operator_pong", "{pong}");
    assert_eq!(pong["body"]["at_ms"], 42);
    let reply = json!({"v": [support_wire::envelope::WIRE_VERSION.major, 0], "ch": "control", "body": {"type": "exec_state", "session_id": SESSION,
        "answers": [{"exec_id": ACTION, "state": "refused", "reason": "expired"}], "reply_id": ACTION}});
    rig.relay.receive(&reply.to_string()).unwrap();
    let ack = rig.take();
    assert_eq!(ack["ch"], "control", "{ack}");
    assert_eq!(
        ack["body"],
        json!({"type": "reply_ack", "session_id": SESSION, "reply_id": ACTION})
    );
}

#[test]
fn catalog_lists_every_toolkit_tool_with_its_usage() {
    let text = catalog_text();
    for tool in crate::tools::TOOLS {
        let id = format!("toolkit.{}", tool.name);
        assert!(in_catalog(&id), "{id}");
        assert!(text.contains(&format!("{id}: ")), "{id}");
        assert!(text.contains(tool.usage), "{id} usage");
    }
    assert!(text.contains("toolkit.perf: ") && text.contains("--seconds value plus 5 s"));
    assert!(in_catalog("os.version"));
    assert!(!in_catalog("toolkit.shell"));
    assert!(!in_catalog("toolkit."));
    assert!(!in_catalog("hardware.inventory"));
}
