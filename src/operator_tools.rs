//! The agent adapter's tools. `operator_mcp` serves them over stdio; each one is a client of the
//! relay's `/operator/ws` that says actor `agent` in its hello and sends the messages the
//! technician's dashboard sends, a fresh exec_id on every command that changes something.
mod access;
mod link;
mod mirror;
#[cfg(test)]
mod tests;

use std::collections::BTreeMap;
use std::time::Duration;

use rmcp::{handler::server::wrapper::Parameters, schemars, tool, tool_router};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use support_wire::{
    console::ConsoleStatus,
    exec::ExecState,
    ids::{ExecId, ScriptId, SessionId, ViewGeneration},
    request::{ReplyOutcome, RequestOp, Script},
    view::ViewRef,
};

pub use access::{AccessClient, Credential, TokenSource};
pub use link::{Config, Relay};
pub use mirror::{ConsoleRead, Mirror, Window};

use crate::protocol::{
    check_arguments, toolkit_commands, toolkit_deadline_text, toolkit_seconds, toolkit_tool,
};

/// The fixed diagnostics the relay accepts; `toolkit.<name>` commands follow them.
const FIXED: &[&str] = support_wire::catalog::FIXED_COMMANDS;
/// The replica button that opens the administrator console, as the dashboard clicks it.
const CONSOLE_OPEN_CONTROL: &str = "ui.main.console_open";
const READ_VIEW_FIRST: &str =
    "read the view first and use its reference for this session and window";
/// How long the relay has to answer a subscribe, a request or the first state.
const RELAY_ANSWER: Duration = Duration::from_secs(10);
/// How long a view, or a session's catch-up, may take to arrive after a subscribe.
const CATCH_UP: Duration = Duration::from_secs(10);
/// A click, a setting or a signal: the app answers within its 10 s click window.
const QUICK_COMMAND: Duration = Duration::from_secs(20);
/// Elevation and the console helper can take a while on a loaded machine.
const CONSOLE_UP: Duration = Duration::from_secs(60);
/// A script run gets the 60 s resend window and the toolkit margin.
const SCRIPT_RUN: Duration = Duration::from_secs(75);
/// A final answer can arrive just before the action row that carries the outcome.
const ROW_AFTER_ANSWER: Duration = Duration::from_secs(3);
const ACTIONS_DEFAULT: usize = 50;
const ACTIONS_MAX: usize = 200;
const OUTPUT_DEFAULT: usize = 16 * 1024;
const OUTPUT_MAX: usize = 64 * 1024;

fn in_catalog(command_id: &str) -> bool {
    FIXED.contains(&command_id) || toolkit_tool(command_id).is_some()
}

/// The catalog as the operator reads it: each command, and each tool's usage.
pub fn catalog_text() -> String {
    let mut text = String::from("Fixed diagnostics (no arguments, deadline 15 s):\n");
    for id in FIXED {
        text.push_str(&format!("  {id}\n"));
    }
    text.push_str(
        "Toolkit tools (read-only; arguments are plain tokens checked against the usage; \
         the result is JSON when the tool has it, else text, capped and redacted; \
         each has its own deadline from the tool's time bound):\n",
    );
    for id in toolkit_commands() {
        if let Some(tool) = toolkit_tool(id) {
            let deadline =
                toolkit_deadline_text(tool.name).unwrap_or_else(|| "deadline 15 s".into());
            text.push_str(&format!(
                "\n{id}: {} ({deadline})\n{}\n",
                tool.summary, tool.usage
            ));
        }
    }
    text
}

fn session_id(text: &str) -> Result<SessionId, String> {
    SessionId::parse(text).ok_or_else(|| format!("{text} is not a session id (32 hex digits)"))
}

fn pretty(value: &impl Serialize) -> String {
    serde_json::to_string_pretty(value).unwrap_or_else(|e| format!("unprintable answer: {e}"))
}

/// A tool's text: its JSON answer, or the sentence saying why there is none.
fn text(outcome: Result<String, String>) -> String {
    outcome.unwrap_or_else(|refusal| refusal)
}

#[derive(Debug, Deserialize, schemars::JsonSchema)]
pub(crate) struct SessionArgs {
    /// The session id, 32 hex digits, from list_sessions.
    session: String,
}

#[derive(Debug, Deserialize, schemars::JsonSchema)]
pub(crate) struct ViewArgs {
    session: String,
    /// `main` or `hardware`.
    window: String,
}

#[derive(Debug, Deserialize, schemars::JsonSchema)]
pub(crate) struct ControlArgs {
    session: String,
    /// A button's action from the view, such as `ui.main.pause`.
    control: String,
    /// The view_ref from read_view, in generation-hex:version form.
    view_ref: String,
}

fn parse_view_ref(text: &str) -> Option<ViewRef> {
    let (generation, version) = text.split_once(':')?;
    Some(ViewRef {
        generation: ViewGeneration::parse(generation)?,
        version: version.parse().ok()?,
    })
}

#[derive(Debug, Deserialize, schemars::JsonSchema)]
pub(crate) struct ActionsArgs {
    session: String,
    /// Entries after this log index; 0 or absent reads from the start.
    #[serde(default)]
    after_log_index: Option<u64>,
    /// At most this many entries, 50 by default and 200 at most.
    #[serde(default)]
    max: Option<usize>,
}

#[derive(Debug, Deserialize, schemars::JsonSchema)]
pub(crate) struct CommandArgs {
    session: String,
    /// A fixed diagnostic or `toolkit.<name>` from command_catalog.
    command_id: String,
    /// Typed arguments for a `toolkit.<name>` command, as on its usage line.
    #[serde(default)]
    args: Vec<String>,
}

#[derive(Debug, Deserialize, schemars::JsonSchema)]
pub(crate) struct LineArgs {
    session: String,
    /// One line of PowerShell; Enter is added.
    line: String,
}

#[derive(Debug, Deserialize, schemars::JsonSchema)]
pub(crate) struct ConsoleReadArgs {
    session: String,
    /// The byte offset to read from; absent reads from the oldest output held.
    #[serde(default)]
    from_offset: Option<u64>,
    /// At most this many bytes, 16 KiB by default and 64 KiB at most.
    #[serde(default)]
    max_bytes: Option<usize>,
}

#[derive(Debug, Deserialize, schemars::JsonSchema)]
pub(crate) struct ScriptArgs {
    session: String,
    /// The script's id, from list_scripts.
    script_id: String,
    /// Parameter values by name.
    #[serde(default)]
    params: BTreeMap<String, String>,
}

#[derive(Debug, Deserialize, schemars::JsonSchema)]
pub(crate) struct KeepAwakeArgs {
    session: String,
    on: bool,
}

/// The phase 1 tools on one relay link.
#[derive(Clone)]
pub struct AgentTools {
    relay: Relay,
}

impl AgentTools {
    pub fn new(relay: Relay) -> AgentTools {
        AgentTools { relay }
    }

    fn unreachable(&self, what: &str) -> String {
        match self.relay.down() {
            Some(why) => format!("{what}: {why}"),
            None => format!("{what}: the relay did not answer in time"),
        }
    }

    /// Follows the session on this link: the first tool on it subscribes, and every tool waits
    /// until the relay has answered.
    async fn follow(&self, session: SessionId) -> Result<(), String> {
        self.relay.follow(session);
        self.relay
            .wait(RELAY_ANSWER, |mirror| mirror.ready(session).then_some(()))
            .await
            .ok_or_else(|| self.unreachable("Session not followed"))
    }

    async fn caught_up(&self, session: SessionId) {
        self.relay
            .wait(CATCH_UP, |mirror| mirror.caught_up(session).then_some(()))
            .await;
    }

    async fn request(&self, op: RequestOp) -> Result<Value, String> {
        let id = self
            .relay
            .request(op)
            .map_err(|why| format!("Request not sent: {why}"))?;
        let reply = self
            .relay
            .wait(RELAY_ANSWER, |mirror| mirror.take_reply(id))
            .await;
        match reply {
            Some(ReplyOutcome::Ok { value }) => Ok(value.as_value().clone()),
            Some(ReplyOutcome::Refused { reason }) => Err(format!("Refused: {reason}")),
            None => Err(self.unreachable("No reply")),
        }
    }

    /// Waits for a queued command's final answer and the row it made.
    async fn issue(
        &self,
        session: SessionId,
        built: Result<ExecId, String>,
        limit: Duration,
    ) -> Result<String, String> {
        let exec = built.map_err(|why| format!("Not sent: {why}"))?;
        let state = self.relay.wait_for_execution(exec, limit).await;
        if state.is_some() {
            self.relay
                .wait(ROW_AFTER_ANSWER, |mirror| {
                    mirror
                        .row(session, exec)
                        .filter(|row| row.state.is_final())
                        .map(|_| ())
                })
                .await;
        }
        let (state, row) = self.relay.with(|mirror| {
            (
                mirror.answer(exec).cloned().or(state),
                mirror.row(session, exec).cloned(),
            )
        });
        let mut answer = json!({"exec_id": exec.to_hex(), "state": state, "row": row});
        if !state.as_ref().is_some_and(ExecState::is_final) {
            answer["note"] = json!(match self.relay.down() {
                Some(why) => format!(
                    "no final answer yet; the link is down ({why}); check the action stream after it reconnects"
                ),
                None => "no final answer yet; read the action stream for its row".into(),
            });
        }
        Ok(pretty(&answer))
    }

    async fn click(
        &self,
        session: SessionId,
        control: &str,
        reference: ViewRef,
    ) -> Result<String, String> {
        let built = self
            .relay
            .submit(|mirror| mirror.invoke(session, control, &[], Some(reference)));
        self.issue(session, built, QUICK_COMMAND).await
    }

    async fn script(&self, script_id: ScriptId) -> Result<Script, String> {
        let listed = self.request(RequestOp::ListScripts {}).await?;
        listed
            .as_array()
            .into_iter()
            .flatten()
            .filter_map(|entry| serde_json::from_value::<Script>(entry["script"].clone()).ok())
            .find(|script| script.id == script_id)
            .ok_or_else(|| format!("No saved script has the id {script_id}"))
    }

    async fn open_console(&self, session: SessionId) -> Result<String, String> {
        self.follow(session).await?;
        let reference = self
            .relay
            .wait(CATCH_UP, |mirror| {
                mirror
                    .observe_view(session, Window::Main)
                    .filter(|(snapshot, _)| snapshot.view.enabled(CONSOLE_OPEN_CONTROL))
                    .map(|(_, reference)| reference)
            })
            .await
            .ok_or("No view shows an enabled console button for this session.")?;
        let built = self
            .relay
            .submit(|mirror| mirror.open_console(session, reference));
        let clicked = self.issue(session, built, QUICK_COMMAND).await?;
        let mut opened: Value = serde_json::from_str(&clicked).map_err(|e| e.to_string())?;
        if opened["state"]["state"] == "done" {
            self.relay
                .wait(CONSOLE_UP, |mirror| {
                    mirror
                        .console(session)
                        .filter(|console| console.status == ConsoleStatus::Open)
                        .map(|_| ())
                })
                .await;
            opened["console"] = json!(self.relay.with(|m| m.console(session).cloned()));
        }
        Ok(pretty(&opened))
    }
}

#[tool_router(server_handler)]
impl AgentTools {
    #[tool(
        description = "List the support sessions the relay holds and the connection list, each session with its lifecycle state"
    )]
    async fn list_sessions(&self) -> String {
        let listed = self
            .relay
            .wait(RELAY_ANSWER, |mirror| {
                mirror.state().map(|state| {
                    json!({"sessions": mirror.sessions(), "connections": state.connections})
                })
            })
            .await;
        listed.map_or_else(
            || self.unreachable("No session list"),
            |value| pretty(&value),
        )
    }

    #[tool(
        description = "Read a session's replicated window, main or hardware, with its view_ref for clicking controls"
    )]
    async fn read_view(&self, Parameters(args): Parameters<ViewArgs>) -> String {
        text(
            async {
                let session = session_id(&args.session)?;
                let window = Window::parse(&args.window)
                    .ok_or_else(|| format!("{} is not a window: main or hardware", args.window))?;
                self.follow(session).await?;
                self.relay
                    .wait(CATCH_UP, |mirror| {
                        let (snapshot, reference) = mirror.observe_view(session, window)?;
                        let mut answer = json!(snapshot);
                        answer["view_ref"] =
                            json!(format!("{}:{}", reference.generation, reference.version));
                        let answer = pretty(&answer);
                        mirror.record_view_read(session, window, reference);
                        Some(answer)
                    })
                    .await
                    .ok_or_else(|| {
                        format!(
                            "No {} view has been published for this session.",
                            window.name()
                        )
                    })
            }
            .await,
        )
    }

    #[tool(
        description = "Click a replica control using the view_ref returned by read_view for that session and window"
    )]
    async fn invoke_control(&self, Parameters(args): Parameters<ControlArgs>) -> String {
        text(
            async {
                let session = session_id(&args.session)?;
                if !args.control.starts_with("ui.") {
                    return Err(format!(
                        "{} is not a replica control (ui.<window>.<action>); catalogued commands go through run_command",
                        args.control
                    ));
                }
                let reference = parse_view_ref(&args.view_ref)
                    .ok_or_else(|| format!("Not sent: {READ_VIEW_FIRST}"))?;
                self.click(session, &args.control, reference).await
            }
            .await,
        )
    }

    #[tool(
        description = "Read a session's action stream after a log index: what the app, the friend, the technician and the agent did, with each state and outcome"
    )]
    async fn read_actions(&self, Parameters(args): Parameters<ActionsArgs>) -> String {
        text(
            async {
                let session = session_id(&args.session)?;
                self.follow(session).await?;
                self.caught_up(session).await;
                let max = args.max.unwrap_or(ACTIONS_DEFAULT).clamp(1, ACTIONS_MAX);
                let after = args.after_log_index.unwrap_or(0);
                let (entries, head) = self
                    .relay
                    .with(|mirror| mirror.actions(session, after, max));
                Ok(pretty(&json!({"entries": entries, "head": head})))
            }
            .await,
        )
    }

    #[tool(
        description = "List the cataloged read-only commands: the fixed diagnostics and one toolkit.<name> per toolkit tool, with each tool's usage"
    )]
    async fn command_catalog(&self) -> String {
        catalog_text()
    }

    #[tool(
        description = "Run one cataloged read-only command on a session and wait for its result; toolkit.<name> commands take typed arguments from the tool's usage"
    )]
    async fn run_command(&self, Parameters(args): Parameters<CommandArgs>) -> String {
        text(
            async {
                let session = session_id(&args.session)?;
                if !in_catalog(&args.command_id) {
                    return Err(format!(
                        "Command refused: {} is outside the reviewed catalog.",
                        args.command_id
                    ));
                }
                check_arguments(&args.command_id, &args.args)
                    .map_err(|reason| format!("Command refused: {reason}"))?;
                self.follow(session).await?;
                let seconds = toolkit_seconds(&args.command_id, &args.args).unwrap_or(15);
                let built = self
                    .relay
                    .submit(|mirror| mirror.invoke(session, &args.command_id, &args.args, None));
                let limit = Duration::from_secs(seconds) + QUICK_COMMAND;
                self.issue(session, built, limit).await
            }
            .await,
        )
    }

    #[tool(
        description = "Open the administrator console on a session with the replica's console button, and wait until it is open"
    )]
    async fn console_open(&self, Parameters(args): Parameters<SessionArgs>) -> String {
        text(
            async {
                let session = session_id(&args.session)?;
                self.open_console(session).await
            }
            .await,
        )
    }

    #[tool(
        description = "Type one line into a session's open console, with Enter; console_read shows what it printed and read_actions its row"
    )]
    async fn console_send_line(&self, Parameters(args): Parameters<LineArgs>) -> String {
        text(
            async {
                let session = session_id(&args.session)?;
                self.follow(session).await?;
                let epoch = self
                    .relay
                    .console_line(session, &args.line)
                    .map_err(|why| format!("Line not sent: {why}"))?;
                Ok(pretty(
                    &json!({"epoch": epoch, "bytes": args.line.len() + 1}),
                ))
            }
            .await,
        )
    }

    #[tool(
        description = "Interrupt the line running in a session's console (Ctrl+C); input typed before it is not sent"
    )]
    async fn console_interrupt(&self, Parameters(args): Parameters<SessionArgs>) -> String {
        text(
            async {
                let session = session_id(&args.session)?;
                self.follow(session).await?;
                let built = self
                    .relay
                    .submit(|mirror| mirror.interrupt(session))
                    .map_err(|why| format!("Interrupt not sent: {why}."))?;
                self.issue(session, Ok(built), QUICK_COMMAND).await
            }
            .await,
        )
    }

    #[tool(
        description = "Read a session's console output from a byte offset; next_offset is where the following read starts"
    )]
    async fn console_read(&self, Parameters(args): Parameters<ConsoleReadArgs>) -> String {
        text(
            async {
                let session = session_id(&args.session)?;
                self.follow(session).await?;
                self.caught_up(session).await;
                let max = args
                    .max_bytes
                    .unwrap_or(OUTPUT_DEFAULT)
                    .clamp(1, OUTPUT_MAX);
                let read = self
                    .relay
                    .with(|mirror| mirror.output(session, args.from_offset, max));
                Ok(pretty(&read))
            }
            .await,
        )
    }

    #[tool(description = "List the saved scripts, each with its parameters and version")]
    async fn list_scripts(&self) -> String {
        text(
            self.request(RequestOp::ListScripts {})
                .await
                .map(|listed| pretty(&listed)),
        )
    }

    #[tool(
        description = "Run a saved script on a named session, bound to that session's machine and the script's current version, and wait for its result"
    )]
    async fn run_script(&self, Parameters(args): Parameters<ScriptArgs>) -> String {
        text(
            async {
                let session = session_id(&args.session)?;
                let script_id = ScriptId::parse(&args.script_id)
                    .ok_or_else(|| format!("{} is not a script id", args.script_id))?;
                self.follow(session).await?;
                let target = self
                    .relay
                    .wait(CATCH_UP, |mirror| {
                        mirror
                            .console(session)
                            .map(|_| mirror.script_target(session))
                    })
                    .await
                    .ok_or("No console state has been published for this session.")??;
                let script = self.script(script_id).await?;
                let built = self
                    .relay
                    .submit(|mirror| mirror.script_run(target, &script, &args.params));
                self.issue(session, built, SCRIPT_RUN).await
            }
            .await,
        )
    }

    #[tool(description = "Turn keep awake on or off for a session's PC")]
    async fn set_keep_awake(&self, Parameters(args): Parameters<KeepAwakeArgs>) -> String {
        text(
            async {
                let session = session_id(&args.session)?;
                self.follow(session).await?;
                let built = self
                    .relay
                    .submit(|mirror| mirror.keep_awake(session, args.on));
                self.issue(session, built, QUICK_COMMAND).await
            }
            .await,
        )
    }
}
