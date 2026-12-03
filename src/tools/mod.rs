//! The toolkit: read-only tools for a technician and an AI model to use while fixing a PC, so a
//! repair does not depend on what the PC happens to have installed. Each tool takes
//! command-line style arguments and returns plain text for people and, with `--json`, the
//! same readings as JSON for the AI model; `toolkit` runs them from a console.
pub use support_wire::args::Args;
pub use support_wire::catalog::ToolSpec;

pub mod battery;
pub mod cleanup;
pub mod cpu_memory;
pub mod crash_dumps;
pub mod crashes;
pub mod drivers;
pub mod drives;
pub mod events;
pub mod hash;
pub mod network;
pub mod perf;
pub mod space;
pub mod space_map;
pub mod startup;
pub mod timeline;
pub mod updates;

/// A tool: its catalog entry (name, summary, usage) and the function that runs it.
pub struct Tool {
    pub spec: &'static ToolSpec,
    pub run: fn(&Args) -> Result<Output, String>,
}

impl std::ops::Deref for Tool {
    type Target = ToolSpec;

    fn deref(&self) -> &ToolSpec {
        self.spec
    }
}

/// One tool's result: text for people and the same readings as JSON for the AI model.
#[derive(Clone, Debug, PartialEq)]
pub struct Output {
    pub text: String,
    /// `Value::Null` until the tool has a JSON form.
    pub data: serde_json::Value,
}

impl Output {
    pub fn text(text: String) -> Self {
        Self {
            text,
            data: serde_json::Value::Null,
        }
    }
}

/// In the order they were built, after the event engine they build on.
pub const TOOLS: &[Tool] = &[
    events::TOOL,
    timeline::TOOL,
    crashes::TOOL,
    drives::TOOL,
    drives::usb_port::TOOL,
    startup::TOOL,
    network::TOOL,
    perf::TOOL,
    battery::TOOL,
    space::TOOL,
    hash::TOOL,
    drivers::TOOL,
    updates::TOOL,
];

pub fn find(name: &str) -> Option<&'static Tool> {
    TOOLS.iter().find(|tool| tool.name == name)
}

/// Runs a tool by name. `--help` prints its usage; `--json`, accepted by every tool,
/// prints the readings as JSON instead of text.
pub fn run(name: &str, args: &[String]) -> Result<String, String> {
    let tool = find(name).ok_or_else(|| format!("no tool named {name}\n{}", list()))?;
    if args.iter().any(|arg| arg == "--help" || arg == "-h") {
        return Ok(tool.usage.into());
    }
    let json = args.iter().any(|arg| arg == "--json");
    let rest: Vec<String> = args
        .iter()
        .filter(|arg| *arg != "--json")
        .cloned()
        .collect();
    let output = (tool.run)(&Args::parse(&rest, tool.usage)?)?;
    if !json {
        return Ok(output.text);
    }
    if output.data.is_null() {
        return Err(format!("{name} has no JSON output yet"));
    }
    serde_json::to_string_pretty(&output.data).map_err(|error| error.to_string())
}

pub fn list() -> String {
    let mut text = String::from("Tools:\n");
    for tool in TOOLS {
        text.push_str(&format!("  {:<10} {}\n", tool.name, tool.summary));
    }
    text.push_str("Run `toolkit <tool> --help` for a tool's options; `--json` gives JSON.");
    text
}

#[cfg(test)]
mod tests {
    use super::*;
    use support_wire::catalog::CATALOG;

    /// The parity test: every tool here has exactly one catalog entry with its name and
    /// usage, and every catalog entry is a tool here, so the relay checks what the app runs.
    #[test]
    fn every_tool_has_one_catalog_entry_and_every_entry_a_tool() {
        assert_eq!(
            find("usb-port").unwrap().spec,
            &support_wire::catalog::USB_PORT
        );
        for tool in TOOLS {
            let entries: Vec<&ToolSpec> = CATALOG.iter().filter(|e| e.name == tool.name).collect();
            assert_eq!(entries.len(), 1, "{} in the catalog", tool.name);
            assert_eq!(entries[0].usage, tool.usage, "{} usage", tool.name);
            assert_eq!(entries[0].summary, tool.summary, "{} summary", tool.name);
        }
        for entry in CATALOG {
            let tools = TOOLS.iter().filter(|t| t.name == entry.name).count();
            assert_eq!(tools, 1, "{} among the tools", entry.name);
        }
        let order: Vec<&str> = TOOLS.iter().map(|t| t.name).collect();
        let listed: Vec<&str> = CATALOG.iter().map(|e| e.name).collect();
        assert_eq!(order, listed);
    }
}
