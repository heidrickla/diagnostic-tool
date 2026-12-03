//! The command catalog: every toolkit tool's name, summary and usage, the fixed diagnostics,
//! the remote argument rule and each command's deadline. The app, the relay and the agent
//! read the same table, so a command one of them accepts is a command the others accept.
use std::sync::OnceLock;

use crate::args::{numeric_flags, Args};

/// One toolkit tool as the catalog states it. The app pairs each with its `run` function.
#[derive(Debug, PartialEq, Eq)]
pub struct ToolSpec {
    pub name: &'static str,
    /// One line for `toolkit help`.
    pub summary: &'static str,
    /// Usage text shown by `toolkit <name> --help`; the flags and ranges a remote request
    /// may use are read from it.
    pub usage: &'static str,
    /// Options available locally, paired with the reason remote requests are refused.
    pub local_only_switches: &'static [(&'static str, &'static str)],
}

pub const EVENTS: ToolSpec = ToolSpec {
    name: "events",
    local_only_switches: &[],
    summary: "event log kinds ranked by significance, or one kind's message",
    usage: "\
Usage: toolkit events [options]
  --log NAME        log to read; repeat for more (default System and Application)
  --source NAME     only this event source; repeatable
  --id N            only this event id (0 to 65535); repeatable
  --level NAME      critical, error, warning, information or verbose; repeatable
                    (default critical, error and warning)
  --hours N         time range in hours, 1 to 8760, or
  --days N          time range in days (default 7, at most 365)
  --noise           also list kinds the noise table hides
  --top N           kinds to list, 1 to 10000 (default 30)
  --limit N         newest events read per log, 1 to 100000 (default 5000)
  --excerpt         print the newest message of one kind instead; needs one
                    --log, one --source and one --id",
};

pub const TIMELINE: ToolSpec = ToolSpec {
    name: "timeline",
    local_only_switches: &[],
    summary: "what changed and what failed, by day: installs, updates, drivers, crashes",
    usage: "\
Usage: toolkit timeline [options]
  --days N   days to cover, 1 to 365 (default 14)
  --all      list each failure instead of one line per kind per day",
};

pub const CRASHES: ToolSpec = ToolSpec {
    name: "crashes",
    local_only_switches: &[],
    summary: "blue screens: stop codes and drivers from crash dumps and event 1001",
    usage: "\
Usage: toolkit crashes [--days N]
  --days N   time range in days, 1 to 365 (default 90)
Reads System events 1001 (stop recorded at the next start) and Kernel-Power 41
(unclean restart), and the headers of dump files in the Windows folder: Minidump,
MEMORY.DMP and LiveKernelReports. Dump folders usually need administrator rights.",
};

pub const DRIVES: ToolSpec = ToolSpec {
    name: "drives",
    local_only_switches: &[],
    summary: "drive health from NVMe and SMART data: wear, media errors, temperature",
    usage: "\
Usage: toolkit drives
  Lists each physical disk (bus, model, firmware, size, SSD or HDD, drive letters) with
  the drive's own health data: the NVMe health log, or SMART attributes on SATA drives
  and on USB drives whose adapter passes them (those need administrator rights), Windows'
  temperature reading and failure prediction, and the problems found in them. Finishes
  within 20 seconds.",
};

pub const USB_PORT: ToolSpec = ToolSpec {
    name: "usb-port",
    summary: "show a disk's verified USB hub port and cycle refusals",
    usage: "Usage: toolkit usb-port --disk N [--cycle]\n\
  --disk N   physical disk number, 0 to 31\n\
  --cycle    cycle the verified port once (administrator rights required)",
    local_only_switches: &[(
        "--cycle",
        "USB port cycling is available only from the local elevated toolkit",
    )],
};

pub const STARTUP: ToolSpec = ToolSpec {
    name: "startup",
    local_only_switches: &[],
    summary: "what starts with Windows: Run keys, tasks, services, drivers, with signers",
    usage: "\
Usage: toolkit startup [--list] [--all]
  --list  also list the other entries not signed by Microsoft (default: flagged
          entries are listed, the rest counted per section)
  --all   list every entry, including those signed by Microsoft

Lists what starts with Windows and who published it: Run and RunOnce keys, Startup
folders, scheduled tasks outside \\Microsoft\\, services and kernel or file-system drivers
that are not disabled. An entry with a flag (unsigned, invalid signature, missing file,
runs from AppData, Temp or Downloads, script host) is always listed.",
};

pub const NETWORK: ToolSpec = ToolSpec {
    name: "network",
    local_only_switches: &[],
    summary: "adapter, gateway, DNS, proxy, hosts file and Wi-Fi signal",
    usage: "\
Usage: toolkit network [--quick]
  --quick   3 echoes per target instead of 10 and shorter waits (about 10 s at most)",
};

pub const PERF: ToolSpec = ToolSpec {
    name: "perf",
    local_only_switches: &[],
    summary: "CPU, disk and memory use per process over a short sample",
    usage: "\
Usage: toolkit perf [--seconds N] [--top N]
  --seconds N       length of the sample in seconds (default 30, 2 to 300)
  --top N           processes listed in each ranking (default 10, 1 to 50)
Samples every process once a second and groups them by executable name.",
};

pub const BATTERY: ToolSpec = ToolSpec {
    name: "battery",
    local_only_switches: &[],
    summary: "laptop battery wear: design against full-charge capacity, cycles",
    usage: "Usage: toolkit battery",
};

pub const SPACE: ToolSpec = ToolSpec {
    name: "space",
    local_only_switches: &[(
        "--path",
        "space --path is available only in the local toolkit",
    )],
    summary: "largest folders and cleanup candidates on a drive",
    usage: "\
Usage: toolkit space [options]
  --drive LETTER    drive to look at (default the Windows drive)
  --path PATH       start at this folder instead of a drive (local only)
  --top N           rows to list (default 15, 1 to 50)
  --depth N         folder levels to show (default 3, 1 to 6)
  --seconds N       time limit for the walk (default 60, 5 to 300)
The drive survey shows profiles as [user] and lists one level inside them.
With --path, list folders and files to the selected depth from the named folder.
Reads directory metadata only.",
};

pub const HASH: ToolSpec = ToolSpec {
    name: "hash",
    local_only_switches: &[],
    summary: "SHA-256 or SHA-1 of one file, its times and its Authenticode signature",
    usage: "\
Usage: toolkit hash --path PATH [--algorithm NAME]
  --path PATH         the file to read
  --algorithm NAME    sha256 (default) or sha1

Prints the file's hash, size, created, modified and accessed times, and whether it is
signed (embedded signature or Windows catalog), by whom, and whether the signature is
valid or why not. Refuses files over 4 GiB and stops hashing after 20 seconds. The
user's folder name in the path is left out of the output.",
};

pub const DRIVERS: ToolSpec = ToolSpec {
    name: "drivers",
    local_only_switches: &[],
    summary: "third-party driver packages and devices with a problem code",
    usage: "\
Usage: toolkit drivers [--all]
  --all   also list Microsoft inbox packages and the devices that are not present

Lists the third-party driver packages in the driver store (INF name, provider, class,
version, date, signer), then the devices that are present and report a problem code
(for example 28, drivers not installed) with what the code means, then a count of
devices that are not present but still hold a driver. Finishes within 25 seconds.",
};

pub const UPDATES: ToolSpec = ToolSpec {
    name: "updates",
    local_only_switches: &[],
    summary: "Windows Update: last search and install, history, failures, pending restart",
    usage: "\
Usage: toolkit updates [--days N]
  --days N   time range for the history and events (default 30, 1 to 365)

Prints when Windows Update last searched for and installed updates, the updates installed
and the failures in the range (title, KB number, date, result, error code with its
meaning), whether a restart is pending, the state of the Windows Update and Background
Intelligent Transfer services, and the client's events 20, 25, 31 and 34 in the range.
Finishes within 30 seconds.",
};

/// In the same order as the app's toolkit list.
pub const CATALOG: &[ToolSpec] = &[
    EVENTS, TIMELINE, CRASHES, DRIVES, USB_PORT, STARTUP, NETWORK, PERF, BATTERY, SPACE, HASH,
    DRIVERS, UPDATES,
];

/// The tool named `name`.
pub fn find(name: &str) -> Option<&'static ToolSpec> {
    CATALOG.iter().find(|tool| tool.name == name)
}

/// The prefix of a toolkit command: `toolkit.<name>` runs that tool.
pub const TOOLKIT_PREFIX: &str = "toolkit.";

/// The fixed diagnostics a live session may request, besides the toolkit.
pub const FIXED_COMMANDS: &[&str] = &["os.version", "memory.total", "disk.free"];

/// The hardware inventory check, which has a deadline of its own.
pub const INVENTORY_COMMAND: &str = "hardware.inventory";

/// The hardware inventory loads the PnP module: 2.4 s on a current desktop, 5.7 to 8.3 s
/// on a 2014 Xeon VM, past 12 s there under load. Older PCs get room for it.
pub const INVENTORY_SECONDS: u64 = 30;

/// The toolkit tool a `toolkit.<name>` command runs.
pub fn toolkit_spec(command_id: &str) -> Option<&'static ToolSpec> {
    command_id.strip_prefix(TOOLKIT_PREFIX).and_then(find)
}

/// `toolkit.<name>` for every tool in the catalog, built once.
pub fn toolkit_commands() -> &'static [&'static str] {
    static IDS: OnceLock<Vec<&'static str>> = OnceLock::new();
    IDS.get_or_init(|| {
        CATALOG
            .iter()
            .map(|tool| &*Box::leak(format!("{TOOLKIT_PREFIX}{}", tool.name).into_boxed_str()))
            .collect()
    })
}

/// Whether a live session may request `command_id`: a fixed diagnostic or a toolkit tool.
pub fn is_remote_command(command_id: &str) -> bool {
    FIXED_COMMANDS.contains(&command_id) || toolkit_spec(command_id).is_some()
}

/// Most arguments, and longest argument, a live session's request may carry.
pub const REMOTE_ARGS: usize = 16;
pub const REMOTE_ARG_CHARS: usize = 64;

/// Checks a live session's arguments before the request is accepted: plain tokens only,
/// flags from the tool's usage, remote-eligible switches and numbers within the stated ranges.
pub fn check_remote(tool: &ToolSpec, args: &[String]) -> Result<(), String> {
    if args.len() > REMOTE_ARGS {
        return Err(format!("at most {REMOTE_ARGS} arguments"));
    }
    for arg in args {
        let plain = arg
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | ':' | '-' | '\\'));
        if arg.is_empty() || arg.chars().count() > REMOTE_ARG_CHARS || !plain {
            return Err(format!(
                "an argument is not a plain token (letters, digits and ._:-\\, 1 to {REMOTE_ARG_CHARS} characters)"
            ));
        }
    }
    let parsed = Args::parse(args, tool.usage)
        .map_err(|error| error.lines().next().unwrap_or_default().to_owned())?;
    for &(option, reason) in tool.local_only_switches {
        if parsed.switch(option) || parsed.value(option).is_some() {
            return Err(reason.into());
        }
    }
    for (flag, range) in numeric_flags(tool.usage) {
        for text in parsed.all(flag) {
            let value: u64 = text
                .parse()
                .map_err(|_| format!("{flag} takes a whole number, not {text}"))?;
            if let Some((min, max)) = range {
                if value < min || value > max {
                    return Err(format!("{flag} must be from {min} to {max}"));
                }
            }
        }
    }
    Ok(())
}

/// How long a toolkit tool may take, from its own time bound.
#[derive(Clone, Copy, Debug)]
pub enum Bound {
    Fixed(u64),
    /// The value of a `--seconds`-style flag, or its default.
    Flag(&'static str, u64),
    /// One bound with the switch, another without.
    Switch(&'static str, u64, u64),
}

/// Seconds added to every toolkit bound for start-up, rendering and upload.
pub const TOOLKIT_MARGIN_SECONDS: u64 = 5;

/// Each toolkit tool's time bound, from the limit in its code or usage.
pub const TOOLKIT_BOUNDS: &[(&str, Bound)] = &[
    ("events", Bound::Fixed(60)),
    ("timeline", Bound::Fixed(30)),
    ("crashes", Bound::Fixed(20)),
    ("drives", Bound::Fixed(20)),
    ("usb-port", Bound::Fixed(60)),
    ("startup", Bound::Fixed(30)),
    ("network", Bound::Switch("--quick", 10, 30)),
    ("perf", Bound::Flag("--seconds", 30)),
    ("battery", Bound::Fixed(5)),
    ("space", Bound::Flag("--seconds", 60)),
    ("hash", Bound::Fixed(30)),
    ("drivers", Bound::Fixed(25)),
    ("updates", Bound::Fixed(28)),
];

pub fn bound(name: &str) -> Option<Bound> {
    TOOLKIT_BOUNDS
        .iter()
        .find(|(tool, _)| *tool == name)
        .map(|(_, bound)| *bound)
}

/// A command's own deadline in seconds: a toolkit tool's bound for these arguments, or
/// the inventory's, plus the margin. `None` for the other fixed diagnostics, which keep
/// the relay's 15 seconds.
pub fn toolkit_seconds(command_id: &str, args: &[String]) -> Option<u64> {
    if command_id == INVENTORY_COMMAND {
        return Some(INVENTORY_SECONDS + TOOLKIT_MARGIN_SECONDS);
    }
    let tool = toolkit_spec(command_id)?;
    let parsed = Args::parse(args, tool.usage).ok()?;
    let seconds = match bound(tool.name)? {
        Bound::Fixed(seconds) => seconds,
        Bound::Flag(flag, default) => parsed
            .value(flag)
            .and_then(|value| value.parse().ok())
            .unwrap_or(default),
        Bound::Switch(flag, on, off) => {
            if parsed.switch(flag) {
                on
            } else {
                off
            }
        }
    };
    Some(seconds.saturating_add(TOOLKIT_MARGIN_SECONDS))
}

/// The deadline as the operator's catalog states it.
pub fn toolkit_deadline_text(name: &str) -> Option<String> {
    let margin = TOOLKIT_MARGIN_SECONDS;
    Some(match bound(name)? {
        Bound::Fixed(seconds) => format!("deadline {} s", seconds + margin),
        Bound::Flag(flag, default) => format!(
            "deadline the {flag} value plus {margin} s ({} s by default)",
            default + margin
        ),
        Bound::Switch(flag, on, off) => format!(
            "deadline {} s, or {} s with {flag}",
            off + margin,
            on + margin
        ),
    })
}

/// Checks a command's typed arguments: a toolkit tool's against its usage flags; the
/// fixed diagnostics take none.
pub fn check_arguments(command_id: &str, args: &[String]) -> Result<(), String> {
    match toolkit_spec(command_id) {
        Some(tool) => check_remote(tool, args),
        None if args.is_empty() => Ok(()),
        None => Err(format!("{command_id} takes no arguments")),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::HashSet;

    fn strings(args: &[&str]) -> Vec<String> {
        args.iter().map(|arg| arg.to_string()).collect()
    }

    #[test]
    fn flags_take_values_only_where_the_usage_shows_one() {
        let usage = "Usage: toolkit x [--log NAME]... [--days N] --noise | --top N";
        let args = Args::parse(
            &strings(&["--log", "System", "--noise", "--log", "Setup"]),
            usage,
        )
        .unwrap();
        assert_eq!(args.all("--log"), ["System", "Setup"]);
        assert!(args.switch("--noise"));
        assert_eq!(args.number("--days", 7, 1, 90), Ok(7));
        assert!(Args::parse(&strings(&["--bogus"]), usage).is_err());
        assert!(Args::parse(&strings(&["--days"]), usage).is_err());
        let days = Args::parse(&strings(&["--days", "200"]), usage).unwrap();
        assert!(days.number("--days", 7, 1, 90).is_err());
    }

    #[test]
    fn remote_arguments_are_plain_known_and_within_the_stated_range() {
        let tool = find("crashes").unwrap();
        assert_eq!(check_remote(tool, &strings(&["--days", "30"])), Ok(()));
        assert_eq!(check_remote(tool, &[]), Ok(()));
        let range = check_remote(tool, &strings(&["--days", "366"])).unwrap_err();
        assert!(range.contains("1 to 365"), "{range}");
        assert!(check_remote(tool, &strings(&["--days", "0"])).is_err());
        assert!(check_remote(tool, &strings(&["--days", "ten"])).is_err());
        assert!(check_remote(tool, &strings(&["--bogus"])).is_err());
        assert!(check_remote(tool, &strings(&["--json"])).is_err());
        assert!(check_remote(tool, &strings(&["--help"])).is_err());
        let events = find("events").unwrap();
        assert!(check_remote(events, &strings(&["--days", "400"])).is_err());
        for (flag, over) in [
            ("--hours", "8761"),
            ("--top", "10001"),
            ("--limit", "100001"),
            ("--id", "65536"),
        ] {
            assert!(
                check_remote(events, &strings(&[flag, over])).is_err(),
                "{flag}"
            );
        }
        assert_eq!(
            check_remote(events, &strings(&["--id", "41", "--top", "10000"])),
            Ok(())
        );
        assert_eq!(
            check_remote(
                events,
                &strings(&["--source", "Microsoft-Windows-Kernel-Power"])
            ),
            Ok(())
        );
        for bad in ["System;x", "a b", "a/b", "$(x)", "", "é"] {
            assert!(
                check_remote(events, &strings(&["--log", bad])).is_err(),
                "{bad}"
            );
        }
        assert!(check_remote(events, &strings(&["--log", &"L".repeat(65)])).is_err());
        let many: Vec<String> = (0..9).flat_map(|_| strings(&["--log", "System"])).collect();
        assert!(check_remote(events, &many).is_err());
    }

    #[test]
    fn every_tool_is_listed_once_with_usage() {
        let mut names = HashSet::new();
        for tool in CATALOG {
            assert!(names.insert(tool.name), "{} twice", tool.name);
            assert!(
                tool.usage.contains(tool.name),
                "{} usage does not name it",
                tool.name
            );
            assert!(!tool.summary.is_empty());
        }
    }

    #[test]
    fn commands_check_their_arguments_against_the_catalog() {
        assert_eq!(
            check_arguments("toolkit.crashes", &strings(&["--days", "30"])),
            Ok(())
        );
        assert!(check_arguments("toolkit.crashes", &strings(&["--days", "366"])).is_err());
        assert!(check_arguments("toolkit.shell", &strings(&["--days", "3"])).is_err());
        assert_eq!(check_arguments("os.version", &[]), Ok(()));
        assert_eq!(
            check_arguments("os.version", &strings(&["--days", "3"])),
            Err("os.version takes no arguments".into())
        );
        assert!(is_remote_command("toolkit.events"));
        assert!(is_remote_command("disk.free"));
        assert!(!is_remote_command(INVENTORY_COMMAND));
        assert!(!is_remote_command("toolkit.shell"));
        assert!(!is_remote_command("toolkit."));
        assert_eq!(toolkit_commands().len(), CATALOG.len());
        for (tool, id) in CATALOG.iter().zip(toolkit_commands()) {
            assert_eq!(*id, format!("toolkit.{}", tool.name));
            assert_eq!(toolkit_spec(id), Some(tool));
        }
    }

    #[test]
    fn usb_port_inspection_is_remote_and_cycling_is_local() {
        let inspect = strings(&["--disk", "3"]);
        let cycle = strings(&["--disk", "3", "--cycle"]);
        assert_eq!(check_arguments("toolkit.usb-port", &inspect), Ok(()));
        assert!(check_arguments("toolkit.usb-port", &strings(&["--disk", "32"])).is_err());
        assert_eq!(
            check_arguments("toolkit.usb-port", &cycle),
            Err("USB port cycling is available only from the local elevated toolkit".into())
        );
        assert!(Args::parse(&cycle, USB_PORT.usage)
            .unwrap()
            .switch("--cycle"));
        assert_eq!(toolkit_seconds("toolkit.usb-port", &inspect), Some(65));
    }

    #[test]
    fn every_toolkit_tool_has_a_deadline_from_its_own_bound() {
        for tool in CATALOG {
            assert!(
                bound(tool.name).is_some(),
                "{} has no row in TOOLKIT_BOUNDS",
                tool.name
            );
            assert!(toolkit_deadline_text(tool.name).is_some());
        }
        assert_eq!(TOOLKIT_BOUNDS.len(), CATALOG.len());
        let secs = |id: &str, args: &[&str]| toolkit_seconds(id, &strings(args));
        assert_eq!(secs("hardware.inventory", &[]), Some(35));
        assert_eq!(secs("os.version", &[]), None);
        assert_eq!(secs("toolkit.perf", &[]), Some(35));
        assert_eq!(secs("toolkit.perf", &["--seconds", "120"]), Some(125));
        assert_eq!(secs("toolkit.space", &[]), Some(65));
        assert_eq!(secs("toolkit.network", &["--quick"]), Some(15));
        assert_eq!(secs("toolkit.network", &[]), Some(35));
        assert_eq!(secs("toolkit.events", &["--days", "3"]), Some(65));
        assert_eq!(secs("toolkit.shell", &[]), None);
        assert_eq!(
            toolkit_deadline_text("network").as_deref(),
            Some("deadline 35 s, or 15 s with --quick")
        );
        assert_eq!(
            toolkit_deadline_text("perf").as_deref(),
            Some("deadline the --seconds value plus 5 s (35 s by default)")
        );
        assert_eq!(
            toolkit_deadline_text("battery").as_deref(),
            Some("deadline 10 s")
        );
    }
}
