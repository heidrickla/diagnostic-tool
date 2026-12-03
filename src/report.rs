//! The findings PDF: where it is saved and what goes in it.
use std::ffi::{c_void, OsString};
use std::fs::{self, OpenOptions};
use std::io::{self, Write};
use std::os::windows::ffi::OsStringExt;
use std::path::{Path, PathBuf};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use support_wire::{
    action::{ActionKind, JournalEntry},
    filter::MessageFilter,
};

use crate::action_journal::{JournalSnapshot, Retention};
use crate::session::Session;

#[repr(C)]
struct Guid {
    d1: u32,
    d2: u16,
    d3: u16,
    d4: [u8; 8],
}
const DOCUMENTS: Guid = Guid {
    d1: 0xFDD39AD0,
    d2: 0x238F,
    d3: 0x46AF,
    d4: [0xAD, 0xB4, 0x6C, 0x85, 0x48, 0x03, 0x69, 0xC7],
};
#[link(name = "shell32")]
unsafe extern "system" {
    fn SHGetKnownFolderPath(
        id: *const Guid,
        flags: u32,
        token: *mut c_void,
        path: *mut *mut u16,
    ) -> i32;
}
#[link(name = "ole32")]
unsafe extern "system" {
    fn CoTaskMemFree(memory: *mut c_void);
}

/// The current user's Documents Known Folder, including a redirected or OneDrive folder.
pub fn documents_folder() -> io::Result<PathBuf> {
    let mut raw = std::ptr::null_mut();
    if unsafe { SHGetKnownFolderPath(&DOCUMENTS, 0, std::ptr::null_mut(), &mut raw) } != 0
        || raw.is_null()
    {
        return Err(io::Error::new(
            io::ErrorKind::NotFound,
            "Documents Known Folder unavailable",
        ));
    }
    let mut len = 0;
    unsafe {
        while *raw.add(len) != 0 {
            len += 1;
        }
    }
    let path = PathBuf::from(OsString::from_wide(unsafe {
        std::slice::from_raw_parts(raw, len)
    }));
    unsafe {
        CoTaskMemFree(raw.cast());
    }
    Ok(path)
}

/// Everything the PDF states. The session supplies every check result and time.
pub struct Report<'a> {
    pub session: &'a Session,
    pub version: &'a str,
    /// How the session reached the computer, e.g. local checks only.
    pub connection: &'a str,
    /// What happened with repairs. No repair is ever claimed to have succeeded.
    pub repair: &'a str,
    pub actions: &'a JournalSnapshot,
    /// The processor, memory and board details for the hardware section, when read. Their
    /// serial numbers are never put in the report.
    pub details: Option<&'a crate::tools::cpu_memory::Details>,
}

pub(crate) fn action_lines(journal: &JournalSnapshot) -> Vec<String> {
    const RETENTION_MS: u64 = 30 * 24 * 60 * 60 * 1000;
    let mut lines = Vec::new();
    for run in &journal.dropped {
        let range = &run.range;
        let count: u64 = range.counts.iter().map(|count| count.count).sum();
        let failed: u64 = range
            .counts
            .iter()
            .filter(|count| count.state.is_failure())
            .map(|count| count.count)
            .sum();
        let first = action_time(range.first_ms);
        let last = action_time(range.last_ms);
        lines.push(match run.retention {
            Retention::Acknowledged => {
                let date = action_time(range.first_ms + RETENTION_MS);
                let date = date.split(" at ").next().expect("date");
                format!("Actions before {last} are not listed here: {count} actions, {failed} failed. The support service keeps them until {date}.")
            }
            Retention::Gap => {
                format!("{count} actions between {first} and {last} were kept neither on this PC nor by the support service.")
            }
            Retention::Offline => {
                format!("{count} actions between {first} and {last}, {failed} failed, were dropped on this PC before the support service received them")
            }
        });
    }
    if journal.summaries_only
        || journal
            .entries
            .last()
            .is_some_and(|entry| entry.index > journal.through)
    {
        lines.push("The support service may not have these actions.".into());
    }
    lines.extend(journal.entries.iter().map(action_line));
    if lines.is_empty() {
        lines.push("No support actions were recorded.".into());
    }
    let mut fields: Vec<_> = lines.iter_mut().collect();
    MessageFilter::new().filter_strings(&mut fields);
    lines
}

fn action_time(at_ms: u64) -> String {
    crate::clock::local(UNIX_EPOCH + Duration::from_millis(at_ms)).long()
}

fn action_line(entry: &JournalEntry) -> String {
    use std::fmt::Write as _;

    let record = &entry.record;
    let command = record.command.as_str();
    let label = match record.kind {
        ActionKind::Check | ActionKind::Toolkit
            if support_wire::catalog::is_remote_command(command) =>
        {
            command
        }
        ActionKind::Session => match command {
            "support connection" => "Support connection",
            "support resume attempt" => "Support resume attempt",
            "journal.entries" => "Journal upload",
            "session.keep_awake" => "Keep awake",
            "session.end" => "End session",
            "action.cancel" => "Cancel action",
            _ => "Session action",
        },
        ActionKind::Console => "Console action",
        ActionKind::Script => "Script",
        ActionKind::Engine => "Recovery action",
        ActionKind::Ui => "Window action",
        ActionKind::Check => "Diagnostic check",
        ActionKind::Toolkit if command == "bitlocker.unlock" => "Unlock a drive",
        ActionKind::Toolkit => "Toolkit action",
    };
    let mut line = format!(
        "#{} {} · {:?} · {} · {:?}",
        entry.index,
        action_time(entry.at_ms),
        record.actor,
        label,
        record.state
    );
    if let Some(progress) = &record.progress {
        let _ = write!(line, "\n{}", progress.done);
        if let Some(total) = progress.total {
            let _ = write!(line, " of {total}");
        }
    }
    line
}

pub fn save_pdf_in(folder: &Path, report: &Report<'_>) -> io::Result<PathBuf> {
    save_pdf_with_target(folder, None, report)
}

pub fn save_pdf_at(path: &Path, report: &Report<'_>) -> io::Result<PathBuf> {
    let folder = path.parent().ok_or_else(|| {
        io::Error::new(
            io::ErrorKind::InvalidInput,
            "destination has no parent folder",
        )
    })?;
    save_pdf_with_target(folder, Some(path), report)
}

/// Writes a new file only; an existing report is never overwritten.
fn save_pdf_with_target(
    folder: &Path,
    desired: Option<&Path>,
    report: &Report<'_>,
) -> io::Result<PathBuf> {
    if !folder.is_dir() {
        return Err(io::Error::new(
            io::ErrorKind::NotFound,
            "destination folder unavailable",
        ));
    }
    let bytes = crate::pdf_writer::render(report)?;
    let stem = format!(
        "Diagnostic-Tool-{}",
        crate::clock::local(SystemTime::now()).file()
    );
    for n in 0..100 {
        let candidate = desired
            .map(Path::to_path_buf)
            .unwrap_or_else(|| folder.join(format!("{stem}-{}.pdf", n + 1)));
        match OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&candidate)
        {
            Ok(mut destination) => {
                if let Err(error) = destination
                    .write_all(&bytes)
                    .and_then(|_| destination.flush())
                {
                    drop(destination);
                    let _ = fs::remove_file(&candidate);
                    return Err(error);
                }
                return Ok(candidate);
            }
            Err(error) if error.kind() == io::ErrorKind::AlreadyExists && desired.is_none() => {
                continue
            }
            Err(error) => return Err(error),
        }
    }
    Err(io::Error::new(
        io::ErrorKind::AlreadyExists,
        "report filename limit reached",
    ))
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use crate::checks::{Finding, Outcome};
    use std::time::{Duration, Instant};

    #[test]
    fn t6fix_actions_pdf_excludes_free_form_credential_text() {
        use support_wire::{
            action::{ActionKind, ActionRecord, ActionState, Actor, ArgValue, Progress},
            ids::ActionId,
        };

        let marker = "SyntheticCredentialCanary";
        let actions = JournalSnapshot {
            entries: vec![JournalEntry {
                index: 1,
                at_ms: 1_700_000_000_000,
                record: ActionRecord {
                    action_id: ActionId([4; 16]),
                    exec_id: None,
                    actor: Actor::Operator,
                    kind: ActionKind::Check,
                    command: "disk.free".into(),
                    args: [(
                        marker,
                        ArgValue::Text {
                            value: marker.into(),
                        },
                    )]
                    .into_iter()
                    .collect(),
                    started_ms: None,
                    ended_ms: None,
                    state: ActionState::Done,
                    outcome: Some(marker.into()),
                    error: Some(marker.into()),
                    progress: Some(Progress {
                        phase: Some(marker.into()),
                        done: 1,
                        total: Some(1),
                        item: Some(marker.into()),
                    }),
                },
            }],
            ..JournalSnapshot::default()
        };
        let session = sample_session();
        let report = Report {
            session: &session,
            version: "1.0.0-rc.1",
            connection: "Support",
            repair: "No repairs",
            actions: &actions,
            details: None,
        };
        let pdf = crate::pdf_writer::render(&report).unwrap();
        let text = printpdf::PdfDocument::parse(&pdf, &Default::default(), &mut Vec::new())
            .unwrap()
            .extract_text()
            .concat()
            .join("\n");
        assert!(text.contains("disk.free"));
        assert!(!text.contains(marker), "free-form outcome reached the PDF");
    }

    #[test]
    fn t6a_report_distinguishes_retention_and_filters_the_saved_actions() {
        use crate::action_journal::DroppedRun;
        use support_wire::{
            action::{ActionKind, ActionRecord, ActionState, Actor, GapCount, JournalGap},
            filter::contains_key,
            ids::ActionId,
        };

        let time = 1_700_000_000_000;
        let run = |index, retention| DroppedRun {
            range: JournalGap {
                from: index,
                to: index,
                first_ms: time,
                last_ms: time,
                counts: vec![GapCount {
                    kind: ActionKind::Toolkit,
                    state: ActionState::Refused,
                    count: 1,
                }],
            },
            retention,
        };
        let actions = JournalSnapshot {
            entries: vec![JournalEntry {
                index: 4,
                at_ms: time,
                record: ActionRecord {
                    action_id: ActionId([4; 16]),
                    exec_id: None,
                    actor: Actor::Operator,
                    kind: ActionKind::Toolkit,
                    command: "disk.free".into(),
                    args: Default::default(),
                    started_ms: None,
                    ended_ms: Some(time),
                    state: ActionState::Refused,
                    outcome: Some("000011-000022-000033-000044".into()),
                    error: Some("000055-000066-000077-000088".into()),
                    progress: None,
                },
            }],
            dropped: vec![
                run(1, Retention::Acknowledged),
                run(2, Retention::Gap),
                run(3, Retention::Offline),
            ],
            through: 2,
            summaries_only: false,
        };
        let session = sample_session();
        let report = Report {
            session: &session,
            version: "1.0.0-rc.1",
            connection: "Support",
            repair: "No repairs",
            actions: &actions,
            details: None,
        };
        use crate::pdf_writer::Block::{Heading, Para};
        let blocks = crate::pdf_writer::blocks(&report);
        let heading = blocks
            .iter()
            .position(|block| *block == Heading("Actions".into()))
            .unwrap();
        let lines: Vec<_> = blocks[heading + 1..]
            .iter()
            .map(|block| {
                let Para(text, _) = block else {
                    panic!("expected action text")
                };
                text.as_str()
            })
            .collect();
        let stamp = action_time(time);
        let expiration = action_time(time + 30 * 24 * 60 * 60 * 1000);
        let date = expiration.split(" at ").next().unwrap();
        assert_eq!(lines[0], format!("Actions before {stamp} are not listed here: 1 actions, 1 failed. The support service keeps them until {date}."));
        assert_eq!(lines[1], format!("1 actions between {stamp} and {stamp} were kept neither on this PC nor by the support service."));
        assert_eq!(lines[2], format!("1 actions between {stamp} and {stamp}, 1 failed, were dropped on this PC before the support service received them"));
        assert_eq!(lines[3], "The support service may not have these actions.");
        assert!(
            lines[4].contains("#4")
                && lines[4].contains("disk.free")
                && lines[4].contains("Refused")
        );
        assert!(!lines[4].contains("000011"));
        assert!(!lines[4].contains("000055"));
        assert!(!contains_key(&lines.join("\n")));
        assert!(crate::pdf_writer::render(&report)
            .unwrap()
            .starts_with(b"%PDF"));
    }

    pub(crate) fn sample_session() -> Session {
        let now = Instant::now();
        let mut session = Session::new(now, Duration::from_secs(300), false);
        let mut index = 0;
        while let Some(id) = session.start_next(now) {
            let outcome = match index {
                1 => {
                    let mut finding = Finding::new("32 GiB memory, 1 drive", "summary", false);
                    finding.data = vec![
                        ("system.model".into(), "Café PC".into()),
                        ("ram.0.capacity_gib".into(), "32".into()),
                    ];
                    Outcome::Found(finding)
                }
                3 => Outcome::Unavailable("timed out".into()),
                5 => Outcome::Found(Finding::new(
                    "2 in 24 hours, latest example.exe",
                    "example.exe faulted",
                    true,
                )),
                _ => Outcome::Found(Finding::new("fine", "detail text", false)),
            };
            session.finish(id, outcome, now);
            index += 1;
        }
        session
    }

    #[test]
    fn documents_known_folder_resolves() {
        assert!(documents_folder().unwrap().is_absolute());
    }

    #[test]
    fn saves_dated_pdfs_without_overwriting() {
        let folder = std::env::temp_dir().join(format!("diag-report-test-{}", std::process::id()));
        fs::create_dir_all(&folder).unwrap();
        let session = sample_session();
        let actions = JournalSnapshot::default();
        let report = Report {
            session: &session,
            version: "1.0.0-rc.1",
            connection: "Local checks only.",
            repair: "No repair was run in this session.",
            actions: &actions,
            details: None,
        };
        let first = save_pdf_in(&folder, &report).unwrap();
        let second = save_pdf_in(&folder, &report).unwrap();
        assert_ne!(first, second);
        let name = first.file_name().unwrap().to_string_lossy().into_owned();
        assert!(
            name.starts_with("Diagnostic-Tool-20") && name.ends_with("-1.pdf"),
            "{name}"
        );
        assert_eq!(&fs::read(&first).unwrap()[..4], b"%PDF");
        let before = fs::read(&first).unwrap();
        assert_eq!(
            save_pdf_at(&first, &report).unwrap_err().kind(),
            io::ErrorKind::AlreadyExists
        );
        assert_eq!(fs::read(&first).unwrap(), before);
        assert_eq!(
            save_pdf_in(&folder.join("missing"), &report)
                .unwrap_err()
                .kind(),
            io::ErrorKind::NotFound
        );
        let _ = fs::remove_dir_all(folder);
    }
}
