use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};
use std::sync::atomic::AtomicBool;
use std::time::{SystemTime, UNIX_EPOCH};

use diagnostics::tools::space_map::{self, Progress};
use serde_json::Value;

struct Fixture(PathBuf);

impl Fixture {
    fn new(tag: &str) -> Self {
        let stamp = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let fixture = Self(std::env::temp_dir().join(format!("space-path-{tag}-{stamp}")));
        for (file, bytes) in [
            ("chosen folder/Large/Deep/large.bin", 900),
            ("chosen folder/Small/small.bin", 200),
            ("chosen folder/direct.bin", 400),
            ("outside/huge.bin", 10_000),
        ] {
            let file = fixture.0.join(file);
            fs::create_dir_all(file.parent().unwrap()).unwrap();
            fs::write(file, vec![0u8; bytes]).unwrap();
        }
        fixture
    }

    fn chosen(&self) -> PathBuf {
        self.0.join("chosen folder")
    }
}

impl Drop for Fixture {
    fn drop(&mut self) {
        fs::remove_dir_all(&self.0).unwrap();
    }
}

fn run(path: &Path, flags: &[&str]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_toolkit"))
        .env("USERNAME", "private-owner")
        .args(["space", "--path"])
        .arg(path)
        .args(flags)
        .output()
        .unwrap()
}

fn json_report(path: &Path, flags: &[&str]) -> Value {
    let mut flags = flags.to_vec();
    flags.push("--json");
    let output = run(path, &flags);
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    serde_json::from_slice(&output.stdout).unwrap()
}

#[test]
fn only_the_named_folder_is_scanned() {
    let fixture = Fixture::new("scope");
    fs::rename(
        fixture.chosen().join("direct.bin"),
        fixture.chosen().join("private-owner.bin"),
    )
    .unwrap();
    let report = json_report(&fixture.chosen(), &[]);
    assert_eq!(report["counted_bytes"], 1500);
    assert!(report["path"].as_str().unwrap().ends_with("chosen folder"));
    assert!(!report.to_string().contains("huge.bin"));
    assert!(!report.to_string().contains("private-owner"));

    let output = run(&fixture.chosen(), &["--depth", "2"]);
    assert!(output.status.success());
    let text = String::from_utf8(output.stdout).unwrap();
    assert!(text.contains("chosen folder"));
    assert!(text.contains("[name].bin"));
    assert!(!text.contains("private-owner"));
    assert!(!text.contains("outside"));
}

#[test]
fn top_limits_the_total_number_of_rows() {
    let fixture = Fixture::new("top");
    let report = json_report(&fixture.chosen(), &["--top", "2", "--depth", "3"]);
    let rows = report["largest_entries"].as_array().unwrap();
    assert_eq!(rows.len(), 2);
    assert_eq!(rows[0]["name"], "Large");
    assert_eq!(rows[1]["name"], "Deep");
}

#[test]
fn depth_is_relative_to_the_named_folder() {
    let fixture = Fixture::new("depth");
    let shallow = json_report(&fixture.chosen(), &["--depth", "1"]);
    let deep = json_report(&fixture.chosen(), &["--depth", "3"]);
    assert_eq!(shallow["counted_bytes"], deep["counted_bytes"]);
    let rows = shallow["largest_entries"].as_array().unwrap();
    assert_eq!(rows.len(), 3);
    assert!(rows.iter().all(|row| row["level"] == 1));
    assert!(deep["largest_entries"]
        .as_array()
        .unwrap()
        .iter()
        .any(|row| { row["level"] == 3 && row["name"] == "large.bin" }));
}

#[test]
fn seconds_accepts_and_reports_the_requested_limit() {
    let fixture = Fixture::new("seconds");
    let report = json_report(&fixture.chosen(), &["--seconds", "5"]);
    assert_eq!(report["limits"]["seconds"], 5);
    assert_eq!(report["limits"]["time_limit_ended_walk"], false);
    assert!(report["walk_seconds"].as_f64().unwrap() < 5.0);
    let invalid = run(&fixture.chosen(), &["--seconds", "4"]);
    assert_eq!(invalid.status.code(), Some(2));
    assert!(String::from_utf8_lossy(&invalid.stderr).contains("--seconds must be from 5 to 300"));
}

#[test]
fn missing_folder_is_reported() {
    let fixture = Fixture::new("missing");
    let output = run(&fixture.0.join("missing child"), &["--json"]);
    let message = String::from_utf8_lossy(&output.stderr);
    assert_eq!(output.status.code(), Some(2));
    assert!(output.stdout.is_empty());
    assert!(
        message.contains("Folder does not exist") && message.contains("missing child"),
        "{message}"
    );
}

#[test]
fn cli_matches_the_gui_view_of_the_same_folder() {
    let fixture = Fixture::new("gui");
    let map = space_map::scan(&fixture.0, 1, &AtomicBool::new(false), &Progress::default());
    let chosen = map
        .view(0, usize::MAX)
        .lines
        .into_iter()
        .find(|line| line.name == "chosen folder")
        .unwrap()
        .folder
        .unwrap();
    let gui = map.view(chosen, 3);
    let report = json_report(&fixture.chosen(), &["--depth", "1", "--top", "3"]);
    assert_eq!(report["counted_bytes"], gui.total);
    let rows = report["largest_entries"].as_array().unwrap();
    assert_eq!(rows.len(), gui.lines.len());
    for (row, line) in rows.iter().zip(gui.lines) {
        assert_eq!(row["name"], line.name);
        assert_eq!(row["bytes"], line.bytes);
        assert_eq!(
            row["kind"],
            if line.folder.is_some() {
                "folder"
            } else {
                "file"
            }
        );
        assert_eq!(row["complete"], !line.partial);
    }
}
