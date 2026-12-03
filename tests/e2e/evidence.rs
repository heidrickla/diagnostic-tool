//! What each scenario observed, written as it happens to the folder `E2E_EVIDENCE` names.
use std::fmt::Display;
use std::fs::{self, File};
use std::io::Write;
use std::path::PathBuf;
use std::time::Instant;

const README: &str = "End-to-end evidence.\n\
\n\
Relay: the e2e_relay example, running in WSL Debian and reached on loopback.\n\
Front: a TLS front held by the harness carries every friend and dashboard connection. It reads each\n\
frame in plaintext to record it and never alters a byte. What it records is the harness's view of\n\
the wire, not a property of the relay.\n\
\n\
<scenario>.log holds the scenario's observations; <scenario>.frames.txt holds one line per frame the\n\
front carried (type and size; the body only for console_state, console_signal, console_written and\n\
input_skipped).\n";

pub fn folder() -> PathBuf {
    std::env::var_os("E2E_EVIDENCE")
        .map(PathBuf::from)
        .unwrap_or_else(|| std::env::temp_dir().join("t15-e2e").join("evidence"))
}

pub struct Evidence {
    dir: PathBuf,
    name: String,
    file: File,
    started: Instant,
}

impl Evidence {
    pub fn new(name: &str) -> Evidence {
        let dir = folder();
        fs::create_dir_all(&dir).unwrap();
        fs::write(dir.join("README.txt"), README).unwrap();
        Evidence {
            file: File::create(dir.join(format!("{name}.log"))).unwrap(),
            dir,
            name: name.to_owned(),
            started: Instant::now(),
        }
    }

    /// One observation, flushed at once so a scenario that fails keeps what it saw.
    pub fn note(&mut self, text: impl Display) {
        let at = self.started.elapsed().as_secs_f32();
        writeln!(self.file, "[{at:7.2}s] {text}").unwrap();
        self.file.flush().unwrap();
    }

    pub fn attach(&self, suffix: &str, contents: &str) {
        fs::write(self.dir.join(format!("{}.{suffix}", self.name)), contents).unwrap();
    }
}
