//! The friend drivers against the t15-1 relay in WSL, through a loopback TLS front.
//! Ignored unless asked for: `E2E=1 cargo test --features e2e --test e2e_drivers -- --ignored`.
#![cfg(all(windows, feature = "e2e"))]

#[path = "support/e2e_harness.rs"]
mod harness;

use std::path::{Path, PathBuf};
use std::process::{Child, Command};
use std::time::{Duration, Instant};

use support_wire::{
    messages::RelayToOperator,
    request::{ReplyOutcome, RequestOp},
    session::Lifecycle,
};
use windows_sys::core::BOOL;
use windows_sys::Win32::Foundation::{HWND, LPARAM};
use windows_sys::Win32::UI::WindowsAndMessaging::{
    EnumChildWindows, EnumWindows, GetWindowTextW, GetWindowThreadProcessId,
};

fn runtime() -> tokio::runtime::Runtime {
    tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
        .unwrap()
}

#[test]
#[ignore = "needs E2E=1, WSL Debian and the t15-1 relay example"]
fn e2e_friend_pairs_with_the_relay_through_a_tls_front() {
    assert!(harness::e2e_requested(), "set E2E=1 to run this test");
    harness::friend_exe();
    let dir = harness::scratch("friend");
    runtime().block_on(async {
        let relay = harness::Relay::start();
        let front = harness::Front::start(relay.addr, &dir).await;
        let mut friend = harness::Friend::spawn(&front, &dir.join("keys"));

        friend.expect("waiting", Duration::from_secs(30));
        let code = friend.expect("code", Duration::from_secs(30));
        let code = code["code"].as_str().expect("a code text").to_owned();

        let mut dashboard = harness::Dashboard::connect(relay.addr, &relay.token("valid")).await;
        let person = dashboard.new_person().await;
        let outcome = dashboard
            .request(RequestOp::Pair {
                code: code.as_str().into(),
                connection_id: person,
            })
            .await;
        assert!(matches!(outcome, ReplyOutcome::Ok { .. }), "{outcome:?}");
        friend.expect("paired", Duration::from_secs(30));

        friend.say("stop");
        let ended = friend.expect("ended", Duration::from_secs(30));
        assert_eq!(ended["reason"], "Support session stopped");
        dashboard
            .receive_until(|body| match body {
                RelayToOperator::Lifecycle(event) => {
                    event.lifecycle == Lifecycle::DisconnectedByFriend
                }
                RelayToOperator::State(state) => state
                    .sessions
                    .iter()
                    .any(|session| session.lifecycle == Lifecycle::DisconnectedByFriend),
                _ => false,
            })
            .await;
        assert!(
            friend.wait_exit(Duration::from_secs(10)),
            "e2e_friend exits 0"
        );
    });
    std::fs::remove_dir_all(dir).unwrap();
}

fn window_texts(pid: u32) -> Vec<String> {
    struct Search {
        pid: u32,
        texts: Vec<String>,
    }
    unsafe extern "system" fn text_of(window: HWND, search: LPARAM) -> BOOL {
        let mut buffer = [0u16; 512];
        let length = GetWindowTextW(window, buffer.as_mut_ptr(), buffer.len() as i32);
        if length > 0 {
            let search = &mut *(search as *mut Search);
            search
                .texts
                .push(String::from_utf16_lossy(&buffer[..length as usize]));
        }
        1
    }
    unsafe extern "system" fn of_process(window: HWND, search: LPARAM) -> BOOL {
        let mut owner = 0;
        GetWindowThreadProcessId(window, &mut owner);
        if owner == (*(search as *const Search)).pid {
            text_of(window, search);
            EnumChildWindows(window, Some(text_of), search);
        }
        1
    }
    let mut search = Search {
        pid,
        texts: Vec::new(),
    };
    unsafe { EnumWindows(Some(of_process), &mut search as *mut Search as LPARAM) };
    search.texts
}

struct Gui(Child);

impl Drop for Gui {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

/// The GUI built with the support link on and a site file naming the localhost origin.
fn build_gui(dir: &Path) -> PathBuf {
    let site = dir.join("site.toml");
    std::fs::write(
        &site,
        "support_endpoint = \"https://localhost\"\nsupport_operator_email = \"operator@e2e.test\"\n",
    )
    .unwrap();
    let manifest = Path::new(env!("CARGO_MANIFEST_DIR"));
    let target = manifest.join("target").join("e2e-gui");
    let built = Command::new(std::env::var("CARGO").unwrap_or_else(|_| "cargo".into()))
        .args([
            "build",
            "--bin",
            "DiagnosticTool",
            "--features",
            "e2e,live_support",
        ])
        .arg("--target-dir")
        .arg(&target)
        .current_dir(manifest)
        .env("CARGO_BUILD_JOBS", "2")
        .env("DT_E2E_SITE", &site)
        .env("FRIEND_SUPPORT_ACTIVATED", "reviewed-activation")
        .status()
        .expect("cargo runs");
    assert!(built.success(), "the e2e GUI build failed");
    target.join("debug").join("DiagnosticTool.exe")
}

#[test]
#[ignore = "needs E2E=1, WSL Debian, the t15-1 relay example and an interactive desktop"]
fn gui_with_autostart_reaches_waiting_without_a_click() {
    assert!(harness::e2e_requested(), "set E2E=1 to run this test");
    let dir = harness::scratch("gui");
    let exe = build_gui(&dir);
    runtime().block_on(async {
        let relay = harness::Relay::start();
        let front = harness::Front::start(relay.addr, &dir).await;
        let gui = Gui(Command::new(exe)
            .arg("--e2e-autostart")
            .env("DT_E2E_ROOT", &front.root_pem)
            .env("DT_E2E_ADDR", front.addr.to_string())
            .env("DT_E2E_KEY_DIR", dir.join("keys"))
            .spawn()
            .expect("the GUI starts"));
        let until = Instant::now() + Duration::from_secs(60);
        let mut texts = Vec::new();
        while Instant::now() < until {
            texts = window_texts(gui.0.id());
            if texts.iter().any(|text| text.starts_with("Waiting for")) {
                return;
            }
            tokio::time::sleep(Duration::from_millis(250)).await;
        }
        panic!("the GUI never showed Waiting; its window texts were {texts:?}");
    });
    std::fs::remove_dir_all(dir).unwrap();
}
