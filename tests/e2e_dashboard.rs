//! The technician dashboard's scenarios against the t15-1 relay in WSL, through a loopback TLS front,
//! with a real friend process. Every test is ignored unless asked for:
//! `E2E=1 cargo test --features e2e --test e2e_dashboard -- --ignored`, with the rig settings
//! `support/e2e_harness.rs` names.
#![cfg(all(windows, feature = "e2e"))]

#[path = "e2e/adapter.rs"]
mod adapter;
#[path = "e2e/adversarial.rs"]
mod adversarial;
#[path = "e2e/canary.rs"]
mod canary;
#[path = "e2e/console.rs"]
mod console;
#[path = "e2e/evidence.rs"]
mod evidence;
#[path = "support/e2e_harness.rs"]
mod harness;
#[path = "e2e/isolation.rs"]
mod isolation;
#[path = "e2e/rig.rs"]
mod rig;
#[path = "e2e/scenarios.rs"]
mod scenarios;
#[path = "e2e/scripts.rs"]
mod scripts;
