//! A default build has no `e2e_friend` target: the bin needs the `e2e` feature.
#![cfg(not(feature = "e2e"))]

use std::path::Path;
use std::process::Command;

fn cargo(args: &[&str]) -> std::process::Output {
    Command::new(std::env::var("CARGO").unwrap_or_else(|_| "cargo".into()))
        .args(args)
        .current_dir(Path::new(env!("CARGO_MANIFEST_DIR")))
        .output()
        .expect("cargo runs")
}

#[test]
fn e2e_friend_target_requires_the_e2e_feature() {
    let metadata = cargo(&[
        "metadata",
        "--no-deps",
        "--format-version",
        "1",
        "--offline",
    ]);
    assert!(metadata.status.success(), "cargo metadata failed");
    let metadata: serde_json::Value = serde_json::from_slice(&metadata.stdout).unwrap();
    let target = metadata["packages"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|package| package["name"] == "diagnostic-tool")
        .flat_map(|package| package["targets"].as_array().unwrap())
        .find(|target| target["name"] == "e2e_friend")
        .expect("the manifest declares an e2e_friend target");
    assert_eq!(target["required-features"], serde_json::json!(["e2e"]));
}

#[test]
fn building_e2e_friend_without_the_feature_is_refused() {
    let build = cargo(&["build", "--bin", "e2e_friend", "--offline"]);
    assert!(!build.status.success(), "e2e_friend built without e2e");
    let message = String::from_utf8_lossy(&build.stderr);
    assert!(
        message.contains("requires the features: `e2e`"),
        "unexpected refusal: {message}"
    );
}
