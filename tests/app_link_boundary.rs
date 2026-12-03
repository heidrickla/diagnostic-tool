#[test]
fn support_entry_points_use_only_the_websocket() {
    let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR"));
    assert!(!root.join("src/bin/support_relay.rs").exists());
    let client = std::fs::read_to_string(root.join("src/support_client.rs")).unwrap();
    assert!(!client.contains("/friend/poll"));
}
