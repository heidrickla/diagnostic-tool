# T6 relay counterpart

Extract the reviewed relay tree into a disposable directory. Copy `t6_counterpart.rs` to its `examples/` directory. The example uses the relay's router and store with a pre-enrolled synthetic machine. It listens on loopback and prints the chosen address.

Run from the extracted relay crate in WSL with a fresh data directory.

```sh
nice -n 19 env CARGO_BUILD_JOBS=2 cargo build --locked --example t6_counterpart
./target/debug/examples/t6_counterpart ./fixture-data 127.0.0.1:0 ea4a6c63e29c520abef5507b132ec5f9954776aebebe7b92421eea691446d22c
```

Set `T6_RELAY_ADDR` to the printed address and `T6_RELAY_DATA` to the Windows path of the fixture data directory. Run the Windows app test.

```powershell
cargo test --locked --lib windows_app_link_resumes_against_the_reviewed_relay -- --ignored --nocapture
```

The test generates a fresh localhost certificate and places a TLS forwarder between the app and the real relay. It checks both durable cursors across a cut, proof and token rotation on resume, filtered output, and terminal revocation on window close. Stop the fixture after the test.
