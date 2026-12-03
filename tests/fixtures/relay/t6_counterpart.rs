//! Build as an example in a pristine copy of the reviewed relay crate.
use std::{env, path::PathBuf, sync::Arc};

use relay::store::{ConnectionEdit, MachineIdentity, MachineVersions, Store};
use support_wire::ids::{ConnectionId, Fingerprint, MachineKey};

#[tokio::main]
async fn main() {
    let mut args = env::args().skip(1);
    let data = PathBuf::from(args.next().expect("disposable data directory"));
    let bind = args.next().expect("loopback bind");
    let key = MachineKey::parse(&args.next().expect("fixture machine public key")).unwrap();
    let fingerprint = ring::digest::digest(&ring::digest::SHA256, &key.0);
    let identity = MachineIdentity {
        fingerprint: Fingerprint(fingerprint.as_ref().try_into().unwrap()),
        public_key: key,
    };
    let store = Arc::new(Store::open(data, 30).unwrap());
    let id = ConnectionId([42; 16]);
    store
        .add_connection(id, "Fixture".into(), "".into())
        .unwrap();
    store
        .enroll_machine(id, identity, "".into(), MachineVersions::default())
        .unwrap();
    store
        .edit_connection(
            id,
            ConnectionEdit {
                auto_connect: Some(true),
                ..Default::default()
            },
        )
        .unwrap();
    let (listener, address) = relay::bind(&bind).await.unwrap();
    assert!(address.ip().is_loopback());
    println!("{address}");
    axum::serve(listener, relay::router(store, None))
        .await
        .unwrap();
}
