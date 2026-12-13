//! Real handshakes with disposable credentials. Run via ./check or tests/link_rotation.sh.
#![cfg(feature = "link")]

use cells_core::link;
use std::{
    fs,
    net::TcpListener,
    path::{Path, PathBuf},
    thread,
    time::SystemTime,
};

fn endpoint(fixture: &Path, name: &str) -> tempfile::TempDir {
    let dir = tempfile::tempdir().unwrap();
    for (source, dest) in [
        ("ca.der".into(), "ca.der"),
        ("controller.der".into(), "server.der"),
        (format!("{name}.der"), "cert.der"),
        (format!("{name}.key.der"), "key.der"),
    ] {
        fs::copy(fixture.join(source), dir.path().join(dest)).unwrap();
    }
    dir
}

fn schedule(dir: &Path, name: &str, at: u64, leaf: &[u8]) {
    let calendar = serde_json::json!({name: [[at, leaf]]});
    fs::write(dir.join("rotation.json"), calendar.to_string()).unwrap();
}

// accept authenticates the CA. Authorize the returned DER against the worker's pin
// before exchanging a frame. Every case must complete a fresh TLS handshake.
fn admitted(controller: &Path, worker: &Path, initial: &[u8]) -> bool {
    let listener = TcpListener::bind(("127.0.0.1", 0)).unwrap();
    fs::write(
        worker.join("endpoint"),
        listener.local_addr().unwrap().to_string(),
    )
    .unwrap();
    let config = link::server(controller).unwrap();
    let server = thread::spawn(move || link::accept(config, listener.accept().unwrap().0).unwrap());
    let mut client = link::connect(worker).unwrap();
    let (mut server, peer) = server.join().unwrap();
    if !link::pinned(controller, "worker", initial, &peer).unwrap() {
        return false;
    }
    link::send(&mut client, &"probe").unwrap();
    assert_eq!(link::read::<String>(&mut server, 64).unwrap(), "probe");
    true
}

#[test]
#[ignore = "tests/link_rotation.sh generates the ephemeral CA and keys"]
fn worker_key_rotation_across_fresh_handshakes() {
    let fixture = PathBuf::from(std::env::var_os("CELLS_LINK_FIXTURE").unwrap());
    let controller = endpoint(&fixture, "controller");
    let old = endpoint(&fixture, "old");
    let new = endpoint(&fixture, "new");
    let unrelated = endpoint(&fixture, "unrelated");
    let initial = fs::read(fixture.join("old.der")).unwrap();
    let replacement = fs::read(fixture.join("new.der")).unwrap();
    let now = SystemTime::now()
        .duration_since(SystemTime::UNIX_EPOCH)
        .unwrap()
        .as_secs();
    let probe = |worker: &tempfile::TempDir| admitted(controller.path(), worker.path(), &initial);

    schedule(controller.path(), "worker", now + 3600, &replacement);
    assert!(probe(&old));
    assert!(!probe(&new));

    // A scheduled public leaf alone cannot rotate the signing key.
    let staged = endpoint(&fixture, "old");
    schedule(staged.path(), "cert", now, &replacement);
    fs::write(staged.path().join("endpoint"), "127.0.0.1:0").unwrap();
    let mismatch = link::connect(staged.path()).err().unwrap();
    assert_eq!(
        mismatch.to_string(),
        rustls::Error::InconsistentKeys(rustls::InconsistentKeys::KeyMismatch).to_string()
    );

    fs::copy(fixture.join("new.key.der"), staged.path().join("key.der")).unwrap();
    schedule(controller.path(), "worker", now, &replacement);
    assert!(probe(&old));
    assert!(probe(&staged));
    assert!(!probe(&unrelated));

    // Backdate activation to exhaust the one-hour overlap without sleeping.
    schedule(controller.path(), "worker", now - 3600, &replacement);
    assert!(!probe(&old));
    assert!(probe(&staged));
    assert!(!probe(&unrelated));
}
