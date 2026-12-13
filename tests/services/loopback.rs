//! Socket evidence for the policy only. A disposable CA and two independent
//! directories stand in for pinned hosts. No production controller credentials.
use super::*;
use cells_core::link;
use std::{
    fs,
    io::{Read, Write},
    net::{TcpListener, TcpStream, UdpSocket},
    path::PathBuf,
    thread,
    time::Duration,
};
const LIMIT: Duration = Duration::from_secs(4);

fn answer_dns(grant: Grant, src: Observation, dst: Observation) -> Vec<u8> {
    let server = UdpSocket::bind(("127.0.0.1", 0)).unwrap();
    let guest = UdpSocket::bind(("127.0.0.1", 0)).unwrap();
    guest.connect(server.local_addr().unwrap()).unwrap();
    server.connect(guest.local_addr().unwrap()).unwrap();
    guest.set_read_timeout(Some(LIMIT)).unwrap();
    server.set_read_timeout(Some(LIMIT)).unwrap();
    guest.send(DNS).unwrap();
    let mut buf = [0; 512];
    let size = server.recv(&mut buf).unwrap();
    let reply = grant.dns(&src, &dst, 101, &buf[..size]).unwrap();
    server.send(&reply).unwrap();
    let size = guest.recv(&mut buf).unwrap();
    buf[..size].to_vec()
}

fn request(listener: &TcpListener, bytes: &[u8]) -> TcpStream {
    let mut socket = TcpStream::connect_timeout(&listener.local_addr().unwrap(), LIMIT).unwrap();
    socket.set_read_timeout(Some(LIMIT)).unwrap();
    socket.write_all(bytes).unwrap();

    socket
}

fn receive(listener: &TcpListener) -> (TcpStream, Vec<u8>) {
    let (mut socket, _) = listener.accept().unwrap();
    socket.set_read_timeout(Some(LIMIT)).unwrap();
    let mut bytes = Vec::new();
    // Force segmented reads without relying on TCP packet timing.
    while !bytes.ends_with(b"\r\n\r\n") {
        assert!(bytes.len() < 4096);
        let mut part = [0; 7];
        let n = socket.read(&mut part).unwrap();
        assert!(n > 0);
        bytes.extend_from_slice(&part[..n]);
    }
    (socket, bytes)
}

#[test]
#[ignore = "tests/link_rotation.sh creates ephemeral mTLS identities"]
fn dns_and_get_with_reauthorization_at_destination() {
    let dir = PathBuf::from(std::env::var_os("CELLS_LINK_FIXTURE").unwrap());
    let gateway = TcpListener::bind(("127.0.0.1", 0)).unwrap();
    let relay = TcpListener::bind(("127.0.0.1", 0)).unwrap();
    let target = TcpListener::bind(("127.0.0.1", 0)).unwrap();
    let client = tempfile::tempdir().unwrap();
    let server = tempfile::tempdir().unwrap();
    for (path, name) in [(client.path(), "old"), (server.path(), "controller")] {
        for (src, dst) in [
            ("ca.der".to_owned(), "ca.der"),
            (format!("{name}.der"), "cert.der"),
            (format!("{name}.key.der"), "key.der"),
        ] {
            fs::copy(dir.join(src), path.join(dst)).unwrap();
        }
    }
    fs::copy(dir.join("controller.der"), client.path().join("server.der")).unwrap();
    fs::write(
        client.path().join("endpoint"),
        relay.local_addr().unwrap().to_string(),
    )
    .unwrap();
    let pin = fs::read(dir.join("old.der")).unwrap();
    let config = link::server(server.path()).unwrap();
    let port = gateway.local_addr().unwrap().port();
    let grant = Grant { port, ..ALLOW };
    let a = running(SRC);
    let b = running(DST);
    let http = format!(
        "GET / HTTP/1.1\r\nHost: build.svc.cells.internal:{port}\r\nUser-Agent: private-fixture\r\n\r\n"
    );
    assert_eq!(answer_dns(grant, a, b)[7], 1);
    let cancelled = Observation {
        task_active: false,
        ..b
    };
    assert_eq!(answer_dns(grant, a, cancelled)[3], 3);

    // This one-grant fixture maps the exact destination tuple to one
    // ephemeral loopback socket. Only the scoped action crosses TLS.
    for (current, now, expected) in [
        (b, 102, true),
        (cancelled, 103, false),
        (
            Observation {
                attachment: Attachment {
                    generation: 3,
                    ..DST
                },
                ..b
            },
            104,
            false,
        ),
        (b, 160, false),
        (b, 105, false), // altered frame
        (b, 106, false), // source withdrawn before dispatch
        (b, 107, false), // cancelled while fetching
        (b, 108, false), // another CA-valid client
    ] {
        let identity = if now == 108 { "unrelated" } else { "old" };
        for file in ["der", "key.der"] {
            fs::copy(
                dir.join(format!("{identity}.{file}")),
                client
                    .path()
                    .join(if file == "der" { "cert.der" } else { "key.der" }),
            )
            .unwrap();
        }
        let mut guest = request(&gateway, http.as_bytes());
        let (mut incoming, bytes) = receive(&gateway);
        let action = grant.fetch(&a, &b, 101, port, &bytes).unwrap();
        let config = config.clone();
        let stream = thread::scope(|scope| {
            let accept = scope.spawn(|| link::accept(config, relay.accept().unwrap().0).unwrap());
            let mut tx = link::connect(client.path()).unwrap();
            tx.sock.set_read_timeout(Some(LIMIT)).unwrap();
            let (mut rx, peer) = accept.join().unwrap();
            const DENIED: &str = "HTTP/1.0 403 Forbidden\r\n\r\n";
            if peer != pin {
                assert_eq!(now, 108);
                return DENIED.to_owned();
            }
            let mut wire = action.wire();
            if now == 105 {
                wire.push(' ');
            }
            link::send(&mut tx, &wire).unwrap();
            let key: String = link::read(&mut rx, 2048).unwrap();
            let source = Observation {
                task_active: now != 106,
                ..a
            };
            let allowed = |obs: &Observation| {
                grant
                    .permitted(&source, obs, now)
                    .is_some_and(|fresh| fresh.wire() == key)
            };
            if allowed(&current) {
                let mut upstream = request(&target, b"GET / HTTP/1.0\r\n\r\n");
                let (mut app, request) = receive(&target);
                assert_eq!(request, b"GET / HTTP/1.0\r\n\r\n");
                app.write_all(b"HTTP/1.0 200 OK\r\nContent-Length: 2\r\n\r\nok")
                    .unwrap();
                drop(app);
                let mut reply = String::new();
                Read::by_ref(&mut upstream)
                    .take(128)
                    .read_to_string(&mut reply)
                    .unwrap();
                let end = if now == 107 { cancelled } else { current };
                link::send(
                    &mut rx,
                    &if allowed(&end) {
                        reply.as_str()
                    } else {
                        DENIED
                    },
                )
                .unwrap();
            } else {
                link::send(&mut rx, &"HTTP/1.0 403 Forbidden\r\n\r\n").unwrap();
            }
            link::read::<String>(&mut tx, 256).unwrap()
        });
        incoming.write_all(stream.as_bytes()).unwrap();
        drop(incoming);
        let mut response = String::new();
        guest.read_to_string(&mut response).unwrap();
        assert_eq!(
            response,
            if expected {
                "HTTP/1.0 200 OK\r\nContent-Length: 2\r\n\r\nok"
            } else {
                "HTTP/1.0 403 Forbidden\r\n\r\n"
            }
        );
    }
}
