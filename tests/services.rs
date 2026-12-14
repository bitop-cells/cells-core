use cells_core::{
    State,
    service::{Attachment, Grant, Observation},
};

const SRC: Attachment = Attachment {
    owner: "owner",
    plan_sha256: "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
    task: "11111111111111111111111111111111",
    host: "worker-a",
    cell: "c-22222222222222222222222222222222",
    generation: 1,
};
const DST: Attachment = Attachment {
    task: "33333333333333333333333333333333",
    host: "worker-b",
    cell: "c-44444444444444444444444444444444",
    generation: 2,
    ..SRC
};
const ALLOW: Grant = Grant {
    source: SRC,
    destination: DST,
    service: "build",
    port: 8080,
    issued_at: 100,
    expires_at: 160,
};
const HTTP: &[u8] =
    b"GET / HTTP/1.1\r\nHost: build.svc.cells.internal:8080\r\nConnection: close\r\n\r\n";
const DNS: &[u8] = b"\x12\x34\x01\x00\x00\x01\x00\x00\x00\x00\x00\x00\x05build\x03svc\x05cells\x08internal\0\0\x01\0\x01";

fn running(attachment: Attachment<'_>) -> Observation<'_> {
    Observation {
        attachment,
        network: "private",
        state: State::Running,
        expires_at: 160,
        task_active: true,
    }
}

fn denied(g: Grant, src: Observation, dst: Observation, now: u64) {
    assert!(g.fetch(&src, &dst, now, 8080, HTTP).is_none());
    let reply = g.dns(&src, &dst, now, DNS).unwrap();
    assert_eq!(reply.len(), DNS.len());
    assert_eq!(reply[3], 3);
}

#[test]
fn endpoints_are_scoped_and_directional() {
    let a = running(SRC);
    let b = running(DST);
    for host in [SRC.host, DST.host] {
        let dest = Attachment { host, ..DST };
        let grant = Grant {
            destination: dest,
            ..ALLOW
        };
        let target = grant.fetch(&a, &running(dest), 100, 8080, HTTP).unwrap();
        assert_eq!(
            (
                target.grant().destination.host,
                target.grant().destination.cell,
                target.grant().destination.generation,
                target.grant().port,
                target.grant().expires_at
            ),
            (host, DST.cell, 2, 8080, 160)
        );
    }
    denied(ALLOW, b, a, 100);
    for changed in [
        Attachment {
            owner: "other",
            ..DST
        },
        Attachment {
            plan_sha256: "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb",
            ..DST
        },
        Attachment {
            cell: SRC.cell,
            ..DST
        },
        Attachment {
            generation: 0,
            ..DST
        },
        Attachment { task: "", ..DST },
        Attachment { host: "", ..DST },
    ] {
        denied(
            Grant {
                destination: changed,
                ..ALLOW
            },
            a,
            running(changed),
            110,
        );
    }
    for changed in [
        Attachment {
            host: SRC.host,
            ..DST
        },
        Attachment {
            generation: 3,
            ..DST
        },
        Attachment {
            task: SRC.task,
            ..DST
        },
    ] {
        denied(ALLOW, a, running(changed), 110);
    }
}

#[test]
fn dns_never_suffices_to_authorize_a_later_fetch() {
    let a = running(SRC);
    let b = running(DST);
    let reply = ALLOW.dns(&a, &b, 159, DNS).unwrap();
    assert_eq!(&reply[..8], &[0x12, 0x34, 0x85, 0, 0, 1, 0, 1]);
    assert_eq!(&reply[DNS.len() + 6..], &[0, 0, 0, 0, 0, 4, 192, 0, 2, 1]);
    for now in [99, 160, u64::MAX] {
        denied(ALLOW, a, b, now);
    }
    denied(
        Grant {
            expires_at: 401,
            ..ALLOW
        },
        Observation {
            expires_at: 500,
            ..a
        },
        Observation {
            expires_at: 500,
            ..b
        },
        100,
    );
    for src in [true, false] {
        let original = if src { a } else { b };
        for changed in [
            Observation {
                network: "none",
                ..original
            },
            Observation {
                network: "packages",
                ..original
            },
            Observation {
                state: State::Stopped,
                ..original
            },
            Observation {
                state: State::Deleting,
                ..original
            },
            Observation {
                state: State::Deleted,
                ..original
            },
            Observation {
                expires_at: 159,
                ..original
            },
            Observation {
                task_active: false,
                ..original
            },
            Observation {
                attachment: Attachment {
                    generation: 5,
                    ..original.attachment
                },
                ..original
            },
        ] {
            if src {
                denied(ALLOW, changed, b, 110);
            } else {
                denied(ALLOW, a, changed, 110);
            }
        }
    }
}

#[test]
fn dns_rejects_non_questions_and_hidden_names() {
    let ask = |p: &[u8]| ALLOW.dns(&running(SRC), &running(DST), 100, p);
    for i in 0..DNS.len() {
        assert!(ask(&DNS[..i]).is_none());
    }
    for (index, byte) in [
        (2, 128),
        (3, 1),
        (5, 2),
        (7, 1),
        (11, 1),
        (12, 192),
        (12, 64),
        (13, 0),
        (DNS.len() - 1, 2),
    ] {
        let mut q = DNS.to_owned();
        q[index] = byte;
        assert!(ask(&q).is_none());
    }
    let mut q = DNS.to_owned();
    q[13] = b'X';
    assert_eq!(ask(&q).unwrap()[3], 3);
    q[13] = b'B';
    assert_eq!(ask(&q).unwrap()[7], 1);
    q[DNS.len() - 3] = 28;
    assert_eq!(&ask(&q).unwrap()[3..8], &[0, 0, 1, 0, 0]);
}

#[test]
fn never_forward_a_guest_selected_address_or_request_body() {
    let get = |port, req: &[u8]| ALLOW.fetch(&running(SRC), &running(DST), 101, port, req);
    assert!(get(8081, HTTP).is_none());
    let valid = std::str::from_utf8(HTTP).unwrap();
    for (from, to) in [
        ("GET", "POST"),
        ("/", "/private"),
        ("build.", "other."),
        ("8080", "8081"),
        ("Host:", "Host: localhost\r\nHost:"),
        ("Host:", " Host:"),
        ("Host:", "Host :"),
        ("close", "upgrade"),
        ("Connection: close", "Transfer-Encoding: chunked"),
        ("Connection: close", "Content-Length: 1"),
        ("internal", "internal@localhost"),
        ("\r\n", "\n"),
        ("build.svc.cells.internal", "192.0.2.1"),
        ("\r\n\r\n", "\r\n\r\nbody"),
    ] {
        assert!(get(8080, valid.replace(from, to).as_bytes()).is_none());
    }
    assert!(get(8080, &[0; 4097]).is_none());
}

#[cfg(feature = "link")]
#[path = "services/loopback.rs"]
mod loopback;

#[test]
fn query_extensions_and_negative_answers() {
    let ask = |q: &[u8]| ALLOW.dns(&running(SRC), &running(DST), 100, q);
    let mut q = DNS.to_vec();
    q[3] = 0x20;
    q[11] = 1;
    q.extend_from_slice(&[0, 0, 41, 4, 208, 0, 0, 0, 0, 0, 4, 0, 12, 0, 0]);
    let r = ask(&q).unwrap();
    assert_eq!((r[3], r[7], r[11]), (0, 1, 1));
    assert_eq!(&r[r.len() - 11..], &[0, 0, 41, 2, 0, 0, 0, 0, 0, 0, 0]);
    q.pop();
    assert!(ask(&q).is_none());
    let mut q = DNS.to_vec();
    q.push(0);
    assert!(ask(&q).is_none());
    q.pop();
    q[DNS.len() - 3] = 28;
    q.splice(12..12, [1, b'x']);
    assert_eq!(ask(&q).unwrap()[3], 3);
    q.drain(12..20);
    assert_eq!(ask(&q).unwrap()[3], 3);
}

#[test]
fn enforce_grant_and_request_boundaries() {
    let a = Observation {
        expires_at: 450,
        ..running(SRC)
    };
    let b = Observation {
        expires_at: 450,
        ..running(DST)
    };
    for g in [
        Grant {
            port: 1023,
            ..ALLOW
        },
        Grant {
            service: "x.y",
            ..ALLOW
        },
        Grant {
            issued_at: 0,
            ..ALLOW
        },
    ] {
        denied(g, a, b, 100);
    }
    let src = Attachment { owner: "", ..SRC };
    denied(
        Grant {
            source: src,
            ..ALLOW
        },
        running(src),
        b,
        100,
    );
    let g = Grant {
        expires_at: 400,
        ..ALLOW
    };
    let get = |req: &[u8]| g.fetch(&a, &b, 399, 8080, req);
    let valid = std::str::from_utf8(HTTP).unwrap();
    let mut large = valid.replace("Connection: close", "User-Agent: ");
    large.insert_str(large.len() - 4, &"a".repeat(4096 - large.len()));
    assert_eq!(get(large.as_bytes()).unwrap().grant().source, SRC);
    large.insert(large.len() - 4, 'a');
    assert!(get(large.as_bytes()).is_none());
    for invalid in [
        valid.replace("Host: build.svc.cells.internal:8080\r\n", ""),
        valid.replace("Connection: close", "Authorization: secret"),
        valid.replace("GET /", "GET http://build.svc.cells.internal:8080/"),
    ] {
        assert!(get(invalid.as_bytes()).is_none());
    }
}

#[test]
fn no_grant_uses_the_same_negative_response() {
    let a = running(SRC);
    let b = running(DST);
    assert_eq!(
        cells_core::service::denied_dns(DNS),
        ALLOW.dns(&a, &b, 160, DNS)
    );
    let g = Grant {
        port: 1024,
        ..ALLOW
    };
    assert!(
        g.fetch(
            &a,
            &b,
            101,
            1024,
            b"GET / HTTP/1.0\r\nHost: build.svc.cells.internal:1024\r\n\r\n"
        )
        .is_some()
    );
}

#[test]
fn named_route_parsers_do_not_relax_single_plan_authority() {
    use cells_core::service::{dns_for, matches_root};
    assert!(matches_root("build", 8080, 8080, HTTP));
    assert!(!matches_root("build", 8080, 3000, HTTP));
    assert!(!matches_root(
        "build",
        80,
        80,
        b"GET / HTTP/1.1\r\nHost: build.svc.cells.internal:80\r\n\r\n"
    ));
    assert_eq!(dns_for(DNS, Some("build")).unwrap()[7], 1);
    for name in ["build.", "Build", "other", ""] {
        assert_eq!(dns_for(DNS, Some(name)), dns_for(DNS, None));
        assert!(!matches_root(name, 8080, 8080, HTTP));
    }
    let dst = Attachment {
        plan_sha256: &"b".repeat(64),
        ..DST
    };
    denied(
        Grant {
            destination: dst,
            ..ALLOW
        },
        running(SRC),
        running(dst),
        100,
    );
}
