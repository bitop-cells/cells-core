use super::*;

const GIB8: u64 = 8 * 1024 * 1024 * 1024;

fn h(c: char, n: usize) -> String {
    c.to_string().repeat(n)
}
fn key() -> PortalKey {
    PortalKey::new(&[0x5a; 32])
}
fn b64(n: usize) -> String {
    STANDARD.encode(vec![0x42u8; n])
}
fn cid(c: char) -> String {
    format!("c-{}", h(c, 32))
}
fn bytes_of(v: &Value) -> Vec<u8> {
    serde_json::to_vec(v).unwrap()
}
fn pad(mut body: Vec<u8>, len: usize) -> Vec<u8> {
    body.resize(len, b' ');
    body
}
fn with_field(mut v: Value, ptr: &str, k: &str, val: Value) -> Value {
    v.pointer_mut(ptr)
        .unwrap()
        .as_object_mut()
        .unwrap()
        .insert(k.into(), val);
    v
}
fn claim(command: Command) -> Claim {
    Claim {
        owner: "alice".into(),
        login: h('d', 64),
        request_id: h('c', 32),
        issued_at: 1000,
        ends_at: 1000 + WINDOW,
        command,
    }
}
fn offer(aid: &str, cell: &str, access: &str, expires_at: u64, attached: bool) -> Value {
    json!({"access_id": aid, "agent": "worker-1", "cell_id": cell, "generation": 1, "access": access, "expires_at": expires_at, "attached": attached})
}
fn reply(off: Value, result: Value, at: u64) -> Value {
    json!({"task_owner": "alice", "request_id": h('c', 32), "observed_at": at, "offer": off, "result": result})
}
fn offers_reply(offers: Value, at: u64) -> Value {
    json!({"task_owner": "alice", "request_id": h('c', 32), "observed_at": at, "offers": offers})
}
fn non_canonical_tag(tag: &str) -> String {
    const ALPHA: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = tag.as_bytes().to_vec();
    let pos = ALPHA.iter().position(|&b| b == out[42]).unwrap();
    assert_eq!(pos % 4, 0);
    out[42] = ALPHA[pos + 1];
    String::from_utf8(out).unwrap()
}

#[test]
fn user_actions_and_access_matrix() {
    let (a, b) = (h('a', 32), h('b', 32));
    for (raw, files, term) in [
        (
            json!({"action":"connect_files","access_id":&a,"attachment":&b}),
            true,
            false,
        ),
        (
            json!({"action":"connect_terminal","access_id":&a,"attachment":&b,"rows":24,"cols":80}),
            false,
            true,
        ),
        (
            json!({"action":"resume","access_id":&a,"attachment":&b}),
            true,
            true,
        ),
        (
            json!({"action":"entries","access_id":&a,"attachment":&b,"path":""}),
            true,
            true,
        ),
        (
            json!({"action":"entries","access_id":&a,"attachment":&b,"path":"dir/sub_1"}),
            true,
            true,
        ),
        (
            json!({"action":"file","access_id":&a,"attachment":&b,"path":"dir/a.txt"}),
            true,
            true,
        ),
        (
            json!({"action":"read","access_id":&a,"attachment":&b,"cursor":0}),
            false,
            true,
        ),
        (
            json!({"action":"input","access_id":&a,"attachment":&b,"sequence":1,"data":"AA=="}),
            false,
            true,
        ),
        (
            json!({"action":"resize","access_id":&a,"attachment":&b,"sequence":1,"rows":2,"cols":10}),
            false,
            true,
        ),
        (
            json!({"action":"close","access_id":&a,"attachment":&b}),
            true,
            true,
        ),
    ] {
        let cmd = Command::browser(&bytes_of(&raw)).unwrap();
        assert_eq!(cmd.target(), Some((a.as_str(), b.as_str())));
        assert_eq!(
            (cmd.allowed(Access::Files), cmd.allowed(Access::Terminal)),
            (files, term)
        );
    }
    for raw in [json!({"action":"offers"}), json!({"action":"logout"})] {
        assert!(Command::browser(&bytes_of(&raw)).is_none());
    }
    for cmd in [Command::Offers {}, Command::Logout {}] {
        assert!(
            cmd.target().is_none() && !cmd.allowed(Access::Files) && !cmd.allowed(Access::Terminal)
        );
    }
    let body = bytes_of(&json!({"action":"close","access_id":&a,"attachment":&b}));
    assert!(
        Command::browser(&pad(body.clone(), 8192)).is_some()
            && Command::browser(&pad(body, 8193)).is_none()
    );
}

#[test]
fn canonical_bytes_and_field_bounds() {
    let (a, b) = (h('a', 32), h('b', 32));
    let ok = |v: Value| Command::browser(&bytes_of(&v)).is_some();

    assert!(!ok(
        json!({"action":"close","access_id":&a,"attachment":&a})
    ));
    for bad in [h('a', 31), h('a', 33), h('A', 32), h('g', 32)] {
        assert!(
            !ok(json!({"action":"close","access_id":&bad,"attachment":&b}))
                && !ok(json!({"action":"close","access_id":&a,"attachment":&bad}))
        );
    }
    assert!(ok(
        json!({"action":"input","access_id":&a,"attachment":&b,"sequence":MAX,"data":b64(4096)})
    ));
    for bad in [
        String::new(),
        b64(4097),
        "AB==".into(),
        "AA".into(),
        "AA==\n".into(),
        "-w==".into(),
    ] {
        assert!(!ok(
            json!({"action":"input","access_id":&a,"attachment":&b,"sequence":1,"data":bad})
        ));
    }
    for seq in [0, MAX + 1] {
        assert!(!ok(
            json!({"action":"input","access_id":&a,"attachment":&b,"sequence":seq,"data":"AA=="})
        ));
        assert!(!ok(
            json!({"action":"resize","access_id":&a,"attachment":&b,"sequence":seq,"rows":2,"cols":10})
        ));
    }
    assert!(
        ok(json!({"action":"read","access_id":&a,"attachment":&b,"cursor":MAX}))
            && !ok(json!({"action":"read","access_id":&a,"attachment":&b,"cursor":MAX + 1}))
    );
    for (r, c, want) in [
        (2, 10, true),
        (200, 400, true),
        (1, 10, false),
        (201, 10, false),
        (2, 9, false),
        (2, 401, false),
    ] {
        assert_eq!(
            ok(
                json!({"action":"connect_terminal","access_id":&a,"attachment":&b,"rows":r,"cols":c})
            ),
            want
        );
        assert_eq!(
            ok(
                json!({"action":"resize","access_id":&a,"attachment":&b,"sequence":MAX,"rows":r,"cols":c})
            ),
            want
        );
    }

    let p384 = format!(
        "{}/{}/{}/{}",
        h('a', 96),
        h('b', 96),
        h('c', 96),
        h('d', 93)
    );
    let p385 = format!(
        "{}/{}/{}/{}",
        h('a', 96),
        h('b', 96),
        h('c', 96),
        h('d', 94)
    );
    assert_eq!((p384.len(), p385.len()), (384, 385));
    for good in [
        h('z', 96),
        "_ok/a.b-c_1".into(),
        "a/b/c/d/e/f/g/h".into(),
        p384,
    ] {
        assert!(
            ok(json!({"action":"file","access_id":&a,"attachment":&b,"path":&good}))
                && ok(json!({"action":"entries","access_id":&a,"attachment":&b,"path":&good}))
        );
    }
    assert!(!ok(
        json!({"action":"file","access_id":&a,"attachment":&b,"path":""})
    ));
    for bad in [
        h('z', 97),
        p385,
        "a/b/c/d/e/f/g/h/i".into(),
        "/a".into(),
        "a/".into(),
        "a//b".into(),
        ".".into(),
        "..".into(),
        "a/.env".into(),
        "-f".into(),
        "a b".into(),
    ] {
        assert!(
            !ok(json!({"action":"file","access_id":&a,"attachment":&b,"path":&bad}))
                && !ok(json!({"action":"entries","access_id":&a,"attachment":&b,"path":&bad}))
        );
    }
}

#[test]
fn rejects_positional_duplicate_and_unknown_inputs() {
    let (a, b) = (h('a', 32), h('b', 32));
    for bad in [
        format!(r#"["close","{a}","{b}"]"#),
        format!(r#"{{"action":"close","access_id":"{a}","attachment":"{b}","extra":1}}"#),
        format!(r#"{{"action":"close","action":"close","access_id":"{a}","attachment":"{b}"}}"#),
        format!(r#"{{"action":"close","access_id":"{a}","access_id":"{a}","attachment":"{b}"}}"#),
        format!(r#"{{"action":"read","access_id":"{a}","attachment":"{b}","cursor":-1}}"#),
        format!(
            r#"{{"action":"connect_terminal","access_id":"{a}","attachment":"{b}","rows":"24","cols":80}}"#
        ),
        format!(
            r#"{{"action":"connect_terminal","access_id":"{a}","attachment":"{b}","rows":24.0,"cols":80}}"#
        ),
    ] {
        assert!(Command::browser(bad.as_bytes()).is_none(), "{bad}");
    }

    let k = key();
    let sealed = k
        .seal(&claim(Command::Close {
            access_id: a.clone(),
            attachment: b,
        }))
        .unwrap();
    assert!(
        k.open(&pad(sealed.clone(), 16384), "alice", 1000).is_some()
            && k.open(&pad(sealed.clone(), 16385), "alice", 1000).is_none()
    );

    let v: Value = serde_json::from_slice(&sealed).unwrap();
    let tag = v["tag"].as_str().unwrap();
    for bad in [
        json!([&v["claim"], tag]),
        json!({"claim": ["alice", h('d', 64), h('c', 32), 1000, 1000 + WINDOW, &v["claim"]["command"]], "tag": tag}),
        with_field(v.clone(), "", "extra", json!(1)),
        with_field(v.clone(), "/claim", "extra", json!(1)),
        with_field(v.clone(), "/claim/command", "extra", json!(1)),
    ] {
        assert!(k.open(&bytes_of(&bad), "alice", 1000).is_none());
    }

    let text = String::from_utf8(sealed).unwrap();
    for needle in [
        format!(r#""tag":"{tag}""#),
        r#""owner":"alice""#.into(),
        r#""action":"close""#.into(),
        format!(r#""access_id":"{a}""#),
    ] {
        assert!(text.contains(&needle));
        assert!(
            k.open(
                text.replacen(&needle, &format!("{needle},{needle}"), 1)
                    .as_bytes(),
                "alice",
                1000
            )
            .is_none()
        );
    }
}

#[test]
fn login_binding_and_principal_mismatch() {
    let k = key();
    for cmd in [Command::Offers {}, Command::Logout {}] {
        let sealed = k.seal(&claim(cmd)).unwrap();
        let opened = k.open(&sealed, "alice", 1000).unwrap();
        assert_eq!(
            (opened.owner.as_str(), opened.login, opened.request_id),
            ("alice", h('d', 64), h('c', 32))
        );
        for other in ["bob", "operator", "", "Alice"] {
            assert!(k.open(&sealed, other, 1000).is_none());
        }
    }

    let check_bad = |owner: &str, login: String, req: String| {
        let mut c = claim(Command::Offers {});
        (c.owner, c.login, c.request_id) = (owner.into(), login.clone(), req.clone());
        assert!(k.seal(&c).is_none());
        let raw = json!({"claim": {"owner": owner, "login": login, "request_id": req, "issued_at": 1000, "ends_at": 1000 + WINDOW, "command": {"action": "offers"}}, "tag": b64(32)});
        assert!(k.open(&bytes_of(&raw), owner, 1000).is_none());
    };
    let long_owner = h('a', 33);
    for bad in [
        "",
        "operator",
        "Alice",
        "1alice",
        "../a",
        long_owner.as_str(),
    ] {
        check_bad(bad, h('d', 64), h('c', 32));
    }
    for bad in [h('d', 63), h('d', 65), h('D', 64), h('g', 64)] {
        check_bad("alice", bad, h('c', 32));
    }
    for bad in [h('c', 31), h('c', 33), h('C', 32)] {
        check_bad("alice", h('d', 64), bad);
    }
    assert!(
        k.seal(&claim(Command::ConnectFiles {
            access_id: h('a', 32),
            attachment: h('a', 32)
        }))
        .is_none()
    );
}

#[test]
fn proof_tamper_and_clock_bounds() {
    let k = key();
    let sealed = k
        .seal(&claim(Command::ConnectTerminal {
            access_id: h('a', 32),
            attachment: h('b', 32),
            rows: 24,
            cols: 80,
        }))
        .unwrap();
    assert!(
        PortalKey::new(&[0x5b; 32])
            .open(&sealed, "alice", 1000)
            .is_none()
    );

    let v: Value = serde_json::from_slice(&sealed).unwrap();
    let tag = v["tag"].as_str().unwrap();
    let mut flipped = tag.as_bytes().to_vec();
    flipped[0] = if flipped[0] == b'A' { b'B' } else { b'A' };
    for (ptr, val, principal) in [
        ("/tag", json!(String::from_utf8(flipped).unwrap()), "alice"),
        ("/tag", json!(non_canonical_tag(tag)), "alice"),
        ("/tag", json!(&tag[..43]), "alice"),
        ("/tag", json!(format!("{tag}=")), "alice"),
        ("/tag", json!(""), "alice"),
        ("/claim/owner", json!("bob"), "bob"),
        ("/claim/login", json!(h('e', 64)), "alice"),
        ("/claim/request_id", json!(h('f', 32)), "alice"),
        ("/claim/issued_at", json!(1001), "alice"),
        ("/claim/ends_at", json!(1000 + WINDOW - 1), "alice"),
        ("/claim/command/rows", json!(25), "alice"),
    ] {
        let mut m = v.clone();
        *m.pointer_mut(ptr).unwrap() = val;
        assert!(k.open(&bytes_of(&m), principal, 1000).is_none());
    }

    for (now, want) in [(994, false), (995, true), (1005, true), (1006, false)] {
        assert_eq!(k.open(&sealed, "alice", now).is_some(), want);
    }
    let mut c = claim(Command::Offers {});
    for (issued, ends) in [
        (0, 10),
        (1000, 1000),
        (1000, 1000 + WINDOW + 1),
        (MAX - WINDOW + 1, MAX),
    ] {
        (c.issued_at, c.ends_at) = (issued, ends);
        assert!(!c.timely(issued) && k.seal(&c).is_none());
    }
    for (issued, ends, ok_now, bad_now) in [
        (1, 2, 0, 2),
        (MAX - WINDOW, MAX, MAX - WINDOW, MAX - WINDOW - 6),
        (1000, 1003, 1002, 1003),
    ] {
        (c.issued_at, c.ends_at) = (issued, ends);
        let s = k.seal(&c).unwrap();
        assert!(k.open(&s, "alice", ok_now).is_some() && k.open(&s, "alice", bad_now).is_none());
    }
}

#[test]
fn strict_typed_offers() {
    let c = claim(Command::Offers {});
    let ok_one = |off: Value| c.project(&offers_reply(json!([off]), 1000), 1000).is_some();

    let hi = with_field(
        offer(&h('a', 32), &cid('1'), "terminal", 1000 + WINDOW, false),
        "",
        "generation",
        json!(MAX),
    );
    assert!(ok_one(hi) && ok_one(offer(&h('a', 32), &cid('1'), "files", 1001, true)));
    assert!(!ok_one(json!([
        h('a', 32),
        "worker-1",
        cid('1'),
        1,
        "files",
        1050,
        false
    ])));

    let base = offer(&h('a', 32), &cid('1'), "files", 1050, false);
    let mut missing = base.clone();
    missing.as_object_mut().unwrap().remove("attached");
    assert!(!ok_one(with_field(base.clone(), "", "extra", json!(true))) && !ok_one(missing));
    for (k, v) in [
        ("access_id", json!(h('a', 31))),
        ("access_id", json!(h('A', 32))),
        ("agent", json!("")),
        ("agent", json!("Alice")),
        ("agent", json!("alice")),
        ("agent", json!("operator")),
        ("agent", json!(h('a', 33))),
        ("cell_id", json!(h('1', 32))),
        ("cell_id", json!(format!("c-{}", h('A', 32)))),
        ("cell_id", json!(format!("c-{}", h('1', 31)))),
        ("generation", json!(0)),
        ("generation", json!(MAX + 1)),
        ("generation", json!("1")),
        ("generation", json!(1.0)),
        ("access", json!("Files")),
        ("access", json!("shell")),
        ("expires_at", json!(1000)),
        ("expires_at", json!(1000 + WINDOW + 1)),
        ("expires_at", json!(1050.0)),
        ("attached", json!(1)),
    ] {
        assert!(!ok_one(with_field(base.clone(), "", k, v)));
    }

    assert!(c.project(&offers_reply(json!([]), 1000), 1000).is_some());
    let mk = |n: usize| {
        Value::Array(
            (0..n)
                .map(|i| {
                    let ch = (b'0' + i as u8) as char;
                    offer(&h(ch, 32), &cid(ch), "files", 1050, false)
                })
                .collect(),
        )
    };
    assert!(
        c.project(&offers_reply(mk(MAX_OFFERS), 1000), 1000)
            .is_some()
            && c.project(&offers_reply(mk(MAX_OFFERS + 1), 1000), 1000)
                .is_none()
    );

    let (o1, o2, dup_cell) = (
        offer(&h('1', 32), &cid('1'), "files", 1050, false),
        offer(&h('2', 32), &cid('2'), "files", 1050, false),
        offer(&h('2', 32), &cid('1'), "files", 1050, false),
    );
    assert!(
        c.project(&offers_reply(json!([o1.clone(), o2.clone()]), 1000), 1000)
            .is_some()
    );
    for bad in [
        json!([o2, o1.clone()]),
        json!([o1.clone(), o1.clone()]),
        json!([o1, dup_cell]),
    ] {
        assert!(c.project(&offers_reply(bad, 1000), 1000).is_none());
    }
}

#[test]
fn command_results_validation() {
    let (a, b) = (h('a', 32), h('b', 32));
    let cf = Command::ConnectFiles {
        access_id: a.clone(),
        attachment: b.clone(),
    };
    assert!(
        cf.result_ok(Access::Files, &json!({}))
            && !cf.result_ok(Access::Files, &json!({"x": 1}))
            && !cf.result_ok(Access::Terminal, &json!({}))
    );

    let ct = Command::ConnectTerminal {
        access_id: a.clone(),
        attachment: b.clone(),
        rows: 24,
        cols: 80,
    };
    assert!(
        ct.result_ok(Access::Terminal, &json!({"sequence": 0}))
            && !ct.result_ok(Access::Files, &json!({"sequence": 0}))
    );
    for bad in [
        json!({"sequence": 1}),
        json!({"sequence": 0.0}),
        json!({"sequence": 0, "x": 1}),
    ] {
        assert!(!ct.result_ok(Access::Terminal, &bad));
    }

    let res = Command::Resume {
        access_id: a.clone(),
        attachment: b.clone(),
    };
    assert!(
        res.result_ok(Access::Files, &json!({})) && !res.result_ok(Access::Files, &json!({"x": 1}))
    );
    let chunk = |cur: u64, next: u64, seq: u64, data: String, done: bool| json!({"cursor": cur, "next_cursor": next, "sequence": seq, "data": data, "done": done});
    assert!(res.result_ok(Access::Terminal, &chunk(10, 10, MAX, String::new(), true)));

    let rd = Command::Read {
        access_id: a.clone(),
        attachment: b.clone(),
        cursor: 5,
    };
    assert!(
        rd.result_ok(Access::Terminal, &chunk(5, 16389, 0, b64(16384), false))
            && rd.result_ok(Access::Terminal, &chunk(5, 5, 1, String::new(), true))
    );
    for bad in [
        chunk(6, 6, 0, String::new(), false),
        chunk(5, 7, 0, "AA==".into(), false),
        chunk(5, 6, 0, "AA==".into(), true),
        chunk(5, 16390, 0, b64(16385), false),
        chunk(5, 6, 0, "AB==".into(), false),
        chunk(5, 5, MAX + 1, String::new(), false),
        with_field(chunk(5, 5, 0, String::new(), false), "", "x", json!(1)),
    ] {
        assert!(!rd.result_ok(Access::Terminal, &bad));
    }
    let rd_max = Command::Read {
        access_id: a.clone(),
        attachment: b.clone(),
        cursor: MAX,
    };
    assert!(!rd_max.result_ok(
        Access::Terminal,
        &chunk(MAX, MAX + 1, 0, "AA==".into(), false)
    ));

    let inp = Command::Input {
        access_id: a.clone(),
        attachment: b.clone(),
        sequence: 7,
        data: "AA==".into(),
    };
    let rsz = Command::Resize {
        access_id: a.clone(),
        attachment: b.clone(),
        sequence: 7,
        rows: 24,
        cols: 80,
    };
    for cmd in [&inp, &rsz] {
        assert!(
            cmd.result_ok(Access::Terminal, &json!({"sequence": 7}))
                && !cmd.result_ok(Access::Files, &json!({"sequence": 7}))
        );
        for bad in [
            json!({"sequence": 8}),
            json!({"sequence": 7.0}),
            json!({"sequence": 7, "x": 1}),
        ] {
            assert!(!cmd.result_ok(Access::Terminal, &bad));
        }
    }

    let cls = Command::Close {
        access_id: a.clone(),
        attachment: b.clone(),
    };
    assert!(
        cls.result_ok(Access::Files, &json!({"closed": true}))
            && cls.result_ok(Access::Terminal, &json!({"closed": true}))
    );
    for bad in [
        json!({"closed": false}),
        json!({"closed": 1}),
        json!({"closed": true, "x": 1}),
    ] {
        assert!(!cls.result_ok(Access::Files, &bad));
    }

    let ent = Command::Entries {
        access_id: a.clone(),
        attachment: b.clone(),
        path: String::new(),
    };
    let ok_ent = json!({"entries": [{"name": "a_dir", "kind": "directory", "size": null}, {"name": "b.txt", "kind": "file", "size": GIB8}], "truncated": false});
    assert!(ent.result_ok(Access::Files, &ok_ent) && ent.result_ok(Access::Terminal, &ok_ent));
    let mk_ent = |n: usize| json!({"entries": (0..n).map(|i| json!({"name": format!("f{i:03}"), "kind": "file", "size": 0})).collect::<Vec<_>>(), "truncated": true});
    assert!(
        ent.result_ok(Access::Files, &mk_ent(128)) && !ent.result_ok(Access::Files, &mk_ent(129))
    );
    for bad_list in [
        json!([{"name": "b", "kind": "file", "size": 0}, {"name": "a", "kind": "file", "size": 0}]),
        json!([{"name": "a", "kind": "file", "size": 0}, {"name": "a", "kind": "file", "size": 0}]),
        json!([{"name": "d", "kind": "directory", "extra": 1}]),
        json!([{"name": "d", "kind": "directory", "size": 0}]),
        json!([{"name": "f", "kind": "file", "size": null}]),
        json!([{"name": "f", "kind": "file", "size": GIB8 + 1}]),
        json!([{"name": "f", "kind": "symlink", "size": 0}]),
        json!([{"name": ".dot", "kind": "file", "size": 0}]),
    ] {
        assert!(!ent.result_ok(
            Access::Files,
            &json!({"entries": bad_list, "truncated": false})
        ));
    }
    assert!(
        !ent.result_ok(Access::Files, &json!({"entries": [], "truncated": "false"}))
            && !ent.result_ok(
                Access::Files,
                &json!({"entries": [], "truncated": false, "extra": 1})
            )
    );

    let fil = Command::File {
        access_id: a,
        attachment: b,
        path: "a.txt".into(),
    };
    let fv = |size: u64, trunc: bool, data: String| json!({"size": size, "truncated": trunc, "data": data});
    for good in [
        fv(0, false, String::new()),
        fv(32768, false, b64(32768)),
        fv(32769, true, b64(32768)),
        fv(GIB8, true, b64(32768)),
    ] {
        assert!(fil.result_ok(Access::Files, &good));
    }
    for bad in [
        fv(32768, true, b64(32768)),
        fv(32769, false, b64(32768)),
        fv(2, false, "AA==".into()),
        fv(1, false, "AB==".into()),
        fv(GIB8 + 1, true, b64(32768)),
        with_field(fv(0, false, String::new()), "", "x", json!(1)),
    ] {
        assert!(!fil.result_ok(Access::Files, &bad));
    }
    for cmd in [Command::Offers {}, Command::Logout {}] {
        assert!(
            !cmd.result_ok(Access::Files, &json!({}))
                && !cmd.result_ok(Access::Terminal, &json!({}))
        );
    }
}

#[test]
fn projection_without_leakage() {
    let (a, b) = (h('a', 32), h('b', 32));
    let co = claim(Command::Offers {});
    let off = offer(&a, &cid('1'), "files", 1050, false);
    let projected = co
        .project(&offers_reply(json!([off.clone()]), 1000), 1005)
        .unwrap();
    let obj = projected.as_object().unwrap();
    assert_eq!(
        (obj.len(), &projected),
        (2, &json!({"observed_at": 1000, "offers": [off]}))
    );
    assert!(
        !obj.contains_key("task_owner")
            && !obj.contains_key("request_id")
            && !obj.contains_key("login")
    );

    assert!(
        co.project(&offers_reply(json!([]), 1000), 1006).is_none()
            && co.project(&offers_reply(json!([]), 1006), 1000).is_none()
            && co.project(&json!([]), 1000).is_none()
    );
    for (k, v) in [
        ("task_owner", json!("bob")),
        ("request_id", json!(h('f', 32))),
        ("observed_at", json!(0)),
        ("observed_at", json!(1000.0)),
        ("extra", json!("leak")),
    ] {
        assert!(
            co.project(&with_field(offers_reply(json!([]), 1000), "", k, v), 1000)
                .is_none()
        );
    }
    let mut hi_claim = claim(Command::Offers {});
    (hi_claim.issued_at, hi_claim.ends_at) = (MAX - WINDOW, MAX);
    assert!(
        hi_claim
            .project(&offers_reply(json!([]), MAX - WINDOW + 1), MAX - WINDOW + 1)
            .is_none()
    );

    let ct = claim(Command::ConnectTerminal {
        access_id: a.clone(),
        attachment: b,
        rows: 24,
        cols: 80,
    });
    let att = offer(&a, &cid('1'), "terminal", 1050, true);
    let ok_res = json!({"sequence": 0});
    let proj = ct
        .project(&reply(att.clone(), ok_res.clone(), 1000), 1000)
        .unwrap();
    let pobj = proj.as_object().unwrap();
    assert_eq!(
        (pobj.len(), &proj),
        (
            3,
            &json!({"observed_at": 1000, "offer": &att, "result": &ok_res})
        )
    );
    assert!(
        !pobj.contains_key("task_owner")
            && !pobj.contains_key("request_id")
            && !pobj.contains_key("login")
    );

    for bad in [
        with_field(
            reply(att.clone(), ok_res.clone(), 1000),
            "",
            "extra",
            json!("secret"),
        ),
        reply(
            offer(&a, &cid('1'), "terminal", 1050, false),
            ok_res.clone(),
            1000,
        ),
        reply(
            offer(&h('f', 32), &cid('1'), "terminal", 1050, true),
            ok_res.clone(),
            1000,
        ),
        reply(offer(&a, &cid('1'), "files", 1050, true), ok_res, 1000),
        reply(att, json!({"sequence": 0, "leak": 1}), 1000),
    ] {
        assert!(ct.project(&bad, 1000).is_none());
    }
}

#[test]
fn session_end_and_expiry() {
    let k = key();
    let (a, b) = (h('a', 32), h('b', 32));
    let logout = claim(Command::Logout {});
    assert!(k.open(&k.seal(&logout).unwrap(), "alice", 1000).is_some());
    assert!(
        logout
            .project(&offers_reply(json!([]), 1000), 1000)
            .is_none()
    );
    assert!(
        logout
            .project(
                &reply(offer(&a, &cid('1'), "files", 1050, true), json!({}), 1000),
                1000
            )
            .is_none()
    );

    let mut short = claim(Command::ConnectFiles {
        access_id: a.clone(),
        attachment: b,
    });
    short.ends_at = 1005;
    let sealed = k.seal(&short).unwrap();
    assert!(k.open(&sealed, "alice", 1004).is_some() && k.open(&sealed, "alice", 1005).is_none());
    let att_ok = offer(&a, &cid('1'), "files", 1005, true);
    assert!(
        short
            .project(&reply(att_ok.clone(), json!({}), 1004), 1004)
            .is_some()
    );
    for (r, now) in [
        (reply(att_ok.clone(), json!({}), 1004), 1005),
        (reply(att_ok, json!({}), 1005), 1004),
        (
            reply(offer(&a, &cid('1'), "files", 1006, true), json!({}), 1004),
            1004,
        ),
        (
            reply(offer(&a, &cid('1'), "files", 1004, true), json!({}), 1000),
            1004,
        ),
    ] {
        assert!(short.project(&r, now).is_none());
    }

    let co = claim(Command::Offers {});
    let (stale, live) = (
        offer(&h('1', 32), &cid('1'), "files", 1005, false),
        offer(&h('2', 32), &cid('2'), "files", 1006, false),
    );
    assert_eq!(
        co.project(&offers_reply(json!([stale, live.clone()]), 1000), 1005)
            .unwrap(),
        json!({"observed_at": 1000, "offers": [live]})
    );
    assert!(
        co.project(
            &offers_reply(
                json!([offer(&h('1', 32), &cid('1'), "files", 1000, false)]),
                1000
            ),
            1000
        )
        .is_none()
    );
}

#[test]
fn listing_clamps_to_this_login_and_rejects_backdated_snapshots() {
    let mut c = claim(Command::Offers {});
    c.ends_at = 1012;
    let raw = offers_reply(
        json!([offer(&h('a', 32), &cid('1'), "files", 1100, false)]),
        1000,
    );
    let listed = c.project(&raw, 1000).unwrap();
    assert_eq!(listed["offers"][0]["expires_at"], 1012);
    assert!(c.project(&offers_reply(json!([]), 994), 994).is_none());
}

#[cfg(unix)]
#[test]
fn only_private_unique_proof_files_load() {
    use std::{
        fs,
        os::unix::fs::{PermissionsExt, symlink},
    };
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path().canonicalize().unwrap();
    let p = root.join("portal.key");
    let alias = root.join("alias");
    fs::write(&p, [23; 32]).unwrap();
    let mode = |path: &std::path::Path, n| {
        fs::set_permissions(path, fs::Permissions::from_mode(n)).unwrap()
    };
    mode(&root, 0o700);
    mode(&p, 0o600);
    assert!(PortalKey::load(&p).is_ok());
    symlink(&p, &alias).unwrap();
    assert!(PortalKey::load(&alias).is_err());
    fs::remove_file(&alias).unwrap();
    fs::hard_link(&p, &alias).unwrap();
    assert!(PortalKey::load(&p).is_err());
    fs::remove_file(&alias).unwrap();
    mode(&root, 0o770);
    assert!(PortalKey::load(&p).is_err());
    mode(&root, 0o700);
    mode(&p, 0o644);
    assert!(PortalKey::load(&p).is_err());
    mode(&p, 0o600);
    for len in [0, 31, 33, 1000] {
        fs::write(&p, vec![42; len]).unwrap();
        assert!(PortalKey::load(&p).is_err());
    }
}
