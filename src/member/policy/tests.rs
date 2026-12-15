use super::*;

fn change() -> Change {
    Change {
        observed_at: 990,
        runner: Runner {
            name: "build-1".into(),
            owner: "alice".into(),
            network: "project".into(),
            maximum: 6,
            quota: 3,
            paused: false,
            used: 2,
            revision: 4,
        },
        quota: 5,
        paused: true,
    }
}

fn claim(command: Command) -> Claim {
    Claim {
        principal: "admin-1".into(),
        login: "a".repeat(64),
        request_id: "b".repeat(32),
        issued_at: 1000,
        ends_at: 1005,
        command,
    }
}

fn snapshot() -> Snapshot {
    Snapshot {
        observed_at: 1000,
        runners: vec![Runner {
            quota: 5,
            paused: true,
            revision: 9,
            ..change().runner
        }],
        history: vec![Event {
            runner: "build-1".into(),
            revision: 9,
            at: 1000,
            by: "admin-1".into(),
            previous_quota: 3,
            quota: 5,
            previous_paused: false,
            paused: true,
            used: 2,
            maximum: 6,
        }],
    }
}

fn reply(s: &Snapshot) -> Value {
    json!({"principal":"admin-1","login":"a".repeat(64),"request_id":"b".repeat(32),"snapshot":s})
}

fn changed(v: &Value, path: &str, field: &str, value: Value) -> Value {
    let mut copy = v.clone();
    copy.pointer_mut(path).unwrap()[field] = value;
    copy
}

#[test]
fn browser_accepts_only_a_bounded_named_change() {
    let v = json!(change());
    let mut body = serde_json::to_vec(&v).unwrap();
    body.resize(2048, b' ');
    assert_eq!(Change::browser(&body), Some(change()));
    body.push(b' ');
    assert!(Change::browser(&body).is_none());

    for key in [r#""observed_at":990"#, r#""name":"build-1""#] {
        let duplicate = v.to_string().replace(key, &format!("{key},{key}"));
        assert!(Change::browser(duplicate.as_bytes()).is_none());
    }
    let row = json!(["build-1", "alice", "project", 6, 3, false, 2, 4]);
    for bad in [
        json!([990, v["runner"], 5, true]),
        changed(&v, "", "runner", row),
        changed(&v, "", "principal", json!("admin-1")),
        changed(&v, "", "observed_at", json!(0)),
        changed(&v, "", "quota", json!(5.0)),
        changed(&v, "", "quota", json!(7)),
        changed(&v, "/runner", "extra", json!(0)),
        changed(&v, "/runner", "name", json!("operator")),
        changed(&v, "/runner", "owner", json!("build-1")),
        changed(&v, "/runner", "owner", json!("Alice")),
        changed(&v, "/runner", "network", json!("private")),
        changed(&v, "/runner", "maximum", json!(9)),
        changed(&v, "/runner", "quota", json!(0)),
        changed(&v, "/runner", "revision", json!(MAX + 1)),
    ] {
        assert!(
            Change::browser(bad.to_string().as_bytes()).is_none(),
            "{bad}"
        );
    }
}

#[test]
fn changes_allow_clock_skew_and_require_a_real_feasible_update() {
    let mut c = change();
    assert!(c.valid(985) && c.valid(1020));
    assert!(!c.valid(984) && !c.valid(1021) && !c.valid(u64::MAX));
    c.quota = 3;
    assert!(c.valid(1000)); // Pause only.
    c.paused = false;
    assert!(!c.valid(1000));
    c.runner.used = 5;
    c.quota = 4;
    assert!(!c.valid(1000));
    c.quota = 5;
    assert!(c.valid(1000)); // Recover from usage above the old quota.
}

#[test]
fn snapshot_bounds_rows_and_orders_a_global_history_independent_of_live_limits() {
    let mut s = snapshot();
    let event = s.history.pop().unwrap();
    s.runners = (0..32)
        .map(|i| Runner {
            name: format!("build-{i:02}"),
            maximum: 1,
            quota: 1,
            used: 8,
            revision: 0,
            ..change().runner
        })
        .collect();
    s.history = (1..=20)
        .rev()
        .map(|revision| Event {
            revision,
            at: 1,
            by: "former-admin".into(),
            ..event.clone()
        })
        .collect();
    assert!(s.valid(995) && s.valid(1005));
    assert!(!s.valid(994) && !s.valid(1006));
    s.runners.push(Runner {
        name: "extra".into(),
        ..change().runner
    });
    assert!(!s.valid(1000));
    s.runners.pop().unwrap();
    s.history.insert(
        0,
        Event {
            revision: 21,
            ..event
        },
    );
    assert!(!s.valid(1000));
    s.history.remove(0);
    s.runners.swap(0, 1);
    assert!(!s.valid(1000));
    s.runners[0].name = "build-00".into();
    assert!(!s.valid(1000));
    s.runners.clear();
    assert!(s.valid(1000));
    s.history.swap(0, 1);
    assert!(!s.valid(1000));
    s.history[0].revision = 20;
    assert!(!s.valid(1000));
}

#[test]
fn every_history_entry_must_respect_its_own_bounds() {
    let s = json!(snapshot());
    for (field, value) in [
        ("runner", json!("operator")),
        ("by", json!("operator")),
        ("at", json!(0)),
        ("at", json!(1001)),
        ("revision", json!(0)),
        ("revision", json!(MAX + 1)),
        ("maximum", json!(9)),
        ("previous_quota", json!(0)),
        ("previous_quota", json!(7)),
        ("quota", json!(7)),
        ("used", json!(9)),
    ] {
        let bad = changed(&s, "/history/0", field, value);
        assert!(!Snapshot::deserialize(&bad).unwrap().valid(1000), "{bad}");
    }
}

#[test]
fn proof_binds_the_key_domain_principal_and_exact_command() {
    let key = PortalKey::new(&[42; 32]);
    let c = claim(Command::Apply { change: change() });
    let mut body = key.seal_policy(&c).unwrap();
    let open = |body: &[u8], now| key.open_policy(body, "admin-1", now);
    assert_eq!(open(&body, 995), Some(c.clone()));
    assert!(open(&body, 994).is_none() && open(&body, 1005).is_none());
    assert!(key.open_policy(&body, "alice", 1000).is_none());
    let other = PortalKey::new(&[43; 32]);
    assert!(other.open_policy(&body, "admin-1", 1000).is_none());
    let v: Value = serde_json::from_slice(&body).unwrap();
    assert_eq!(
        v["claim"]["command"],
        json!({"op":"apply","change":change()})
    );
    for domain in [
        "bitop-cells/member-access/v1\0",
        "bitop-cells/member-lifecycle/v1\0",
    ] {
        let mut message = domain.as_bytes().to_vec();
        serde_json::to_writer(&mut message, &c).unwrap();
        let tag = STANDARD.encode(hmac::sign(&key.0, &message).as_ref());
        let wrong_domain = changed(&v, "", "tag", json!(tag));
        assert!(open(wrong_domain.to_string().as_bytes(), 1000).is_none());
    }
    for key in [
        r#""op":"apply""#,
        r#""owner":"alice""#,
        r#""issued_at":1000"#,
    ] {
        let duplicate = v.to_string().replace(key, &format!("{key},{key}"));
        assert!(open(duplicate.as_bytes(), 1000).is_none());
    }
    for bad in [
        json!([v["claim"], v["tag"]]),
        changed(&v, "", "extra", json!(0)),
        changed(&v, "/claim", "login", json!("c".repeat(64))),
        changed(&v, "/claim/command", "extra", json!(true)),
        changed(&v, "/claim/command/change", "quota", json!(4)),
    ] {
        assert!(open(bad.to_string().as_bytes(), 1000).is_none(), "{bad}");
    }
    body.resize(16384, b' ');
    assert_eq!(open(&body, 1004), Some(c));
    body.push(b' ');
    assert!(open(&body, 1004).is_none());
}

#[test]
fn proofs_require_a_bound_login_and_a_short_lifetime() {
    let key = PortalKey::new(&[42; 32]);
    let c = claim(Command::Inspect {});
    let body = key.seal_policy(&c).unwrap();
    assert_eq!(key.open_policy(&body, "admin-1", 1000), Some(c.clone()));
    for (field, value) in [
        ("principal", json!("operator")),
        ("login", json!("A".repeat(64))),
        ("request_id", json!("b".repeat(31))),
        ("issued_at", json!(0)),
        ("issued_at", json!(u64::MAX)),
        ("ends_at", json!(1000)),
        ("ends_at", json!(1006)),
    ] {
        let bad = changed(&json!(c), "", field, value);
        assert!(
            key.seal_policy(&Claim::deserialize(&bad).unwrap())
                .is_none()
        );
    }
    let last = Claim {
        issued_at: MAX - 5,
        ends_at: MAX,
        ..c
    };
    assert!(last.timely(MAX - 1) && !last.timely(MAX));
}

#[test]
fn change_must_be_fresh_at_signing_delivery_and_the_acknowledged_write() {
    let key = PortalKey::new(&[42; 32]);
    let mut edit = change();
    edit.observed_at = 970;
    let c = claim(Command::Apply { change: edit });
    let body = key.seal_policy(&c).unwrap();
    assert!(key.open_policy(&body, "admin-1", 1001).is_none());
    let mut s = snapshot();
    assert_eq!(c.project(&reply(&s), 1000), Some(s.clone()));
    s.observed_at = 1001;
    s.history[0].at = 1001;
    assert!(c.project(&reply(&s), 1000).is_none());
    let late = Claim {
        issued_at: 1001,
        ends_at: 1006,
        ..c
    };
    assert!(key.seal_policy(&late).is_none());
}

#[test]
fn inspect_returns_only_a_fresh_exact_snapshot_bound_to_this_login() {
    let c = claim(Command::Inspect {});
    let s = snapshot();
    let v = reply(&s);
    assert_eq!(c.project(&v, 1004), Some(s));
    assert!(c.project(&v, 1005).is_none());
    let row = json!(["build-1", "alice", "project", 6, 5, true, 2, 9]);
    let event = json!(["build-1", 9, 1000, "admin-1", 3, 5, false, true, 2, 6]);
    for (path, field, value) in [
        ("", "principal", json!("alice")),
        ("", "login", json!("d".repeat(64))),
        ("", "request_id", json!("e".repeat(32))),
        ("", "extra", json!(true)),
        ("/snapshot", "observed_at", json!(1005)),
        ("/snapshot", "extra", json!(0)),
        ("/snapshot", "runners", json!([row])),
        ("/snapshot", "history", json!([event])),
        ("/snapshot/runners/0", "secret", json!(0)),
        ("/snapshot/history/0", "extra", json!(true)),
    ] {
        assert!(c.project(&changed(&v, path, field, value), 1000).is_none());
    }
}

#[test]
fn apply_requires_the_exact_row_and_latest_event_from_one_transaction() {
    let c = claim(Command::Apply { change: change() });
    let inspect = claim(Command::Inspect {});
    let mut s = snapshot();
    let v = reply(&s);
    assert_eq!(c.project(&v, 1000), Some(s.clone()));
    // Each of these is a valid snapshot in isolation.
    let row = "/snapshot/runners/0";
    let event = "/snapshot/history/0";
    for (path, field, value) in [
        ("/snapshot", "runners", json!([])),
        ("/snapshot", "history", json!([])),
        (row, "name", json!("build-2")),
        (row, "owner", json!("bob")),
        (row, "network", json!("internet")),
        (row, "maximum", json!(8)),
        (row, "used", json!(1)),
        (row, "quota", json!(4)),
        (row, "paused", json!(false)),
        (row, "revision", json!(10)),
        (event, "runner", json!("build-2")),
        (event, "revision", json!(8)),
        (event, "at", json!(999)),
        (event, "by", json!("another-admin")),
        (event, "previous_quota", json!(4)),
        (event, "previous_paused", json!(true)),
        (event, "maximum", json!(8)),
        (event, "used", json!(1)),
        (event, "quota", json!(4)),
        (event, "paused", json!(false)),
    ] {
        let bad = changed(&v, path, field, value);
        assert!(inspect.project(&bad, 1000).is_some(), "{bad}");
        assert!(c.project(&bad, 1000).is_none(), "{bad}");
    }
    let mut newer = s.history[0].clone();
    newer.runner = "build-2".into();
    newer.revision = 10;
    s.history.insert(0, newer);
    assert!(c.project(&reply(&s), 1000).is_none());
    s.history.remove(0);
    s.runners[0].revision = 4;
    s.history[0].revision = 4;
    assert!(c.project(&reply(&s), 1000).is_none());
}
