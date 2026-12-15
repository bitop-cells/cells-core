use super::*;

const DISK: &str = "v-44aabbcc44aabbcc44aabbcc44aabbcc";
const CELL: &str = "c-88aabbcc88aabbcc88aabbcc88aabbcc";
const FIRST: &str = "00000000000000000000000000000001";
const SECOND: &str = "00000000000000000000000000000002";

fn status() -> Volume {
    Volume {
        volume_id: DISK.into(),
        size_mib: MIB,
        revision: 1,
        attached_to: None,
        clean: true,
        last_request_id: None,
    }
}

fn change() -> Change {
    Change {
        volume_id: DISK.into(),
        revision: 1,
        cell_id: CELL.into(),
        generation: 2,
        expires_at: 1777777788,
    }
}

#[test]
fn operator_policy_has_one_owner_and_no_paths() {
    let p =
        json!({"version":1,"volume_id":DISK,"runner":"build","owner":"developer","host":"worker"});
    assert_eq!(json!(Policy::parse(p.to_string().as_bytes()).unwrap()), p);
    for (k, v) in [
        ("runner", json!("developer")),
        ("owner", json!("operator")),
        ("runner", json!("")),
        ("host", json!("../worker")),
        ("version", json!(2)),
        ("volume_id", json!(CELL)),
        ("volume_id", json!(DISK.to_uppercase())),
        ("path", json!("/work")),
    ] {
        let mut bad = p.clone();
        bad[k] = v;
        assert!(Policy::parse(bad.to_string().as_bytes()).is_none(), "{k}");
    }
    let raw = p.to_string().replace("{", "{\"version\":1,");
    assert!(Policy::parse(raw.as_bytes()).is_none());
    let pos = json!([1, DISK, "build", "developer", "worker"]);
    assert!(Policy::parse(pos.to_string().as_bytes()).is_none());
}

#[test]
fn strict_request_identifies_both_resources_and_current_versions() {
    let c = change();
    assert_eq!(
        Change::parse(&serde_json::to_vec(&c).unwrap()),
        Some(c.clone())
    );
    for (k, v) in [
        ("name", json!("foo")),
        ("revision", json!(0)),
        ("revision", json!(MAX)),
        ("cell_id", json!(DISK)),
        ("generation", json!(MAX)),
        ("generation", json!(0)),
        ("expires_at", json!(0)),
        ("expires_at", json!(MAX + 1)),
        ("host", json!("worker")),
        ("volume_id", json!("v-4")),
        ("runner", json!("build")),
    ] {
        let mut obj = json!(&c);
        obj[k] = v;
        assert!(Change::parse(obj.to_string().as_bytes()).is_none(), "{k}");
    }
    let raw = json!(c).to_string();
    assert!(Change::parse(raw.replace("{", "{\"revision\":1,").as_bytes()).is_none());
    assert!(Change::parse(format!("{}{}", " ".repeat(513), raw).as_bytes()).is_none());
    assert!(Change::parse(json!([DISK, 1, CELL, 2, 1777777788]).to_string().as_bytes()).is_none());
    for a in [Action::Attach, Action::Detach] {
        assert_eq!(Action::parse(a.name()), Some(a));
    }
    assert!(Action::parse("format").is_none());
}

#[test]
fn checked_state_requires_explicit_attachment_and_receipt_fields() {
    let v = status();
    let obj = json!(&v);
    assert_eq!(Volume::checked(&obj, DISK), Some(v.clone()));
    assert!(Volume::checked(&obj, &DISK.replace('4', "5")).is_none());
    for k in obj.as_object().unwrap().keys() {
        let mut missing = obj.clone();
        missing.as_object_mut().unwrap().remove(k);
        assert!(Volume::checked(&missing, DISK).is_none(), "{k}");
    }
    for (k, bad) in [
        ("revision", json!(2)),
        ("size_mib", json!(65)),
        ("attached_to", json!(CELL)),
        ("clean", json!(false)),
        ("last_request_id", json!(FIRST)),
        ("operator", json!("admin")),
    ] {
        let mut invalid = obj.clone();
        invalid[k] = bad;
        assert!(Volume::checked(&invalid, DISK).is_none(), "{k}");
    }
}

#[test]
fn exclusivity_and_positive_confirmation_need_exact_target_and_receipt() {
    let mut v = status();
    let mut c = change();
    assert!(v.permits(Action::Attach, &c));
    assert!(!v.permits(Action::Detach, &c));
    assert!(!v.confirms(Action::Attach, &c, FIRST));
    v.revision += 1;
    v.attached_to = Some(c.cell_id.clone());
    v.last_request_id = Some(FIRST.into());
    assert!(v.confirms(Action::Attach, &c, FIRST));
    assert!(!v.confirms(Action::Attach, &c, SECOND));
    assert!(!v.confirms(Action::Detach, &c, FIRST));
    assert!(!v.permits(Action::Detach, &c));
    c.revision = 2;
    assert!(v.permits(Action::Detach, &c));
    assert!(!v.permits(Action::Attach, &c));
    let mut other = c.clone();
    other.cell_id = CELL.replace('8', "7");
    assert!(!v.permits(Action::Detach, &other));
    v.clean = false;
    assert!(!v.permits(Action::Detach, &c));
    v.attached_to = None;
    v.revision += 1;
    v.last_request_id = Some(SECOND.into());
    assert!(v.valid()); // Quarantined after a forced stop.
    assert!(!v.confirms(Action::Detach, &c, SECOND));
    let mut next = c.clone();
    next.revision = 3;
    assert!(!v.permits(Action::Attach, &next));
    v.clean = true;
    assert!(v.confirms(Action::Detach, &c, SECOND));
    assert!(v.permits(Action::Attach, &next));
    next.revision = u64::MAX;
    assert!(!v.confirms(Action::Attach, &next, SECOND));
}
