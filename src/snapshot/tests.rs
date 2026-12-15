use super::*;

const SNAP: &str = "s-44aabbcc44aabbcc44aabbcc44aabbcc";
const CELL: &str = "c-88aabbcc88aabbcc88aabbcc88aabbcc";
const FIRST: &str = "00000000000000000000000000000001";
const SECOND: &str = "00000000000000000000000000000002";

fn save() -> Save {
    Save {
        snapshot_id: SNAP.into(),
        revision: 1,
        cell_id: CELL.into(),
        generation: 2,
        expires_at: 101,
    }
}

fn saved() -> Slot {
    Slot {
        snapshot_id: SNAP.into(),
        revision: 2,
        source: Some(Image {
            cell_id: CELL.into(),
            generation: 2,
            sha256: "ab".repeat(32),
            size_mib: 1024,
            created_at: 100,
            expires_at: 1900,
        }),
        last_request_id: Some(FIRST.into()),
    }
}

#[test]
fn policy_binds_one_owner_and_runner_to_the_slot() {
    let p = json!({
        "version": 1, "snapshot_id": SNAP,
        "runner": "build", "owner": "developer", "host": "worker"
    });
    assert_eq!(json!(Policy::parse(p.to_string().as_bytes()).unwrap()), p);
    for (k, v) in [
        ("version", json!(2)),
        ("snapshot_id", json!(SNAP.replace('a', "A"))),
        ("runner", json!("developer")),
        ("owner", json!("operator")),
        ("host", json!("../worker")),
        ("path", json!("/work")),
    ] {
        let mut bad = p.clone();
        bad[k] = v;
        assert!(Policy::parse(bad.to_string().as_bytes()).is_none(), "{k}");
    }
}

#[test]
fn requests_are_closed_bounded_objects_with_opposite_revision_parity() {
    let bytes = serde_json::to_vec(&save()).unwrap();
    assert_eq!(Save::parse(&bytes), Some(save()));
    for (k, v) in [
        ("snapshot_id", json!(CELL)),
        ("cell_id", json!(SNAP)),
        ("revision", json!(2)),
        ("revision", json!(MAX)),
        ("generation", json!(0)),
        ("generation", json!(MAX)),
        ("expires_at", json!(0)),
        ("expires_at", json!(MAX + 1)),
        ("sha256", json!("ab".repeat(32))),
    ] {
        let mut bad = json!(save());
        bad[k] = v;
        assert!(Save::parse(bad.to_string().as_bytes()).is_none(), "{k}");
    }
    let raw = json!({"snapshot_id":SNAP,"revision":2}).to_string();
    assert!(Select::parse(format!("{raw:512}").as_bytes()).is_some());
    assert!(Select::parse(format!("{raw:513}").as_bytes()).is_none());
    assert!(Select::parse(raw.replace('{', "{\"revision\":2,").as_bytes()).is_none());
    assert!(Select::parse(json!([SNAP, 2]).to_string().as_bytes()).is_none());
    let extra = json!({"snapshot_id":SNAP,"revision":2,"cell_id":CELL});
    assert!(Select::parse(extra.to_string().as_bytes()).is_none());
    for rev in [0, 1, 3, MAX + 1] {
        let bad = json!({"snapshot_id":SNAP,"revision":rev});
        assert!(Select::parse(bad.to_string().as_bytes()).is_none());
    }
}

#[test]
fn checked_slot_requires_explicit_state_and_valid_image_metadata() {
    let empty = json!({"snapshot_id":SNAP,"revision":1,"source":null,"last_request_id":null});
    let mut slot = Slot::checked(&empty, SNAP).unwrap();
    for k in ["source", "last_request_id"] {
        let mut missing = empty.clone();
        missing.as_object_mut().unwrap().remove(k);
        assert!(Slot::checked(&missing, SNAP).is_none());
    }
    slot.last_request_id = Some(FIRST.into());
    assert!(!slot.valid());
    slot.revision = 2;
    assert!(!slot.valid());
    let obj = json!(saved());
    assert_eq!(Slot::checked(&obj, SNAP), Some(saved()));
    assert!(Slot::checked(&obj, &SNAP.replace('4', "5")).is_none());
    for (k, v) in [
        ("cell_id", json!(SNAP)),
        ("generation", json!(MAX)),
        ("sha256", json!("AB".repeat(32))),
        ("sha256", json!("ab".repeat(31))),
        ("size_mib", json!(1023)),
        ("created_at", json!(u64::MAX)),
        ("expires_at", json!(1901)),
        ("path", json!("/work")),
    ] {
        let mut bad = obj.clone();
        bad["source"][k] = v;
        assert!(Slot::checked(&bad, SNAP).is_none(), "{k}");
    }
    let mut image = saved().source.unwrap();
    for (created, valid) in [
        (0, false),
        (MAX - RETENTION, true),
        (MAX - RETENTION + 1, false),
    ] {
        image.created_at = created;
        image.expires_at = created + RETENTION;
        assert_eq!(image.valid(), valid);
    }
}

#[test]
fn save_receipt_binds_the_exact_source_and_precedes_lease_expiry() {
    let mut slot = saved();
    let mut c = save();
    assert!(slot.confirms_save(&c, FIRST));
    assert!(!slot.confirms_save(&c, SECOND));
    c.expires_at = 100;
    assert!(!slot.confirms_save(&c, FIRST));
    c = save();
    c.cell_id = CELL.replace('8', "7");
    assert!(!slot.confirms_save(&c, FIRST));
    c = save();
    c.generation += 1;
    assert!(!slot.confirms_save(&c, FIRST));
    slot.revision = 4;
    assert!(!slot.confirms_save(&save(), FIRST));
    slot.revision = 3;
    assert!(!slot.valid());
}

#[test]
fn final_save_leaves_room_to_delete_even_an_expired_image() {
    let mut slot = saved();
    let mut c = save();
    c.revision = MAX - 2;
    slot.revision = MAX - 1;
    assert!(slot.confirms_save(&c, FIRST));
    let mut select = Select {
        snapshot_id: SNAP.into(),
        revision: MAX - 1,
    };
    assert!(!slot.confirms_delete(&select, FIRST));
    slot.revision = MAX;
    slot.source = None;
    slot.last_request_id = Some(SECOND.into());
    assert!(slot.confirms_delete(&select, SECOND));
    assert!(!slot.confirms_delete(&select, FIRST));
    slot.last_request_id = Some("bad".into());
    assert!(!slot.confirms_delete(&select, "bad"));
    slot.last_request_id = Some(SECOND.into());
    select.snapshot_id = SNAP.replace('4', "5");
    assert!(!slot.confirms_delete(&select, SECOND));
    slot.last_request_id = None;
    assert!(!slot.valid());
}
