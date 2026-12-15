//! Metadata for a short-lived synthetic verification. Callers check authorization and Cell state.
use crate::compute::label;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

pub const VERSION: &str = "secret-check-v1";
pub const WORKLOAD: &str = "verify-synthetic-v1";
const MAX: u64 = (1 << 53) - 1;

pub fn key(value: &str) -> bool {
    value.len() == 32
        && value
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

fn valid_label(value: &str) -> bool {
    label(value) && value != "operator"
}

fn object<T: serde::de::DeserializeOwned>(raw: &[u8]) -> Option<T> {
    if raw.len() > 512 || *raw.iter().find(|b| !b.is_ascii_whitespace())? != b'{' {
        return None;
    }
    serde_json::from_slice(raw).ok()
}

#[derive(Debug, Clone, Deserialize, Serialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct Policy {
    pub version: u8,
    pub runner: String,
    pub owner: String,
    pub host: String,
    pub workload: String,
}

impl Policy {
    pub fn parse(raw: &[u8]) -> Option<Self> {
        let p: Self = object(raw)?;
        p.valid().then_some(p)
    }

    fn valid(&self) -> bool {
        self.version == 1
            && self.workload == WORKLOAD
            && self.runner != self.owner
            && valid_label(&self.runner)
            && valid_label(&self.owner)
            && valid_label(&self.host)
    }
}

#[derive(Debug, Clone, Deserialize, Serialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct Approval {
    pub approval_id: String,
    pub runner: String,
    pub workload: String,
    pub cell_id: String,
    pub generation: u64,
    pub expires_at: u64,
    pub valid_until: u64,
}

impl Approval {
    pub fn parse(raw: &[u8]) -> Option<Self> {
        let a: Self = object(raw)?;
        a.valid().then_some(a)
    }

    pub fn valid(&self) -> bool {
        key(&self.approval_id)
            && valid_label(&self.runner)
            && self.workload == WORKLOAD
            && self.cell_id.strip_prefix("c-").is_some_and(key)
            && self.generation == 1
            && (1..=MAX).contains(&self.expires_at)
            && (1..=MAX - 10).contains(&self.valid_until)
            && self.valid_until + 10 <= self.expires_at
    }

    pub fn active(&self, now: u64) -> bool {
        self.valid() && now > 0 && now < self.valid_until && self.valid_until - now <= 60
    }

    pub fn matches(&self, policy: &Policy) -> bool {
        self.valid()
            && policy.valid()
            && self.runner == policy.runner
            && self.workload == policy.workload
    }

    pub fn result(&self, request_id: &str, value: &Value) -> bool {
        if !self.valid() || !key(request_id) || request_id == self.approval_id {
            return false;
        }
        let expected = json!({
            "request_id": request_id,
            "approval": self,
            "outcome": "verified",
        });
        *value == expected
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const ID: &str = "0123456789abcdef0123456789abcdef";
    const CELL: &str = "c-aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
    const REQUEST: &str = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";

    fn policy() -> Policy {
        Policy {
            version: 1,
            runner: "runner-1".into(),
            owner: "team-1".into(),
            host: "host-1".into(),
            workload: WORKLOAD.into(),
        }
    }

    fn approval() -> Approval {
        Approval {
            approval_id: ID.into(),
            runner: "runner-1".into(),
            workload: WORKLOAD.into(),
            cell_id: CELL.into(),
            generation: 1,
            expires_at: 170,
            valid_until: 160,
        }
    }

    #[test]
    fn keys_are_exactly_32_lowercase_hex_digits() {
        assert!(key(ID));
        assert!(!key(&ID[1..]));
        assert!(!key(&format!("{ID}0")));
        assert!(!key(&ID.to_uppercase()));
        assert!(!key(&ID.replace('f', "g")));
        assert!(!key(&ID.replace("ab", "é")));
    }

    fn check_object<T: Serialize + PartialEq + std::fmt::Debug>(
        expected: T,
        parse: fn(&[u8]) -> Option<T>,
        positional: Value,
    ) {
        let value = json!(expected);
        let raw = format!(" \n{value}");
        let mut padded = raw.as_bytes().to_vec();
        padded.resize(512, b' ');
        assert_eq!(parse(&padded), Some(expected));
        padded.push(b' ');
        assert!(parse(&padded).is_none());

        assert!(parse(b" \n").is_none());
        assert!(parse(format!(" {positional}").as_bytes()).is_none());
        assert!(parse(format!("{raw}{{}}").as_bytes()).is_none());
        let duplicate = raw.replacen('{', r#"{"runn\u0065r":"runner-1","#, 1);
        assert!(parse(duplicate.as_bytes()).is_none());
        let mut extra = value.clone();
        extra["extra"] = json!(false);
        assert!(parse(extra.to_string().as_bytes()).is_none());
        for field in value.as_object().unwrap().keys() {
            let mut missing = value.clone();
            missing.as_object_mut().unwrap().remove(field);
            assert!(parse(missing.to_string().as_bytes()).is_none(), "{field}");
        }
    }

    #[test]
    fn only_bounded_objects_with_exact_named_fields_parse() {
        check_object(
            policy(),
            Policy::parse,
            json!([1, "runner-1", "team-1", "host-1", WORKLOAD]),
        );
        check_object(
            approval(),
            Approval::parse,
            json!([ID, "runner-1", WORKLOAD, CELL, 1, 170, 160]),
        );
    }

    #[test]
    fn policy_requires_distinct_principals_and_valid_labels() {
        let long = "a".repeat(33);
        for field in ["runner", "owner", "host"] {
            for bad in ["operator", "Bad", "1host", "a-", "", long.as_str()] {
                let mut p = json!(policy());
                p[field] = json!(bad);
                assert!(Policy::parse(p.to_string().as_bytes()).is_none());
            }
        }
        for (field, bad) in [
            ("version", json!(2)),
            ("version", json!("1")),
            ("runner", json!("team-1")),
            ("workload", json!("other")),
        ] {
            let mut p = json!(policy());
            p[field] = bad;
            assert!(Policy::parse(p.to_string().as_bytes()).is_none());
        }
    }

    #[test]
    fn approval_checks_identity_workload_and_generation() {
        for (field, bad) in [
            ("approval_id", json!(ID.to_uppercase())),
            ("runner", json!("operator")),
            ("runner", json!("runner/1")),
            ("workload", json!("other")),
            ("cell_id", json!(ID)),
            ("cell_id", json!(CELL.replace("c-", "s-"))),
            ("cell_id", json!(format!("c-{}", ID.to_uppercase()))),
            ("generation", json!(0)),
            ("generation", json!(2)),
            ("generation", json!(1.0)),
            ("expires_at", json!(-1)),
            ("valid_until", json!("160")),
        ] {
            let mut a = json!(approval());
            a[field] = bad;
            assert!(Approval::parse(a.to_string().as_bytes()).is_none(), "{a}");
        }
    }

    #[test]
    fn approval_must_end_at_least_ten_seconds_before_the_lease() {
        for (valid_until, expires_at, valid) in [
            (0, 170, false),
            (1, 0, false),
            (1, 11, true),
            (160, 169, false),
            (160, 170, true),
            (160, 171, true),
            (MAX - 10, MAX, true),
            (MAX - 9, MAX, false),
            (160, MAX + 1, false),
            (u64::MAX, MAX, false),
            (1, u64::MAX, false),
        ] {
            let a = Approval {
                valid_until,
                expires_at,
                ..approval()
            };
            assert_eq!(a.valid(), valid, "{a:?}");
            let raw = serde_json::to_vec(&a).unwrap();
            assert_eq!(Approval::parse(&raw).is_some(), valid, "{a:?}");
        }
    }

    #[test]
    fn active_requires_one_to_sixty_seconds_remaining() {
        let mut a = approval();
        assert!(!a.active(99));
        assert!(a.active(100));
        assert!(a.active(159));
        assert!(!a.active(160));
        assert!(!a.active(161));
        assert!(!a.active(u64::MAX));
        a.valid_until = 60;
        assert!(!a.active(0));
        assert!(a.active(1));
        a.generation = 2;
        assert!(!a.active(1));
    }

    #[test]
    fn approval_is_bound_to_the_policy_runner_and_workload() {
        let a = approval();
        let mut p = policy();
        assert!(a.matches(&p));
        p.runner = "runner-10".into();
        assert!(!a.matches(&p));
        p = policy();
        p.workload = "other".into();
        assert!(!a.matches(&p));
        p = policy();
        p.owner = p.runner.clone();
        assert!(!a.matches(&p));
    }

    #[test]
    fn result_accepts_only_the_exact_verified_metadata() {
        let a = approval();
        let reply = json!({
            "request_id": REQUEST,
            "approval": {
                "approval_id": ID,
                "runner": "runner-1",
                "workload": "verify-synthetic-v1",
                "cell_id": CELL,
                "generation": 1,
                "expires_at": 170,
                "valid_until": 160,
            },
            "outcome": "verified",
        });
        assert!(a.result(REQUEST, &reply));
        assert!(!a.result("cccccccccccccccccccccccccccccccc", &reply));
        for request_id in [ID, "bad"] {
            let mut changed = reply.clone();
            changed["request_id"] = json!(request_id);
            assert!(!a.result(request_id, &changed));
        }
        for field in ["request_id", "approval", "outcome"] {
            let mut changed = reply.clone();
            changed.as_object_mut().unwrap().remove(field);
            assert!(!a.result(REQUEST, &changed));
        }
        for (field, bad) in [("outcome", json!("ok")), ("extra", Value::Null)] {
            let mut changed = reply.clone();
            changed[field] = bad;
            assert!(!a.result(REQUEST, &changed));
        }
        for (field, bad) in [
            ("approval_id", json!(REQUEST)),
            ("runner", json!("runner-2")),
            ("workload", json!("other")),
            ("cell_id", json!(format!("c-{ID}"))),
            ("generation", json!(2)),
            ("expires_at", json!(171)),
            ("valid_until", json!(159)),
            ("extra", json!(true)),
        ] {
            let mut changed = reply.clone();
            changed["approval"][field] = bad;
            assert!(!a.result(REQUEST, &changed));
        }
        let invalid = Approval { generation: 2, ..a };
        let mut echoed = reply;
        echoed["approval"] = json!(invalid);
        assert!(!invalid.result(REQUEST, &echoed));
    }
}
