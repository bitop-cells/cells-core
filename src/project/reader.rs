//! Short-lived grants for reading a project's cells.
use serde::{Deserialize, Serialize};

pub const PATH: &str = "/v1/project/cells";
const MAX_TIMESTAMP: u64 = (1 << 53) - 1;

/// Lowercase hexadecimal SHA-256 digest of the credential's DER encoding.
pub fn fingerprint(s: &str) -> bool {
    s.len() == 64
        && s.bytes()
            .all(|b| b.is_ascii_digit() || matches!(b, b'a'..=b'f'))
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(deny_unknown_fields)]
pub struct Grant {
    pub credential_id: String,
    pub project: super::Project,
    /// Exclusive expiration time in Unix seconds.
    pub expires_at: u64,
}

impl Grant {
    pub fn valid(&self) -> bool {
        let members = &self.project.members;
        fingerprint(&self.credential_id)
            && self.project.valid()
            && !members.is_empty()
            && members.is_sorted_by(|a, b| a.name.as_bytes() < b.name.as_bytes())
            && (1..=MAX_TIMESTAMP).contains(&self.expires_at)
    }

    pub fn active(&self, now: u64) -> bool {
        self.valid() && now > 0 && now < self.expires_at && self.expires_at - now <= 900
    }

    /// Parse and validate the grant. Check freshness separately with `active`.
    pub fn parse(raw: &[u8]) -> Option<Self> {
        if raw.len() > 4096 {
            return None;
        }
        // Decode the original bytes so duplicate keys cannot be lost in a Value.
        let grant: Self = serde_json::from_slice(raw).ok()?;
        if !grant.valid() {
            return None;
        }
        // Serde also accepts positional structs. Require named fields at every level.
        let value: serde_json::Value = serde_json::from_slice(raw).ok()?;
        let members = value.get("project")?.get("members")?.as_array()?;
        members
            .iter()
            .all(serde_json::Value::is_object)
            .then_some(grant)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::project::{Member, Project};
    use serde_json::{Value, json};

    fn grant() -> Grant {
        Grant {
            credential_id: "0123456789abcdef".repeat(4),
            project: Project {
                name: "demo".into(),
                revision: 1,
                members: vec![
                    Member {
                        name: "db-10".into(),
                        cell_id: format!("c-{}", "b".repeat(32)),
                    },
                    Member {
                        name: "db-2".into(),
                        cell_id: format!("c-{}", "a".repeat(32)),
                    },
                ],
            },
            expires_at: 1000,
        }
    }

    #[test]
    fn only_lowercase_sha256_hex_is_a_fingerprint() {
        let id = grant().credential_id;
        assert!(fingerprint(&id));
        assert!(fingerprint(&"0".repeat(64)));
        for bad in [
            String::new(),
            "a".repeat(63),
            "a".repeat(65),
            id.to_uppercase(),
            format!("{}g", &id[..63]),
            format!("{} ", &id[..63]),
            format!("{}é", &id[..62]),
        ] {
            assert!(!fingerprint(&bad));
        }
    }

    fn assert_invalid(g: &Grant) {
        assert!(!g.valid());
        assert!(!g.active(100));
        assert!(Grant::parse(&serde_json::to_vec(g).unwrap()).is_none());
    }

    #[test]
    fn requires_a_fingerprint_and_a_valid_nonempty_project_in_byte_order() {
        let mut g = grant();
        assert!(g.valid());
        g.project.members.swap(0, 1);
        assert!(g.project.valid());
        assert_invalid(&g);
        g.project.members.truncate(1);
        assert!(g.valid());
        g.project.members.clear();
        assert!(g.project.valid());
        assert_invalid(&g);

        let mut g = grant();
        g.credential_id.make_ascii_uppercase();
        assert_invalid(&g);
        let mut g = grant();
        g.project.revision = 0;
        assert_invalid(&g);
        let mut g = grant();
        g.project.members[1].name = "db-10".into();
        assert_invalid(&g);
        let mut g = grant();
        g.project.members[1].cell_id = g.project.members[0].cell_id.clone();
        assert_invalid(&g);
    }

    #[test]
    fn expiration_is_a_positive_safe_integer() {
        let mut g = grant();
        for expires_at in [1, 9_007_199_254_740_991] {
            g.expires_at = expires_at;
            assert!(g.valid());
            let raw = serde_json::to_vec(&g).unwrap();
            assert_eq!(Grant::parse(&raw), Some(g.clone()));
        }
        for expires_at in [0, 9_007_199_254_740_992, u64::MAX] {
            g.expires_at = expires_at;
            assert_invalid(&g);
        }
    }

    #[test]
    fn active_requires_one_to_nine_hundred_seconds_remaining() {
        let mut g = grant();
        assert!(!g.active(99));
        assert!(g.active(100));
        assert!(g.active(999));
        assert!(!g.active(1000));
        assert!(!g.active(1001));
        assert!(!g.active(u64::MAX));
        g.expires_at = 900;
        assert!(!g.active(0));
        assert!(g.active(1));
    }

    #[test]
    fn parses_one_bounded_json_document() {
        assert_eq!(PATH, "/v1/project/cells");
        let g = grant();
        let mut raw = serde_json::to_vec_pretty(&g).unwrap();
        for suffix in [b"{}".as_slice(), b" null", b"x", b"\xff"] {
            let mut extra = raw.clone();
            extra.extend_from_slice(suffix);
            assert!(Grant::parse(&extra).is_none());
        }
        assert!(Grant::parse(&[]).is_none());
        raw.resize(4096, b' ');
        assert_eq!(Grant::parse(&raw), Some(g));
        raw.push(b' ');
        assert!(Grant::parse(&raw).is_none());
    }

    #[cfg(feature = "schema")]
    #[test]
    fn schema_disallows_extra_fields() {
        let schema = serde_json::to_value(schemars::schema_for!(Grant)).unwrap();
        assert_eq!(schema["additionalProperties"], json!(false));
    }

    fn assert_rejected(value: &Value) {
        let raw = serde_json::to_vec(value).unwrap();
        assert!(Grant::parse(&raw).is_none(), "{value}");
    }

    #[test]
    fn rejects_positional_grants_projects_and_individual_members() {
        let g = grant();
        let p = &g.project;
        let m = &p.members[1];
        let positional = json!([g.credential_id, p, g.expires_at]);
        let mut project = json!(g);
        project["project"] = json!([p.name, p.revision, p.members]);
        let mut member = json!(g);
        member["project"]["members"][1] = json!([m.name, m.cell_id]);
        for value in [positional, project, member] {
            assert_rejected(&value);
        }
    }

    #[test]
    fn rejects_unknown_missing_and_duplicate_fields_at_every_level() {
        let raw = serde_json::to_string(&grant()).unwrap();
        for (path, key, field) in [
            ("", "expires_at", r#""expires_at":1000"#),
            ("/project", "revision", r#""revision":1"#),
            ("/project/members/1", "name", r#""name":"db-2""#),
        ] {
            let mut value = json!(grant());
            value.pointer_mut(path).unwrap()["extra"] = json!(true);
            assert_rejected(&value);
            let mut value = json!(grant());
            let object = value.pointer_mut(path).unwrap().as_object_mut().unwrap();
            assert!(object.remove(key).is_some());
            assert_rejected(&value);
            let duplicate = raw.replacen(field, &format!("{field},{field}"), 1);
            assert_ne!(duplicate, raw);
            assert!(Grant::parse(duplicate.as_bytes()).is_none());
        }
    }

    #[test]
    fn rejects_wrong_scalar_types() {
        for (path, bad) in [
            ("/credential_id", json!(false)),
            ("/expires_at", json!("1000")),
            ("/expires_at", json!(1000.0)),
            ("/expires_at", json!(-1)),
            ("/project/name", json!(null)),
            ("/project/revision", json!("1")),
            ("/project/revision", json!(1.0)),
            ("/project/members", json!({})),
            ("/project/members/0/name", json!(1)),
            ("/project/members/0/cell_id", json!(true)),
        ] {
            let mut value = json!(grant());
            *value.pointer_mut(path).unwrap() = bad;
            assert_rejected(&value);
        }
    }
}
