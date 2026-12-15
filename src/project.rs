//! A named grouping of confirmed compute assignments. Membership grants no access.
pub mod network;
#[cfg(feature = "project-reader")]
pub mod reader;

use serde::{Deserialize, Serialize};
use std::collections::BTreeSet;

const MAX_REVISION: u64 = (1 << 53) - 1;

#[derive(Clone, Debug, Eq, PartialEq, Deserialize, Serialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(deny_unknown_fields)]
pub struct Member {
    pub name: String,
    pub cell_id: String,
}

#[derive(Clone, Debug, Eq, PartialEq, Deserialize, Serialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(deny_unknown_fields)]
pub struct ProjectChange {
    pub name: String,
    /// Zero creates a new project. Otherwise supply the last observed revision.
    pub revision: u64,
    pub members: Vec<Member>,
    /// Retire the name without affecting any Cell. Requires an empty member list.
    pub delete: bool,
}

#[derive(Clone, Debug, Eq, PartialEq, Deserialize, Serialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(deny_unknown_fields)]
pub struct Project {
    pub name: String,
    pub revision: u64,
    pub members: Vec<Member>,
}

#[derive(Clone, Debug, Eq, PartialEq, Deserialize, Serialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(deny_unknown_fields)]
pub struct Projects {
    pub projects: Vec<Project>,
}

pub fn label(name: &str) -> bool {
    name.len() <= 31
        && name.as_bytes().first().is_some_and(u8::is_ascii_lowercase)
        && crate::valid_id(name)
}

fn members_valid(members: &[Member]) -> bool {
    let mut ids = BTreeSet::new();
    let mut names = BTreeSet::new();
    members.len() <= 8
        && members.iter().all(|m| {
            label(&m.name)
                && m.cell_id.strip_prefix("c-").is_some_and(|s| {
                    s.len() == 32
                        && s.bytes()
                            .all(|b| b.is_ascii_digit() || matches!(b, b'a'..=b'f'))
                })
                && ids.insert(&m.cell_id)
                && names.insert(&m.name)
        })
}

impl ProjectChange {
    pub fn valid(&self) -> bool {
        label(&self.name)
            && self.revision < MAX_REVISION
            && members_valid(&self.members)
            && (!self.delete || (self.revision > 0 && self.members.is_empty()))
    }
}

impl Project {
    pub fn valid(&self) -> bool {
        label(&self.name)
            && (1..=MAX_REVISION).contains(&self.revision)
            && members_valid(&self.members)
    }
}

impl Projects {
    pub fn valid(&self) -> bool {
        let mut names = BTreeSet::new();
        let mut cells = BTreeSet::new();
        self.projects.len() <= 8
            && self.projects.iter().all(|p| {
                p.valid()
                    && names.insert(&p.name)
                    && p.members.iter().all(|m| cells.insert(&m.cell_id))
            })
            && cells.len() <= 8
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    fn member(i: usize) -> Member {
        Member {
            name: format!("db-{i}"),
            cell_id: format!("c-{i:032x}"),
        }
    }
    #[test]
    fn strict_names_and_members() {
        for n in ["a", "db-1", &"a".repeat(31)] {
            assert!(label(n));
        }
        for n in [
            "",
            "1",
            "Db",
            "-db",
            "db-",
            "db.foo",
            "db_2",
            "😎",
            &"b".repeat(32),
        ] {
            assert!(!label(n));
        }
        let mut members: Vec<_> = (0..8).map(member).collect();
        assert!(members_valid(&members));
        members.push(member(8));
        assert!(!members_valid(&members));
        members.remove(8);
        members[0].name = members[1].name.clone();
        assert!(!members_valid(&members));
        members[0] = member(0);
        members[0].cell_id = members[1].cell_id.clone();
        assert!(!members_valid(&members));
        for id in [
            "a",
            "c-12",
            &format!("c-{}", "A".repeat(32)),
            &format!("x-{}", "a".repeat(32)),
        ] {
            members[0].cell_id = id.into();
            assert!(!members_valid(&members));
        }
    }
    #[test]
    fn replace_and_retire() {
        let mut c = ProjectChange {
            name: "app".into(),
            revision: 0,
            members: vec![member(0)],
            delete: false,
        };
        assert!(c.valid());
        c.delete = true;
        assert!(!c.valid());
        c.revision = 1;
        assert!(!c.valid());
        c.members.clear();
        assert!(c.valid());
        c.revision = 0;
        assert!(!c.valid());
        c.revision = MAX_REVISION;
        assert!(!c.valid());
        let mut v = serde_json::to_value(&c).unwrap();
        v["owner"] = serde_json::json!("other");
        assert!(serde_json::from_value::<ProjectChange>(v).is_err());
    }
    #[test]
    fn inventory_is_disjoint() {
        let p = Project {
            name: "app".into(),
            revision: 1,
            members: vec![member(0)],
        };
        let mut response = Projects {
            projects: vec![p.clone(), p],
        };
        assert!(!response.valid());
        response.projects[1].name = "app2".into();
        assert!(!response.valid());
        response.projects[1].members = (1..8).map(member).collect();
        assert!(response.valid());
        response.projects[1].members.push(member(8));
        assert!(!response.valid());
        response.projects[1].members.clear();
        response.projects[1].revision = 0;
        assert!(!response.valid());
    }
}
