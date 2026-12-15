//! A single operator-reserved data disk. Never accept guest or host paths.
//! Authorization, durable state, clocks and receipts live at the service boundaries.
use crate::compute::label;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

pub const MIB: u64 = 64;
pub const MAX: u64 = (1 << 53) - 1;
pub const VERSION: &str = "volume-v1";

pub fn key(value: &str) -> bool {
    value.len() == 32
        && value
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

pub fn valid_id(value: &str) -> bool {
    value.strip_prefix("v-").is_some_and(key)
}

fn cell_id(value: &str) -> bool {
    value.strip_prefix("c-").is_some_and(key)
}

/// Independently provisioned on the controller and worker.
#[derive(Debug, Clone, Deserialize, Serialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct Policy {
    pub version: u8,
    pub volume_id: String,
    pub runner: String,
    pub owner: String,
    pub host: String,
}

impl Policy {
    pub fn parse(bytes: &[u8]) -> Option<Self> {
        let p: Self = object(bytes)?;
        (p.version == 1
            && valid_id(&p.volume_id)
            && p.runner != p.owner
            && [&p.runner, &p.owner, &p.host]
                .iter()
                .all(|s| label(s) && s.as_str() != "operator"))
        .then_some(p)
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Action {
    Attach,
    Detach,
}

impl Action {
    pub fn parse(s: &str) -> Option<Self> {
        match s {
            "attach" => Some(Self::Attach),
            "detach" => Some(Self::Detach),
            _ => None,
        }
    }
    pub fn name(self) -> &'static str {
        match self {
            Self::Attach => "attach",
            Self::Detach => "detach",
        }
    }
}

#[derive(Debug, Clone, Deserialize, Serialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct Change {
    pub volume_id: String,
    pub revision: u64,
    pub cell_id: String,
    pub generation: u64,
    pub expires_at: u64,
}

impl Change {
    pub fn parse(bytes: &[u8]) -> Option<Self> {
        let c: Self = object(bytes)?;
        c.valid().then_some(c)
    }

    pub fn valid(&self) -> bool {
        valid_id(&self.volume_id)
            && cell_id(&self.cell_id)
            && (1..MAX).contains(&self.revision)
            && (1..MAX).contains(&self.generation)
            && (1..=MAX).contains(&self.expires_at)
    }
}

fn object<T: serde::de::DeserializeOwned>(bytes: &[u8]) -> Option<T> {
    if bytes.len() > 512 || *bytes.iter().find(|b| !b.is_ascii_whitespace())? != b'{' {
        return None;
    }
    serde_json::from_slice(bytes).ok()
}

/// Clean means the worker has no outstanding use of the filesystem.
/// A dirty, unassigned disk is quarantined. Never attach or format it.
#[derive(Debug, Clone, Deserialize, Serialize, PartialEq, Eq)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(deny_unknown_fields)]
pub struct Volume {
    pub volume_id: String,
    pub size_mib: u64,
    pub revision: u64,
    pub attached_to: Option<String>,
    pub clean: bool,
    pub last_request_id: Option<String>,
}

impl Volume {
    pub fn checked(value: &Value, id: &str) -> Option<Self> {
        let v: Self = serde_json::from_value(value.clone()).ok()?;
        (json!(v) == *value && v.volume_id == id && v.valid()).then_some(v)
    }

    pub fn valid(&self) -> bool {
        valid_id(&self.volume_id)
            && self.size_mib == MIB
            && (1..=MAX).contains(&self.revision)
            && self.attached_to.as_deref().is_none_or(cell_id)
            && self.last_request_id.as_deref().is_none_or(key)
            && if self.revision == 1 {
                self.clean && self.attached_to.is_none() && self.last_request_id.is_none()
            } else {
                self.last_request_id.is_some()
            }
    }

    pub fn permits(&self, action: Action, c: &Change) -> bool {
        self.valid()
            && c.valid()
            && self.clean
            && self.volume_id == c.volume_id
            && self.revision == c.revision
            && match action {
                Action::Attach => self.attached_to.is_none(),
                Action::Detach => self.attached_to.as_ref() == Some(&c.cell_id),
            }
    }

    pub fn confirms(&self, action: Action, c: &Change, request: &str) -> bool {
        self.valid()
            && c.valid()
            && self.clean
            && self.volume_id == c.volume_id
            && self.revision == c.revision + 1
            && self.last_request_id.as_deref() == Some(request)
            && match action {
                Action::Attach => self.attached_to.as_ref() == Some(&c.cell_id),
                Action::Detach => self.attached_to.is_none(),
            }
    }
}

#[cfg(test)]
mod tests;
