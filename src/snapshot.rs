//! One operator-reserved snapshot slot. Callers must check image expiry before use.
//! Expiry leaves the slot occupied until an explicit delete.
use crate::compute::label;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

pub const MIB: u64 = 1024;
pub const MAX: u64 = (1 << 53) - 1;
pub const RETENTION: u64 = 1800;
pub const VERSION: &str = "snapshot-v1";

fn lower_hex(value: &str, len: usize) -> bool {
    value.len() == len
        && value
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

pub fn key(value: &str) -> bool {
    lower_hex(value, 32)
}

pub fn valid_id(value: &str) -> bool {
    value.strip_prefix("s-").is_some_and(key)
}

fn cell_id(value: &str) -> bool {
    value.strip_prefix("c-").is_some_and(key)
}

fn object<T: serde::de::DeserializeOwned>(bytes: &[u8]) -> Option<T> {
    if bytes.len() > 512 || *bytes.iter().find(|b| !b.is_ascii_whitespace())? != b'{' {
        return None;
    }
    serde_json::from_slice(bytes).ok()
}

#[derive(Debug, Clone, Deserialize, Serialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct Policy {
    pub version: u8,
    pub snapshot_id: String,
    pub runner: String,
    pub owner: String,
    pub host: String,
}

impl Policy {
    pub fn parse(bytes: &[u8]) -> Option<Self> {
        let p: Self = object(bytes)?;
        p.valid().then_some(p)
    }

    pub fn valid(&self) -> bool {
        self.version == 1
            && valid_id(&self.snapshot_id)
            && self.runner != self.owner
            && [&self.runner, &self.owner, &self.host]
                .iter()
                .all(|s| label(s) && s.as_str() != "operator")
    }
}

#[derive(Debug, Clone, Deserialize, Serialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct Save {
    pub snapshot_id: String,
    pub revision: u64,
    pub cell_id: String,
    pub generation: u64,
    pub expires_at: u64,
}

impl Save {
    pub fn parse(bytes: &[u8]) -> Option<Self> {
        let c: Self = object(bytes)?;
        c.valid().then_some(c)
    }

    pub fn valid(&self) -> bool {
        valid_id(&self.snapshot_id)
            && cell_id(&self.cell_id)
            // Reserve one revision for the save and one for deletion.
            && (1..=MAX - 2).contains(&self.revision)
            && !self.revision.is_multiple_of(2)
            && (1..MAX).contains(&self.generation)
            && (1..=MAX).contains(&self.expires_at)
    }
}

#[derive(Debug, Clone, Deserialize, Serialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct Select {
    pub snapshot_id: String,
    pub revision: u64,
}

impl Select {
    pub fn parse(bytes: &[u8]) -> Option<Self> {
        let c: Self = object(bytes)?;
        c.valid().then_some(c)
    }

    pub fn valid(&self) -> bool {
        valid_id(&self.snapshot_id)
            && (2..MAX).contains(&self.revision)
            && self.revision.is_multiple_of(2)
    }
}

#[derive(Debug, Clone, Deserialize, Serialize, PartialEq, Eq)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(deny_unknown_fields)]
pub struct Image {
    pub cell_id: String,
    pub generation: u64,
    pub sha256: String,
    pub size_mib: u64,
    pub created_at: u64,
    pub expires_at: u64,
}

impl Image {
    fn valid(&self) -> bool {
        cell_id(&self.cell_id)
            && (1..MAX).contains(&self.generation)
            && lower_hex(&self.sha256, 64)
            && self.size_mib == MIB
            && (1..=MAX - RETENTION).contains(&self.created_at)
            && self.expires_at == self.created_at + RETENTION
    }
}

#[derive(Debug, Clone, Deserialize, Serialize, PartialEq, Eq)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(deny_unknown_fields)]
pub struct Slot {
    pub snapshot_id: String,
    pub revision: u64,
    pub source: Option<Image>,
    pub last_request_id: Option<String>,
}

impl Slot {
    pub fn checked(value: &Value, id: &str) -> Option<Self> {
        let slot: Self = serde_json::from_value(value.clone()).ok()?;
        (json!(slot) == *value && slot.snapshot_id == id && slot.valid()).then_some(slot)
    }

    pub fn valid(&self) -> bool {
        valid_id(&self.snapshot_id)
            && (1..=MAX).contains(&self.revision)
            && self.revision.is_multiple_of(2) == self.source.is_some()
            && self.source.as_ref().is_none_or(Image::valid)
            && if self.revision == 1 {
                self.last_request_id.is_none()
            } else {
                self.last_request_id.as_deref().is_some_and(key)
            }
    }

    fn confirms(&self, id: &str, revision: u64, request: &str) -> bool {
        self.valid()
            && self.snapshot_id == id
            && revision.checked_add(1) == Some(self.revision)
            && self.last_request_id.as_deref() == Some(request)
    }

    pub fn confirms_save(&self, c: &Save, request: &str) -> bool {
        c.valid()
            && self.confirms(&c.snapshot_id, c.revision, request)
            && self.source.as_ref().is_some_and(|image| {
                image.cell_id == c.cell_id
                    && image.generation == c.generation
                    && image.created_at < c.expires_at
            })
    }

    pub fn confirms_delete(&self, c: &Select, request: &str) -> bool {
        c.valid() && self.confirms(&c.snapshot_id, c.revision, request) && self.source.is_none()
    }
}

#[cfg(test)]
mod tests;
