//! Self-hosted runner quota administration. The controller compares the
//! observed runner with its live row and returns the snapshot and audit
//! event from the same transaction.
use super::{MAX, hex, label};
use aws_lc_rs::hmac;
use base64::{Engine, engine::general_purpose::STANDARD};
use serde::{Deserialize, Serialize, de::DeserializeOwned};
use serde_json::{Value, json};

/// Provision a separate key for policy, independent of access and lifecycle.
pub use super::PortalKey;

#[cfg(test)]
mod tests;

const DOMAIN: &[u8] = b"bitop-cells/member-policy/v1\0";
const FRESHNESS: u64 = 5;
const MAX_RUNNERS: usize = 32;
const MAX_HISTORY: usize = 20;

#[derive(Debug, Clone, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Runner {
    pub name: String,
    pub owner: String,
    pub network: String,
    pub maximum: u16,
    pub quota: u16,
    pub paused: bool,
    pub used: u16,
    pub revision: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Event {
    pub runner: String,
    pub revision: u64,
    pub at: u64,
    pub by: String,
    pub previous_quota: u16,
    pub quota: u16,
    pub previous_paused: bool,
    pub paused: bool,
    pub used: u16,
    pub maximum: u16,
}

#[derive(Debug, Clone, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Snapshot {
    pub observed_at: u64,
    pub runners: Vec<Runner>,
    pub history: Vec<Event>,
}

#[derive(Debug, Clone, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Change {
    pub observed_at: u64,
    pub runner: Runner,
    pub quota: u16,
    pub paused: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Deserialize, Serialize)]
#[serde(tag = "op", rename_all = "lowercase", deny_unknown_fields)]
pub enum Command {
    Inspect {},
    Apply { change: Change },
}

#[derive(Debug, Clone, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Claim {
    pub principal: String,
    pub login: String,
    pub request_id: String,
    pub issued_at: u64,
    pub ends_at: u64,
    pub command: Command,
}

// Decode the original bytes first so duplicate keys cannot be collapsed
// into a Value. Comparing shapes also excludes positional structs at depth.
fn parse<T: DeserializeOwned + Serialize>(body: &[u8], limit: usize) -> Option<T> {
    if body.len() > limit {
        return None;
    }
    let parsed: T = serde_json::from_slice(body).ok()?;
    (serde_json::from_slice::<Value>(body).ok()? == json!(parsed)).then_some(parsed)
}

fn identity(s: &str) -> bool {
    label(s) && s != "operator"
}

fn limits(maximum: u16, quota: u16, used: u16) -> bool {
    (1..=8).contains(&maximum) && (1..=maximum).contains(&quota) && used <= 8
}

impl Runner {
    fn valid(&self) -> bool {
        identity(&self.name)
            && identity(&self.owner)
            && self.name != self.owner
            && matches!(self.network.as_str(), "none" | "internet" | "project")
            && limits(self.maximum, self.quota, self.used)
            && self.revision <= MAX
    }
}

impl Change {
    /// Only the observed row and desired settings come from the browser.
    /// The portal checks freshness against its clock before signing.
    pub fn browser(body: &[u8]) -> Option<Self> {
        let change: Self = parse(body, 2048)?;
        change.valid(change.observed_at).then_some(change)
    }

    fn fresh(&self, now: u64) -> bool {
        (1..=MAX).contains(&self.observed_at)
            && self.observed_at.saturating_sub(now) <= FRESHNESS
            && now.saturating_sub(self.observed_at) <= 30
    }

    pub fn valid(&self, now: u64) -> bool {
        self.fresh(now)
            && self.runner.valid()
            && (1..=self.runner.maximum).contains(&self.quota)
            && self.quota >= self.runner.used
            && (self.quota != self.runner.quota || self.paused != self.runner.paused)
    }
}

impl Event {
    // Historical actors and limits belong to the transaction that wrote
    // this event. A runner may since have been reconfigured or removed.
    fn valid(&self, observed_at: u64) -> bool {
        identity(&self.runner)
            && identity(&self.by)
            && (1..=MAX).contains(&self.revision)
            && (1..=observed_at).contains(&self.at)
            && limits(self.maximum, self.quota, self.used)
            && (1..=self.maximum).contains(&self.previous_quota)
            && self.quota >= self.used
            && (self.quota != self.previous_quota || self.paused != self.previous_paused)
    }
}

impl Snapshot {
    pub fn valid(&self, now: u64) -> bool {
        (1..=MAX).contains(&self.observed_at)
            && self.observed_at.abs_diff(now) <= FRESHNESS
            && self.runners.len() <= MAX_RUNNERS
            && self.history.len() <= MAX_HISTORY
            && self.runners.iter().all(Runner::valid)
            && self.runners.is_sorted_by(|a, b| a.name < b.name)
            && self.history.iter().all(|e| e.valid(self.observed_at))
            && self.history.is_sorted_by(|a, b| a.revision > b.revision)
    }

    fn acknowledges(&self, change: &Change, principal: &str) -> bool {
        let Some(latest) = self.history.first() else {
            return false;
        };
        let before = &change.runner;
        // Revisions are global. Other runners can advance the sequence
        // between the original observation and this write.
        if latest.revision <= before.revision || !change.fresh(self.observed_at) {
            return false;
        }
        let after = Runner {
            quota: change.quota,
            paused: change.paused,
            revision: latest.revision,
            ..before.clone()
        };
        let event = Event {
            runner: before.name.clone(),
            revision: after.revision,
            at: self.observed_at,
            by: principal.into(),
            previous_quota: before.quota,
            quota: after.quota,
            previous_paused: before.paused,
            paused: after.paused,
            used: before.used,
            maximum: before.maximum,
        };
        self.runners.contains(&after) && *latest == event
    }
}

impl Claim {
    pub fn timely(&self, now: u64) -> bool {
        (1..=MAX - FRESHNESS).contains(&self.issued_at)
            && self.issued_at.abs_diff(now) <= FRESHNESS
            && self.ends_at > now
            && self.ends_at > self.issued_at
            && self.ends_at <= self.issued_at + FRESHNESS
    }

    fn valid(&self, now: u64) -> bool {
        self.timely(now)
            && identity(&self.principal)
            && hex(&self.login, 64)
            && hex(&self.request_id, 32)
            && match &self.command {
                Command::Inspect {} => true,
                Command::Apply { change } => change.valid(self.issued_at) && change.fresh(now),
            }
    }

    fn message(&self) -> Option<Vec<u8>> {
        let mut bytes = DOMAIN.to_vec();
        serde_json::to_writer(&mut bytes, self).ok()?;
        Some(bytes)
    }

    /// Verify the private reply binding and return only the browser's view.
    pub fn project(&self, v: &Value, now: u64) -> Option<Snapshot> {
        if !self.valid(now)
            || v.as_object()?.len() != 4
            || v["principal"] != self.principal
            || v["login"] != self.login
            || v["request_id"] != self.request_id
        {
            return None;
        }
        let raw = &v["snapshot"];
        if raw["runners"].as_array()?.len() > MAX_RUNNERS
            || raw["history"].as_array()?.len() > MAX_HISTORY
        {
            return None;
        }
        let snapshot = Snapshot::deserialize(raw).ok()?;
        if !snapshot.valid(now) || !self.timely(snapshot.observed_at) || json!(snapshot) != *raw {
            return None;
        }
        match &self.command {
            Command::Inspect {} => Some(snapshot),
            Command::Apply { change } => snapshot
                .acknowledges(change, &self.principal)
                .then_some(snapshot),
        }
    }
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct Signed {
    claim: Claim,
    tag: String,
}

impl PortalKey {
    pub fn seal_policy(&self, claim: &Claim) -> Option<Vec<u8>> {
        if !claim.valid(claim.issued_at) {
            return None;
        }
        let tag = STANDARD.encode(hmac::sign(&self.0, &claim.message()?).as_ref());
        serde_json::to_vec(&json!({"claim":claim,"tag":tag})).ok()
    }

    pub fn open_policy(&self, body: &[u8], principal: &str, now: u64) -> Option<Claim> {
        let Signed { claim, tag } = parse(body, 16384)?;
        if claim.principal != principal || !claim.valid(now) || tag.len() != 44 {
            return None;
        }
        let tag = STANDARD.decode(tag).ok()?;
        hmac::verify(&self.0, &claim.message()?, &tag).ok()?;
        Some(claim)
    }
}
