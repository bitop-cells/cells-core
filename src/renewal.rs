//! Wire objects and policy validation for bounded lease renewal on an
//! existing Cell. Renewal requires an explicit policy, an active grant,
//! exact identity/generation binding, monotonic expiry within a hard
//! ceiling, and worker acknowledgement before committing an extension.

use crate::compute;
use serde::{Deserialize, Serialize, de::DeserializeOwned};
use std::collections::HashSet;

const MAX_SAFE_INTEGER: u64 = (1 << 53) - 1;
pub const MIN_STEP_SECONDS: u64 = 60;
pub const MAX_STEP_SECONDS: u64 = 86_400;
pub const MAX_RENEWALS: u64 = 64;
pub const MAX_EXTENSION_SECONDS: u64 = 7 * 86_400;
pub const MAX_WIRE_BYTES: usize = 32_768;

fn lowercase_hex(value: &str, len: usize) -> bool {
    value.len() == len
        && value
            .bytes()
            .all(|b| b.is_ascii_digit() || matches!(b, b'a'..=b'f'))
}

pub fn key(value: &str) -> bool {
    lowercase_hex(value, 32)
}

pub fn cell_id(value: &str) -> bool {
    value.strip_prefix("c-").is_some_and(key)
}

fn actor_label(value: &str) -> bool {
    compute::label(value) && value != "operator"
}

fn exact_object<T: DeserializeOwned + Serialize>(raw: &[u8], limit: usize) -> Option<T> {
    if raw.is_empty() || raw.len() > limit {
        return None;
    }
    // Decode typed struct first before serde_json::Value can collapse duplicate keys.
    let decoded: T = serde_json::from_slice(raw).ok()?;
    let wire: serde_json::Value = serde_json::from_slice(raw).ok()?;
    (wire.is_object() && wire == serde_json::to_value(&decoded).ok()?).then_some(decoded)
}

#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct Policy {
    pub policy_id: String,
    pub runner: String,
    pub owner: String,
    pub host: String,
    pub cell_id: String,
    pub generation: u64,
    pub initial_expires_at: u64,
    pub step_seconds: u64,
    pub max_end_at: u64,
    pub max_renewals: u64,
}

impl Policy {
    pub fn parse(raw: &[u8]) -> Option<Self> {
        exact_object::<Self>(raw, 4096).filter(Self::valid)
    }

    pub fn valid(&self) -> bool {
        key(&self.policy_id)
            && actor_label(&self.runner)
            && actor_label(&self.owner)
            && self.runner != self.owner
            && actor_label(&self.host)
            && cell_id(&self.cell_id)
            && (1..=MAX_SAFE_INTEGER).contains(&self.generation)
            && (1..=MAX_SAFE_INTEGER).contains(&self.initial_expires_at)
            && (MIN_STEP_SECONDS..=MAX_STEP_SECONDS).contains(&self.step_seconds)
            && (1..=MAX_RENEWALS).contains(&self.max_renewals)
            && self.max_end_at > self.initial_expires_at
            && self.max_end_at <= MAX_SAFE_INTEGER
            && self
                .max_end_at
                .checked_sub(self.initial_expires_at)
                .is_some_and(|span| span <= MAX_EXTENSION_SECONDS)
    }
}

#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct Grant {
    pub grant_id: String,
    pub policy_id: String,
    pub runner: String,
    pub owner: String,
    pub host: String,
    pub cell_id: String,
    pub generation: u64,
    pub issued_at: u64,
    pub expires_at: u64,
    pub revoked: bool,
}

impl Grant {
    pub fn parse(raw: &[u8]) -> Option<Self> {
        exact_object::<Self>(raw, 4096).filter(Self::valid)
    }

    pub fn valid(&self) -> bool {
        key(&self.grant_id)
            && key(&self.policy_id)
            && self.grant_id != self.policy_id
            && actor_label(&self.runner)
            && actor_label(&self.owner)
            && self.runner != self.owner
            && actor_label(&self.host)
            && cell_id(&self.cell_id)
            && (1..=MAX_SAFE_INTEGER).contains(&self.generation)
            && (1..=MAX_SAFE_INTEGER).contains(&self.issued_at)
            && self.expires_at > self.issued_at
            && self.expires_at <= MAX_SAFE_INTEGER
    }

    pub fn valid_for(&self, policy: &Policy) -> bool {
        self.valid()
            && policy.valid()
            && self.policy_id == policy.policy_id
            && self.runner == policy.runner
            && self.owner == policy.owner
            && self.host == policy.host
            && self.cell_id == policy.cell_id
            && self.generation == policy.generation
            && self.expires_at <= policy.max_end_at
    }

    pub fn is_active(&self, policy: &Policy, now: u64) -> bool {
        self.valid_for(policy) && !self.revoked && now >= self.issued_at && now < self.expires_at
    }
}

#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct RenewalRequest {
    pub request_id: String,
    pub policy_id: String,
    pub grant_id: String,
    pub cell_id: String,
    pub generation: u64,
    pub current_expires_at: u64,
    pub step_seconds: u64,
}

impl RenewalRequest {
    pub fn parse(raw: &[u8]) -> Option<Self> {
        exact_object::<Self>(raw, 4096).filter(Self::valid)
    }

    pub fn valid(&self) -> bool {
        key(&self.request_id)
            && key(&self.policy_id)
            && key(&self.grant_id)
            && self.request_id != self.policy_id
            && self.request_id != self.grant_id
            && self.policy_id != self.grant_id
            && cell_id(&self.cell_id)
            && (1..=MAX_SAFE_INTEGER).contains(&self.generation)
            && (1..=MAX_SAFE_INTEGER).contains(&self.current_expires_at)
            && (1..=MAX_STEP_SECONDS).contains(&self.step_seconds)
            && self.new_expires_at().is_some()
    }

    pub fn new_expires_at(&self) -> Option<u64> {
        if self.step_seconds == 0 || self.current_expires_at == 0 {
            return None;
        }
        self.current_expires_at
            .checked_add(self.step_seconds)
            .filter(|&end| end > self.current_expires_at && end <= MAX_SAFE_INTEGER)
    }
}

#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[derive(Clone, Copy, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case", deny_unknown_fields)]
pub enum State {
    Active,
    Pending,
    Completed,
    Blocked,
    Revoked,
    Stopped,
    Deleted,
    Expired,
}

impl State {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Active => "active",
            Self::Pending => "pending",
            Self::Completed => "completed",
            Self::Blocked => "blocked",
            Self::Revoked => "revoked",
            Self::Stopped => "stopped",
            Self::Deleted => "deleted",
            Self::Expired => "expired",
        }
    }
}

#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[derive(Clone, Copy, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case", deny_unknown_fields)]
pub enum ReceiptState {
    Pending,
    Confirmed,
    Unconfirmed,
}

impl ReceiptState {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Pending => "pending",
            Self::Confirmed => "confirmed",
            Self::Unconfirmed => "unconfirmed",
        }
    }
}

#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[derive(Clone, Copy, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case", deny_unknown_fields)]
pub enum Refusal {
    InvalidRequest,
    PolicyMismatch,
    GrantMismatch,
    GrantInactive,
    CellMismatch,
    StaleGeneration,
    StaleExpiry,
    DuplicateRequestId,
    Expired,
    Revoked,
    Stopped,
    Deleted,
    PendingReconciliation,
    Blocked,
    MaxRenewalsReached,
    ExceedsStepLimit,
    ExceedsCeiling,
}

#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct RenewalReceipt {
    pub sequence: u64,
    pub request_id: String,
    pub policy_id: String,
    pub grant_id: String,
    pub cell_id: String,
    pub generation: u64,
    pub previous_expires_at: u64,
    pub requested_expires_at: u64,
    pub committed_expires_at: Option<u64>,
    pub state: ReceiptState,
    pub recorded_at: u64,
    pub settled_at: Option<u64>,
}

impl RenewalReceipt {
    pub fn parse(raw: &[u8]) -> Option<Self> {
        exact_object::<Self>(raw, 4096).filter(Self::valid)
    }

    pub fn valid(&self) -> bool {
        (1..=MAX_RENEWALS).contains(&self.sequence)
            && key(&self.request_id)
            && key(&self.policy_id)
            && key(&self.grant_id)
            && self.request_id != self.policy_id
            && self.request_id != self.grant_id
            && self.policy_id != self.grant_id
            && cell_id(&self.cell_id)
            && (1..=MAX_SAFE_INTEGER).contains(&self.generation)
            && (1..=MAX_SAFE_INTEGER).contains(&self.previous_expires_at)
            && self.requested_expires_at > self.previous_expires_at
            && self.requested_expires_at <= MAX_SAFE_INTEGER
            && self
                .requested_expires_at
                .checked_sub(self.previous_expires_at)
                .is_some_and(|step| step <= MAX_STEP_SECONDS)
            && (1..=MAX_SAFE_INTEGER).contains(&self.recorded_at)
            && self.recorded_at < self.previous_expires_at
            && match self.state {
                ReceiptState::Pending => {
                    self.committed_expires_at.is_none() && self.settled_at.is_none()
                }
                ReceiptState::Confirmed => {
                    self.committed_expires_at == Some(self.requested_expires_at)
                        && self.settled_at.is_some_and(|at| {
                            at >= self.recorded_at
                                && at <= MAX_SAFE_INTEGER
                                && at < self.requested_expires_at
                        })
                }
                ReceiptState::Unconfirmed => {
                    self.committed_expires_at.is_none()
                        && self
                            .settled_at
                            .is_some_and(|at| at >= self.recorded_at && at <= MAX_SAFE_INTEGER)
                }
            }
    }

    fn valid_for(
        &self,
        policy: &Policy,
        grant: &Grant,
        expected_sequence: u64,
        expected_previous: u64,
    ) -> bool {
        self.valid()
            && self.sequence == expected_sequence
            && self.sequence <= policy.max_renewals
            && self.policy_id == policy.policy_id
            && self.grant_id == grant.grant_id
            && self.cell_id == policy.cell_id
            && self.generation == policy.generation
            && self.previous_expires_at == expected_previous
            && self.requested_expires_at <= policy.max_end_at
            && self
                .requested_expires_at
                .checked_sub(self.previous_expires_at)
                .is_some_and(|step| (1..=policy.step_seconds).contains(&step))
    }
}

#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct Status {
    pub policy: Policy,
    pub grant: Grant,
    pub state: State,
    pub current_expires_at: u64,
    pub renewals_used: u64,
    pub revocation_request_id: Option<String>,
    pub receipts: Vec<RenewalReceipt>,
}

impl Status {
    pub fn initial(policy: Policy, grant: Grant) -> Option<Self> {
        if !grant.valid_for(&policy) {
            return None;
        }
        let state = if grant.revoked {
            State::Revoked
        } else {
            State::Active
        };
        let status = Self {
            current_expires_at: policy.initial_expires_at,
            policy,
            grant,
            state,
            renewals_used: 0,
            revocation_request_id: None,
            receipts: vec![],
        };
        status.valid().then_some(status)
    }

    pub fn parse(raw: &[u8]) -> Option<Self> {
        exact_object::<Self>(raw, MAX_WIRE_BYTES).filter(Self::valid)
    }

    pub fn same_policy(&self, other: &Self) -> bool {
        self.policy == other.policy && self.grant.grant_id == other.grant.grant_id
    }

    pub fn valid(&self) -> bool {
        if !self.policy.valid() || !self.grant.valid_for(&self.policy) {
            return false;
        }
        if (self.state == State::Revoked) != self.grant.revoked {
            return false;
        }
        if self.state != State::Revoked && self.revocation_request_id.is_some() {
            return false;
        }
        if self.receipts.len() > self.policy.max_renewals as usize {
            return false;
        }

        let mut seen =
            HashSet::from([self.policy.policy_id.as_str(), self.grant.grant_id.as_str()]);
        if let Some(id) = self.revocation_request_id.as_deref()
            && (!key(id) || !seen.insert(id))
        {
            return false;
        }

        let mut expected_expiry = self.policy.initial_expires_at;
        let mut confirmed = 0_u64;
        let last_index = self.receipts.len().saturating_sub(1);
        for (index, receipt) in self.receipts.iter().enumerate() {
            let sequence = (index as u64) + 1;
            if !seen.insert(receipt.request_id.as_str())
                || !receipt.valid_for(&self.policy, &self.grant, sequence, expected_expiry)
            {
                return false;
            }
            match receipt.state {
                ReceiptState::Confirmed => {
                    expected_expiry = receipt.requested_expires_at;
                    confirmed += 1;
                }
                ReceiptState::Pending | ReceiptState::Unconfirmed => {
                    if index != last_index {
                        return false;
                    }
                }
            }
        }

        if self.current_expires_at != expected_expiry
            || self.renewals_used != confirmed
            || self.renewals_used > self.policy.max_renewals
            || self.current_expires_at > self.policy.max_end_at
        {
            return false;
        }

        let last = self.receipts.last().map(|r| r.state);
        match self.state {
            State::Active => {
                matches!(last, None | Some(ReceiptState::Confirmed))
                    && self.current_expires_at < self.policy.max_end_at
                    && self.renewals_used < self.policy.max_renewals
            }
            State::Pending => last == Some(ReceiptState::Pending),
            State::Completed => {
                last == Some(ReceiptState::Confirmed)
                    && (self.current_expires_at == self.policy.max_end_at
                        || self.renewals_used == self.policy.max_renewals)
            }
            State::Blocked | State::Revoked | State::Stopped | State::Deleted | State::Expired => {
                last != Some(ReceiptState::Pending)
            }
        }
    }

    pub fn can_renew(&self, req: &RenewalRequest, now: u64) -> Result<u64, Refusal> {
        if !self.valid() {
            return Err(Refusal::PolicyMismatch);
        }
        if !req.valid() {
            return Err(Refusal::InvalidRequest);
        }
        if req.policy_id != self.policy.policy_id {
            return Err(Refusal::PolicyMismatch);
        }
        if req.grant_id != self.grant.grant_id {
            return Err(Refusal::GrantMismatch);
        }
        if req.cell_id != self.policy.cell_id {
            return Err(Refusal::CellMismatch);
        }
        if req.generation != self.policy.generation {
            return Err(Refusal::StaleGeneration);
        }
        match self.state {
            State::Deleted => return Err(Refusal::Deleted),
            State::Stopped => return Err(Refusal::Stopped),
            State::Revoked => return Err(Refusal::Revoked),
            State::Pending => return Err(Refusal::PendingReconciliation),
            State::Blocked => return Err(Refusal::Blocked),
            State::Expired => return Err(Refusal::Expired),
            State::Active | State::Completed => {}
        }
        if self.grant.revoked {
            return Err(Refusal::Revoked);
        }
        if now == 0 {
            return Err(Refusal::InvalidRequest);
        }
        if now >= self.current_expires_at || now >= self.policy.max_end_at {
            return Err(Refusal::Expired);
        }
        if !self.grant.is_active(&self.policy, now) {
            return Err(Refusal::GrantInactive);
        }
        if self.renewals_used >= self.policy.max_renewals {
            return Err(Refusal::MaxRenewalsReached);
        }
        if self.current_expires_at >= self.policy.max_end_at || self.state == State::Completed {
            return Err(Refusal::ExceedsCeiling);
        }
        if req.current_expires_at != self.current_expires_at {
            return Err(Refusal::StaleExpiry);
        }
        if self.revocation_request_id.as_deref() == Some(req.request_id.as_str())
            || self.receipts.iter().any(|r| r.request_id == req.request_id)
        {
            return Err(Refusal::DuplicateRequestId);
        }
        if req.step_seconds == 0 || req.step_seconds > self.policy.step_seconds {
            return Err(Refusal::ExceedsStepLimit);
        }
        let Some(new_expires_at) = req.new_expires_at() else {
            return Err(Refusal::ExceedsCeiling);
        };
        if new_expires_at > self.policy.max_end_at {
            return Err(Refusal::ExceedsCeiling);
        }
        Ok(new_expires_at)
    }

    pub fn can_revoke(&self) -> bool {
        self.valid() && !self.grant.revoked && self.state != State::Revoked
    }

    pub fn begin_renewal(
        &mut self,
        req: &RenewalRequest,
        now: u64,
    ) -> Result<RenewalReceipt, Refusal> {
        let requested_expires_at = self.can_renew(req, now)?;
        let receipt = RenewalReceipt {
            sequence: (self.receipts.len() as u64) + 1,
            request_id: req.request_id.clone(),
            policy_id: self.policy.policy_id.clone(),
            grant_id: self.grant.grant_id.clone(),
            cell_id: self.policy.cell_id.clone(),
            generation: self.policy.generation,
            previous_expires_at: self.current_expires_at,
            requested_expires_at,
            committed_expires_at: None,
            state: ReceiptState::Pending,
            recorded_at: now,
            settled_at: None,
        };
        self.receipts.push(receipt.clone());
        self.state = State::Pending;
        debug_assert!(self.valid());
        Ok(receipt)
    }

    pub fn settle_renewal(
        &mut self,
        request_id: &str,
        confirmed_expires_at: Option<u64>,
        now: u64,
    ) -> Result<RenewalReceipt, Refusal> {
        if self.state != State::Pending {
            return Err(Refusal::InvalidRequest);
        }
        let Some(last) = self.receipts.last_mut() else {
            return Err(Refusal::InvalidRequest);
        };
        if last.state != ReceiptState::Pending
            || last.request_id != request_id
            || now < last.recorded_at
            || now > MAX_SAFE_INTEGER
        {
            return Err(Refusal::InvalidRequest);
        }
        match confirmed_expires_at {
            Some(expires_at)
                if expires_at == last.requested_expires_at
                    && expires_at > last.previous_expires_at
                    && expires_at <= self.policy.max_end_at
                    && now < expires_at =>
            {
                last.committed_expires_at = Some(expires_at);
                last.state = ReceiptState::Confirmed;
                last.settled_at = Some(now);
                self.current_expires_at = expires_at;
                self.renewals_used += 1;
                self.state = if self.current_expires_at == self.policy.max_end_at
                    || self.renewals_used == self.policy.max_renewals
                {
                    State::Completed
                } else {
                    State::Active
                };
            }
            _ => {
                last.committed_expires_at = None;
                last.state = ReceiptState::Unconfirmed;
                last.settled_at = Some(now);
                self.state = State::Blocked;
            }
        }
        let settled = last.clone();
        debug_assert!(self.valid());
        Ok(settled)
    }

    pub fn revoke(&mut self, request_id: Option<&str>, now: u64) -> Result<(), Refusal> {
        if !self.can_revoke() {
            return Err(Refusal::Revoked);
        }
        if let Some(id) = request_id
            && (!key(id)
                || id == self.policy.policy_id
                || id == self.grant.grant_id
                || self.receipts.iter().any(|r| r.request_id == id))
        {
            return Err(Refusal::DuplicateRequestId);
        }
        if let Some(last) = self.receipts.last_mut()
            && last.state == ReceiptState::Pending
        {
            let settled_at = now.max(last.recorded_at);
            if settled_at > MAX_SAFE_INTEGER {
                return Err(Refusal::InvalidRequest);
            }
            last.committed_expires_at = None;
            last.state = ReceiptState::Unconfirmed;
            last.settled_at = Some(settled_at);
        }
        self.grant.revoked = true;
        self.state = State::Revoked;
        self.revocation_request_id = request_id.map(str::to_owned);
        debug_assert!(self.valid());
        Ok(())
    }

    pub fn mark_terminal(&mut self, terminal: State, now: u64) -> Result<(), Refusal> {
        if !self.valid()
            || !matches!(
                terminal,
                State::Stopped | State::Deleted | State::Expired | State::Blocked
            )
            || self.state == State::Revoked
        {
            return Err(Refusal::InvalidRequest);
        }
        if let Some(last) = self.receipts.last_mut()
            && last.state == ReceiptState::Pending
        {
            let settled_at = now.max(last.recorded_at);
            if settled_at > MAX_SAFE_INTEGER {
                return Err(Refusal::InvalidRequest);
            }
            last.committed_expires_at = None;
            last.state = ReceiptState::Unconfirmed;
            last.settled_at = Some(settled_at);
        }
        self.state = terminal;
        debug_assert!(self.valid());
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    const POLICY_ID: &str = "0123456789abcdef0123456789abcdef";
    const GRANT_ID: &str = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
    const CELL: &str = "c-bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";
    const REQ1: &str = "11111111111111111111111111111111";
    const REQ2: &str = "22222222222222222222222222222222";
    const REQ3: &str = "33333333333333333333333333333333";
    const REVOKE: &str = "ffffffffffffffffffffffffffffffff";

    fn policy() -> Policy {
        Policy {
            policy_id: POLICY_ID.into(),
            runner: "agent-runner".into(),
            owner: "alice".into(),
            host: "worker-01".into(),
            cell_id: CELL.into(),
            generation: 1,
            initial_expires_at: 2_000,
            step_seconds: 1_800,
            max_end_at: 5_000,
            max_renewals: 3,
        }
    }

    fn grant() -> Grant {
        Grant {
            grant_id: GRANT_ID.into(),
            policy_id: POLICY_ID.into(),
            runner: "agent-runner".into(),
            owner: "alice".into(),
            host: "worker-01".into(),
            cell_id: CELL.into(),
            generation: 1,
            issued_at: 1_000,
            expires_at: 5_000,
            revoked: false,
        }
    }

    fn status() -> Status {
        Status::initial(policy(), grant()).unwrap()
    }

    fn request(id: &str, current_expires_at: u64, step_seconds: u64) -> RenewalRequest {
        RenewalRequest {
            request_id: id.into(),
            policy_id: POLICY_ID.into(),
            grant_id: GRANT_ID.into(),
            cell_id: CELL.into(),
            generation: 1,
            current_expires_at,
            step_seconds,
        }
    }

    fn check_status(s: &Status, valid: bool) {
        assert_eq!(s.valid(), valid, "{s:?}");
        let parsed = Status::parse(&serde_json::to_vec(s).unwrap());
        assert_eq!(parsed.as_ref(), valid.then_some(s), "{s:?}");
    }

    #[test]
    fn policy_and_grant_enforce_strict_identity_and_bounds() {
        let p = policy();
        assert!(p.valid());
        assert_eq!(
            Policy::parse(&serde_json::to_vec(&p).unwrap()),
            Some(p.clone())
        );

        for (field, value) in [
            ("policy_id", json!("BAD")),
            ("runner", json!("operator")),
            ("runner", json!("alice")),
            ("owner", json!("operator")),
            ("host", json!("operator")),
            ("cell_id", json!(POLICY_ID)),
            ("generation", json!(0)),
            ("generation", json!(MAX_SAFE_INTEGER + 1)),
            ("initial_expires_at", json!(0)),
            ("step_seconds", json!(MIN_STEP_SECONDS - 1)),
            ("step_seconds", json!(MAX_STEP_SECONDS + 1)),
            ("max_end_at", json!(2_000)),
            ("max_end_at", json!(2_000 + MAX_EXTENSION_SECONDS + 1)),
            ("max_renewals", json!(0)),
            ("max_renewals", json!(MAX_RENEWALS + 1)),
        ] {
            let mut wire = json!(p);
            wire[field] = value;
            assert!(
                Policy::parse(wire.to_string().as_bytes()).is_none(),
                "{field}"
            );
        }

        let g = grant();
        assert!(g.valid_for(&p));
        assert!(g.is_active(&p, 1_000));
        assert!(g.is_active(&p, 4_999));
        assert!(!g.is_active(&p, 999));
        assert!(!g.is_active(&p, 5_000));

        for (field, value) in [
            ("grant_id", json!(POLICY_ID)),
            ("policy_id", json!(REQ1)),
            ("runner", json!("other-runner")),
            ("owner", json!("bob")),
            ("host", json!("worker-02")),
            ("cell_id", json!(format!("c-{REQ1}"))),
            ("generation", json!(2)),
            ("issued_at", json!(5_000)),
            ("expires_at", json!(5_001)),
        ] {
            let mut wire = json!(g);
            wire[field] = value;
            if let Some(bad) = Grant::parse(wire.to_string().as_bytes()) {
                assert!(!bad.valid_for(&p), "{field}");
            }
        }
    }

    #[test]
    fn bounded_monotonic_renewals_succeed_until_ceiling_or_max_count() {
        let mut s = status();
        check_status(&s, true);

        let r1 = request(REQ1, 2_000, 1_800);
        assert_eq!(s.can_renew(&r1, 1_500), Ok(3_800));
        let pending = s.begin_renewal(&r1, 1_500).unwrap();
        assert_eq!(pending.state, ReceiptState::Pending);
        assert_eq!(s.state, State::Pending);
        // Expiry does NOT advance before worker acknowledgement.
        assert_eq!(s.current_expires_at, 2_000);
        assert_eq!(s.renewals_used, 0);
        check_status(&s, true);

        // Concurrent request refused while pending.
        let r2_early = request(REQ2, 2_000, 600);
        assert_eq!(
            s.can_renew(&r2_early, 1_501),
            Err(Refusal::PendingReconciliation)
        );

        // Worker confirms exact requested expiry.
        let confirmed = s.settle_renewal(REQ1, Some(3_800), 1_502).unwrap();
        assert_eq!(confirmed.state, ReceiptState::Confirmed);
        assert_eq!(confirmed.committed_expires_at, Some(3_800));
        assert_eq!(s.state, State::Active);
        assert_eq!(s.current_expires_at, 3_800);
        assert_eq!(s.renewals_used, 1);
        check_status(&s, true);

        // Request exceeding hard max_end_at ceiling (3800 + 1800 = 5600 > 5000) is refused.
        let over_ceiling = request(REQ2, 3_800, 1_800);
        assert_eq!(
            s.can_renew(&over_ceiling, 3_000),
            Err(Refusal::ExceedsCeiling)
        );

        // Request exceeding policy step_seconds is refused.
        let over_step = request(REQ2, 3_800, 1_801);
        assert_eq!(
            s.can_renew(&over_step, 3_000),
            Err(Refusal::ExceedsStepLimit)
        );

        // Bounded final step exactly reaching ceiling (3800 + 1200 = 5000) succeeds and completes.
        let r2 = request(REQ2, 3_800, 1_200);
        assert_eq!(s.can_renew(&r2, 3_000), Ok(5_000));
        s.begin_renewal(&r2, 3_000).unwrap();
        s.settle_renewal(REQ2, Some(5_000), 3_001).unwrap();
        assert_eq!(s.state, State::Completed);
        assert_eq!(s.current_expires_at, 5_000);
        assert_eq!(s.renewals_used, 2);
        check_status(&s, true);

        // No further renewal once ceiling is reached.
        let r3 = request(REQ3, 5_000, 60);
        assert_eq!(s.can_renew(&r3, 4_000), Err(Refusal::ExceedsCeiling));
    }

    #[test]
    fn max_renewals_count_caps_renewals_below_ceiling() {
        let mut p = policy();
        p.max_renewals = 1;
        let mut s = Status::initial(p, grant()).unwrap();
        let r1 = request(REQ1, 2_000, 600);
        s.begin_renewal(&r1, 1_500).unwrap();
        s.settle_renewal(REQ1, Some(2_600), 1_501).unwrap();
        assert_eq!(s.state, State::Completed);
        assert_eq!(s.current_expires_at, 2_600);
        assert_eq!(s.renewals_used, 1);
        check_status(&s, true);

        let r2 = request(REQ2, 2_600, 600);
        assert_eq!(s.can_renew(&r2, 2_000), Err(Refusal::MaxRenewalsReached));
    }

    #[test]
    fn refuses_stale_generation_expiry_duplicates_and_terminal_states() {
        let s = status();

        let mut stale_gen = request(REQ1, 2_000, 600);
        stale_gen.generation = 2;
        assert_eq!(
            s.can_renew(&stale_gen, 1_500),
            Err(Refusal::StaleGeneration)
        );

        let stale_exp = request(REQ1, 1_999, 600);
        assert_eq!(s.can_renew(&stale_exp, 1_500), Err(Refusal::StaleExpiry));

        let mut wrong_cell = request(REQ1, 2_000, 600);
        wrong_cell.cell_id = format!("c-{REQ2}");
        assert_eq!(s.can_renew(&wrong_cell, 1_500), Err(Refusal::CellMismatch));

        let mut wrong_policy = request(REQ1, 2_000, 600);
        wrong_policy.policy_id = REQ2.into();
        assert_eq!(
            s.can_renew(&wrong_policy, 1_500),
            Err(Refusal::PolicyMismatch)
        );

        let mut wrong_grant = request(REQ1, 2_000, 600);
        wrong_grant.grant_id = REQ2.into();
        assert_eq!(
            s.can_renew(&wrong_grant, 1_500),
            Err(Refusal::GrantMismatch)
        );

        // Expired lease refused at or after current_expires_at.
        let r1 = request(REQ1, 2_000, 600);
        assert_eq!(s.can_renew(&r1, 2_000), Err(Refusal::Expired));
        assert_eq!(s.can_renew(&r1, 2_500), Err(Refusal::Expired));

        // Duplicate request_id refused after prior confirmation.
        let mut renewed = status();
        renewed.begin_renewal(&r1, 1_500).unwrap();
        renewed.settle_renewal(REQ1, Some(2_600), 1_501).unwrap();
        let replay = request(REQ1, 2_600, 600);
        assert_eq!(
            renewed.can_renew(&replay, 1_600),
            Err(Refusal::DuplicateRequestId)
        );

        // Terminal states strictly refuse renewals.
        for (terminal, expected) in [
            (State::Stopped, Refusal::Stopped),
            (State::Deleted, Refusal::Deleted),
            (State::Expired, Refusal::Expired),
            (State::Blocked, Refusal::Blocked),
        ] {
            let mut t = status();
            t.mark_terminal(terminal, 1_500).unwrap();
            assert_eq!(t.can_renew(&r1, 1_500), Err(expected));
            check_status(&t, true);
        }

        // Revocation supersedes even an in-flight Pending renewal.
        let mut pending = status();
        pending.begin_renewal(&r1, 1_500).unwrap();
        pending.revoke(Some(REVOKE), 1_505).unwrap();
        assert_eq!(pending.state, State::Revoked);
        assert!(pending.grant.revoked);
        assert_eq!(pending.current_expires_at, 2_000);
        assert_eq!(pending.receipts[0].state, ReceiptState::Unconfirmed);
        assert_eq!(pending.receipts[0].committed_expires_at, None);
        check_status(&pending, true);
        assert_eq!(
            pending.can_renew(&request(REQ2, 2_000, 600), 1_510),
            Err(Refusal::Revoked)
        );
    }

    #[test]
    fn ambiguous_worker_reply_blocks_without_advancing_expiry_or_replaying() {
        let mut s = status();
        let r1 = request(REQ1, 2_000, 600);
        s.begin_renewal(&r1, 1_500).unwrap();

        // Missing or mismatched worker acknowledgement settles Unconfirmed -> Blocked.
        let unconfirmed = s.settle_renewal(REQ1, None, 1_505).unwrap();
        assert_eq!(unconfirmed.state, ReceiptState::Unconfirmed);
        assert_eq!(unconfirmed.committed_expires_at, None);
        assert_eq!(s.state, State::Blocked);
        assert_eq!(s.current_expires_at, 2_000);
        assert_eq!(s.renewals_used, 0);
        check_status(&s, true);

        // Neither same key nor fresh key may replay once blocked.
        assert_eq!(s.can_renew(&r1, 1_510), Err(Refusal::Blocked));
        assert_eq!(
            s.can_renew(&request(REQ2, 2_000, 600), 1_510),
            Err(Refusal::Blocked)
        );

        // Mismatched expiry from worker also blocks instead of committing.
        let mut s2 = status();
        s2.begin_renewal(&r1, 1_500).unwrap();
        let mismatch = s2.settle_renewal(REQ1, Some(2_599), 1_505).unwrap();
        assert_eq!(mismatch.state, ReceiptState::Unconfirmed);
        assert_eq!(s2.state, State::Blocked);
        assert_eq!(s2.current_expires_at, 2_000);
    }

    #[test]
    fn wire_parser_rejects_unknown_missing_duplicate_and_positional_fields() {
        let mut s = status();
        s.begin_renewal(&request(REQ1, 2_000, 600), 1_500).unwrap();
        s.settle_renewal(REQ1, Some(2_600), 1_501).unwrap();
        let wire = json!(s);
        assert_eq!(Status::parse(wire.to_string().as_bytes()), Some(s.clone()));

        for path in ["", "/policy", "/grant", "/receipts/0"] {
            let obj = wire.pointer(path).unwrap();
            let original = obj.to_string();

            let mut extra = wire.clone();
            extra.pointer_mut(path).unwrap()["extra"] = json!(true);
            assert!(
                Status::parse(extra.to_string().as_bytes()).is_none(),
                "extra at {path}"
            );

            for (field, value) in obj.as_object().unwrap() {
                let mut missing = wire.clone();
                missing
                    .pointer_mut(path)
                    .unwrap()
                    .as_object_mut()
                    .unwrap()
                    .remove(field);
                assert!(
                    Status::parse(missing.to_string().as_bytes()).is_none(),
                    "missing {field} at {path}"
                );

                let dup = format!(r#"{{"{field}":{value},{}"#, &original[1..]);
                let bad = wire.to_string().replacen(&original, &dup, 1);
                assert!(
                    Status::parse(bad.as_bytes()).is_none(),
                    "duplicate {field} at {path}"
                );
            }
        }

        // Reject positional arrays, float ints, and trailing bytes.
        let mut positional = wire.clone();
        positional["policy"] = json!([POLICY_ID]);
        assert!(Status::parse(positional.to_string().as_bytes()).is_none());
        let mut trailing = wire.to_string();
        trailing.push_str("{}");
        assert!(Status::parse(trailing.as_bytes()).is_none());

        // Reject oversized wire payload.
        let mut big = serde_json::to_vec(&s).unwrap();
        big.resize(MAX_WIRE_BYTES, b' ');
        assert_eq!(Status::parse(&big), Some(s));
        big.push(b' ');
        assert!(Status::parse(&big).is_none());

        // Reject tampered committed expiry without confirmed receipt.
        let mut tampered = wire;
        tampered["current_expires_at"] = json!(3_000);
        assert!(Status::parse(tampered.to_string().as_bytes()).is_none());
    }
}
