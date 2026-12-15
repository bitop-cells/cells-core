//! Typed suspend/wake state, idle policy, and receipts for idle environments.
//!
//! Suspending frees active compute (CPU and RAM) only after stop confirmation,
//! while retaining scratch disk, storage quota charge, and the original hard
//! lease `expires_at`. Waking increments boot `generation` by 1 to fence
//! delayed commands from prior generations and requires an active unexpired
//! lease, available host/runner compute capacity, and exact identity match.

use crate::{Resources, compute};
use serde::{Deserialize, Serialize, de::DeserializeOwned};
use std::collections::HashSet;

pub const MAX_SAFE_INTEGER: u64 = (1 << 53) - 1;
pub const MIN_IDLE_TIMEOUT_SECONDS: u64 = 30;
pub const MAX_IDLE_TIMEOUT_SECONDS: u64 = 3600;
const MAX_RECEIPT_BYTES: usize = 4096;
const MAX_RECORD_BYTES: usize = 8192;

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

fn valid_actor(value: &str) -> bool {
    compute::label(value) && value != "operator"
}

fn valid_configured_resources(r: Resources) -> bool {
    (1..=2).contains(&r.vcpu)
        && (512..=5376).contains(&r.memory_mib)
        && r.memory_mib.is_multiple_of(128)
        && (1..=32).contains(&r.scratch_gib)
}

fn parse_exact<T: DeserializeOwned + Serialize>(raw: &[u8], limit: usize) -> Option<T> {
    if raw.is_empty() || raw.len() > limit {
        return None;
    }
    // Decode typed struct first so duplicate JSON keys are rejected before
    // `serde_json::Value` could silently collapse them.
    let decoded: T = serde_json::from_slice(raw).ok()?;
    let wire: serde_json::Value = serde_json::from_slice(raw).ok()?;
    (wire.is_object() && wire == serde_json::to_value(&decoded).ok()?).then_some(decoded)
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Error {
    InvalidInput,
    InvalidPolicy,
    InvalidState,
    StaleGeneration,
    LeaseExpired,
    Deleted,
    Revoked,
    IdentityMismatch,
    InsufficientCapacity,
    NotIdle,
    DuplicateRequest,
    UncertainTransition,
}

#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[derive(Clone, Copy, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct IdlePolicy {
    #[cfg_attr(
        feature = "schema",
        schemars(range(min = MIN_IDLE_TIMEOUT_SECONDS, max = MAX_IDLE_TIMEOUT_SECONDS))
    )]
    pub idle_timeout_seconds: u64,
}

impl IdlePolicy {
    pub fn new(idle_timeout_seconds: u64) -> Result<Self, Error> {
        let policy = Self {
            idle_timeout_seconds,
        };
        policy.valid().then_some(policy).ok_or(Error::InvalidPolicy)
    }

    pub fn valid(&self) -> bool {
        (MIN_IDLE_TIMEOUT_SECONDS..=MAX_IDLE_TIMEOUT_SECONDS).contains(&self.idle_timeout_seconds)
    }

    pub fn is_idle(&self, last_activity_at: u64, now: u64) -> bool {
        self.valid()
            && last_activity_at > 0
            && now > 0
            && last_activity_at <= MAX_SAFE_INTEGER
            && now <= MAX_SAFE_INTEGER
            && now
                .checked_sub(last_activity_at)
                .is_some_and(|elapsed| elapsed >= self.idle_timeout_seconds)
    }

    pub fn parse(raw: &[u8]) -> Option<Self> {
        let policy: Self = parse_exact(raw, 256)?;
        policy.valid().then_some(policy)
    }
}

#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[derive(Clone, Copy, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case", deny_unknown_fields)]
pub enum State {
    Active,
    Suspending,
    Suspended,
    Waking,
    Deleted,
}

impl State {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Active => "active",
            Self::Suspending => "suspending",
            Self::Suspended => "suspended",
            Self::Waking => "waking",
            Self::Deleted => "deleted",
        }
    }

    pub fn from_str_exact(s: &str) -> Option<Self> {
        match s {
            "active" => Some(Self::Active),
            "suspending" => Some(Self::Suspending),
            "suspended" => Some(Self::Suspended),
            "waking" => Some(Self::Waking),
            "deleted" => Some(Self::Deleted),
            _ => None,
        }
    }

    /// Scratch disk and storage quota stay charged until verified deletion.
    pub fn retains_storage(self) -> bool {
        !matches!(self, Self::Deleted)
    }

    /// Active CPU and RAM reservations remain held until stop is confirmed.
    pub fn holds_compute(self) -> bool {
        matches!(self, Self::Active | Self::Suspending | Self::Waking)
    }

    /// Non-active, non-deleted states block disabling the suspend feature.
    pub fn blocks_disable(self) -> bool {
        matches!(self, Self::Suspending | Self::Suspended | Self::Waking)
    }
}

#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[derive(Clone, Copy, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case", deny_unknown_fields)]
pub enum Trigger {
    Explicit,
    Idle,
}

impl Trigger {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Explicit => "explicit",
            Self::Idle => "idle",
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Identity<'a> {
    pub cell_id: &'a str,
    pub generation: u64,
    pub host: &'a str,
    pub runner: &'a str,
    pub owner: &'a str,
}

impl Identity<'_> {
    pub fn valid(&self) -> bool {
        cell_id(self.cell_id)
            && (1..=MAX_SAFE_INTEGER).contains(&self.generation)
            && valid_actor(self.host)
            && valid_actor(self.runner)
            && valid_actor(self.owner)
            && self.runner != self.owner
    }
}

#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct SuspendReceipt {
    pub request_id: String,
    pub cell_id: String,
    pub generation: u64,
    pub host: String,
    pub runner: String,
    pub owner: String,
    pub trigger: Trigger,
    pub state: State,
    pub expires_at: u64,
    pub suspended_at: u64,
    pub compute_released: bool,
    pub storage_retained: bool,
    pub scratch_gib: u32,
}

impl SuspendReceipt {
    pub fn valid(&self) -> bool {
        key(&self.request_id)
            && cell_id(&self.cell_id)
            && (1..=MAX_SAFE_INTEGER).contains(&self.generation)
            && valid_actor(&self.host)
            && valid_actor(&self.runner)
            && valid_actor(&self.owner)
            && self.runner != self.owner
            && self.state == State::Suspended
            && (1..=MAX_SAFE_INTEGER).contains(&self.expires_at)
            && (1..=MAX_SAFE_INTEGER).contains(&self.suspended_at)
            && self.suspended_at < self.expires_at
            && self.compute_released
            && self.storage_retained
            && (1..=32).contains(&self.scratch_gib)
    }

    pub fn parse(raw: &[u8]) -> Option<Self> {
        let receipt: Self = parse_exact(raw, MAX_RECEIPT_BYTES)?;
        receipt.valid().then_some(receipt)
    }
}

#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct WakeReceipt {
    pub request_id: String,
    pub cell_id: String,
    pub prior_generation: u64,
    pub generation: u64,
    pub host: String,
    pub runner: String,
    pub owner: String,
    pub state: State,
    pub expires_at: u64,
    pub woke_at: u64,
    pub reserved: Resources,
}

impl WakeReceipt {
    pub fn valid(&self) -> bool {
        key(&self.request_id)
            && cell_id(&self.cell_id)
            && (1..MAX_SAFE_INTEGER).contains(&self.prior_generation)
            && self.prior_generation.checked_add(1) == Some(self.generation)
            && self.generation <= MAX_SAFE_INTEGER
            && valid_actor(&self.host)
            && valid_actor(&self.runner)
            && valid_actor(&self.owner)
            && self.runner != self.owner
            && self.state == State::Active
            && (1..=MAX_SAFE_INTEGER).contains(&self.expires_at)
            && (1..=MAX_SAFE_INTEGER).contains(&self.woke_at)
            && self.woke_at < self.expires_at
            && valid_configured_resources(self.reserved)
    }

    pub fn parse(raw: &[u8]) -> Option<Self> {
        let receipt: Self = parse_exact(raw, MAX_RECEIPT_BYTES)?;
        receipt.valid().then_some(receipt)
    }
}

#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct Record {
    pub cell_id: String,
    pub generation: u64,
    pub host: String,
    pub runner: String,
    pub owner: String,
    pub state: State,
    pub expires_at: u64,
    pub configured: Resources,
    pub reserved: Resources,
    pub idle_policy: Option<IdlePolicy>,
    pub last_activity_at: u64,
    pub revoked: bool,
    pub pending_request_id: Option<String>,
    pub last_suspend: Option<SuspendReceipt>,
    pub last_wake: Option<WakeReceipt>,
}

impl Record {
    #[allow(clippy::too_many_arguments)]
    pub fn active(
        cell_id: impl Into<String>,
        generation: u64,
        host: impl Into<String>,
        runner: impl Into<String>,
        owner: impl Into<String>,
        expires_at: u64,
        configured: Resources,
        idle_policy: Option<IdlePolicy>,
        last_activity_at: u64,
    ) -> Result<Self, Error> {
        if idle_policy.is_some_and(|p| !p.valid()) {
            return Err(Error::InvalidPolicy);
        }
        let record = Self {
            cell_id: cell_id.into(),
            generation,
            host: host.into(),
            runner: runner.into(),
            owner: owner.into(),
            state: State::Active,
            expires_at,
            configured,
            reserved: configured,
            idle_policy,
            last_activity_at,
            revoked: false,
            pending_request_id: None,
            last_suspend: None,
            last_wake: None,
        };
        if !record.valid() || last_activity_at >= expires_at {
            return Err(Error::InvalidInput);
        }
        Ok(record)
    }

    pub fn parse(raw: &[u8]) -> Option<Self> {
        let record: Self = parse_exact(raw, MAX_RECORD_BYTES)?;
        record.valid().then_some(record)
    }

    pub fn storage_only_reserved(&self) -> Resources {
        Resources {
            vcpu: 0,
            memory_mib: 0,
            scratch_gib: self.configured.scratch_gib,
        }
    }

    pub fn valid(&self) -> bool {
        if !cell_id(&self.cell_id)
            || !(1..=MAX_SAFE_INTEGER).contains(&self.generation)
            || !valid_actor(&self.host)
            || !valid_actor(&self.runner)
            || !valid_actor(&self.owner)
            || self.runner == self.owner
            || !(1..=MAX_SAFE_INTEGER).contains(&self.expires_at)
            || !valid_configured_resources(self.configured)
            || self.idle_policy.is_some_and(|p| !p.valid())
            || !(1..=MAX_SAFE_INTEGER).contains(&self.last_activity_at)
        {
            return false;
        }

        let expected_reserved = match self.state {
            State::Active | State::Suspending | State::Waking => self.configured,
            State::Suspended => self.storage_only_reserved(),
            State::Deleted => Resources::default(),
        };
        if self.reserved != expected_reserved {
            return false;
        }

        let needs_pending = matches!(self.state, State::Suspending | State::Waking);
        match &self.pending_request_id {
            Some(id) if needs_pending && key(id) => {}
            None if !needs_pending => {}
            _ => return false,
        }

        let mut seen_keys = HashSet::new();
        if let Some(id) = self.pending_request_id.as_deref()
            && !seen_keys.insert(id)
        {
            return false;
        }

        if let Some(sr) = &self.last_suspend {
            if !sr.valid()
                || sr.cell_id != self.cell_id
                || sr.host != self.host
                || sr.runner != self.runner
                || sr.owner != self.owner
                || sr.expires_at != self.expires_at
                || sr.scratch_gib != self.configured.scratch_gib
                || sr.generation > self.generation
                || !seen_keys.insert(sr.request_id.as_str())
            {
                return false;
            }
            if matches!(self.state, State::Suspended | State::Waking)
                && sr.generation != self.generation
            {
                return false;
            }
        } else if matches!(self.state, State::Suspended | State::Waking) {
            return false;
        }

        if let Some(wr) = &self.last_wake
            && (!wr.valid()
                || wr.cell_id != self.cell_id
                || wr.host != self.host
                || wr.runner != self.runner
                || wr.owner != self.owner
                || wr.expires_at != self.expires_at
                || wr.reserved != self.configured
                || wr.generation > self.generation
                || self.generation < 2
                || !seen_keys.insert(wr.request_id.as_str()))
        {
            return false;
        }

        true
    }

    fn verify_identity(&self, id: Identity<'_>) -> Result<(), Error> {
        if !id.valid() {
            return Err(Error::InvalidInput);
        }
        if id.cell_id != self.cell_id
            || id.host != self.host
            || id.runner != self.runner
            || id.owner != self.owner
        {
            return Err(Error::IdentityMismatch);
        }
        if id.generation != self.generation {
            return Err(Error::StaleGeneration);
        }
        Ok(())
    }

    fn check_fresh_request(&self, request_id: &str) -> Result<(), Error> {
        if !key(request_id) {
            return Err(Error::InvalidInput);
        }
        if self.pending_request_id.as_deref() == Some(request_id)
            || self
                .last_suspend
                .as_ref()
                .is_some_and(|r| r.request_id == request_id)
            || self
                .last_wake
                .as_ref()
                .is_some_and(|r| r.request_id == request_id)
        {
            return Err(Error::DuplicateRequest);
        }
        Ok(())
    }

    /// Begin suspending an active Cell. Keeps CPU, RAM, and storage reserved
    /// until worker stop confirmation arrives.
    pub fn begin_suspend(
        &mut self,
        id: Identity<'_>,
        request_id: &str,
        trigger: Trigger,
        now: u64,
    ) -> Result<(), Error> {
        self.check_fresh_request(request_id)?;
        if now == 0 || now > MAX_SAFE_INTEGER {
            return Err(Error::InvalidInput);
        }
        if self.state == State::Deleted {
            return Err(Error::Deleted);
        }
        if self.revoked {
            return Err(Error::Revoked);
        }
        self.verify_identity(id)?;
        if now >= self.expires_at {
            return Err(Error::LeaseExpired);
        }
        if self.state != State::Active {
            return Err(Error::InvalidState);
        }
        if trigger == Trigger::Idle
            && !self
                .idle_policy
                .is_some_and(|policy| policy.is_idle(self.last_activity_at, now))
        {
            return Err(Error::NotIdle);
        }
        self.state = State::Suspending;
        self.pending_request_id = Some(request_id.to_owned());
        // Active compute remains charged until stop is confirmed.
        self.reserved = self.configured;
        debug_assert!(self.valid());
        Ok(())
    }

    /// Confirm stop of a suspending Cell. Releases CPU and RAM reservations
    /// while retaining scratch disk, storage quota charge, and `expires_at`.
    pub fn confirm_suspend(
        &mut self,
        request_id: &str,
        trigger: Trigger,
        now: u64,
    ) -> Result<SuspendReceipt, Error> {
        if !key(request_id) || now == 0 || now > MAX_SAFE_INTEGER {
            return Err(Error::InvalidInput);
        }
        if self.state != State::Suspending || self.pending_request_id.as_deref() != Some(request_id)
        {
            return Err(Error::InvalidState);
        }
        if now >= self.expires_at {
            return Err(Error::LeaseExpired);
        }
        let receipt = SuspendReceipt {
            request_id: request_id.to_owned(),
            cell_id: self.cell_id.clone(),
            generation: self.generation,
            host: self.host.clone(),
            runner: self.runner.clone(),
            owner: self.owner.clone(),
            trigger,
            state: State::Suspended,
            expires_at: self.expires_at,
            suspended_at: now,
            compute_released: true,
            storage_retained: true,
            scratch_gib: self.configured.scratch_gib,
        };
        if !receipt.valid() {
            return Err(Error::InvalidState);
        }
        self.state = State::Suspended;
        self.pending_request_id = None;
        self.reserved = self.storage_only_reserved();
        self.last_suspend = Some(receipt.clone());
        debug_assert!(self.valid());
        Ok(receipt)
    }

    /// Roll back a `Suspending` intent only when proven never sent to a worker.
    pub fn abort_suspend(&mut self, request_id: &str) -> Result<(), Error> {
        if self.state != State::Suspending || self.pending_request_id.as_deref() != Some(request_id)
        {
            return Err(Error::InvalidState);
        }
        self.state = State::Active;
        self.pending_request_id = None;
        self.reserved = self.configured;
        debug_assert!(self.valid());
        Ok(())
    }

    /// Begin waking a suspended Cell on its original host and runner.
    /// Requires active unexpired lease, exact Cell ID + prior generation match,
    /// no revocation or deletion, and available host/runner compute capacity.
    /// Scratch disk is already retained and charged, so only CPU and RAM are
    /// checked against available host headroom.
    pub fn begin_wake(
        &mut self,
        id: Identity<'_>,
        request_id: &str,
        available_host_capacity: Resources,
        now: u64,
    ) -> Result<(), Error> {
        self.check_fresh_request(request_id)?;
        if now == 0 || now > MAX_SAFE_INTEGER {
            return Err(Error::InvalidInput);
        }
        if self.state == State::Deleted {
            return Err(Error::Deleted);
        }
        if self.revoked {
            return Err(Error::Revoked);
        }
        self.verify_identity(id)?;
        if now >= self.expires_at {
            return Err(Error::LeaseExpired);
        }
        if self.state != State::Suspended {
            return Err(Error::InvalidState);
        }
        if self.generation >= MAX_SAFE_INTEGER {
            return Err(Error::InvalidState);
        }
        if available_host_capacity.vcpu < self.configured.vcpu
            || available_host_capacity.memory_mib < self.configured.memory_mib
        {
            return Err(Error::InsufficientCapacity);
        }
        self.state = State::Waking;
        self.pending_request_id = Some(request_id.to_owned());
        self.reserved = self.configured;
        debug_assert!(self.valid());
        Ok(())
    }

    /// Confirm boot of a waking Cell. Increments `generation` by 1 to fence
    /// delayed commands from prior generations and keeps `expires_at` unchanged.
    pub fn confirm_wake(&mut self, request_id: &str, now: u64) -> Result<WakeReceipt, Error> {
        if !key(request_id) || now == 0 || now > MAX_SAFE_INTEGER {
            return Err(Error::InvalidInput);
        }
        if self.revoked {
            return Err(Error::Revoked);
        }
        if self.state != State::Waking || self.pending_request_id.as_deref() != Some(request_id) {
            return Err(Error::InvalidState);
        }
        if now >= self.expires_at {
            return Err(Error::LeaseExpired);
        }
        let prior_generation = self.generation;
        let next_generation = prior_generation.checked_add(1).ok_or(Error::InvalidState)?;
        if next_generation > MAX_SAFE_INTEGER {
            return Err(Error::InvalidState);
        }
        let receipt = WakeReceipt {
            request_id: request_id.to_owned(),
            cell_id: self.cell_id.clone(),
            prior_generation,
            generation: next_generation,
            host: self.host.clone(),
            runner: self.runner.clone(),
            owner: self.owner.clone(),
            state: State::Active,
            expires_at: self.expires_at,
            woke_at: now,
            reserved: self.configured,
        };
        if !receipt.valid() {
            return Err(Error::InvalidState);
        }
        self.generation = next_generation;
        self.state = State::Active;
        self.pending_request_id = None;
        self.reserved = self.configured;
        self.last_activity_at = now;
        self.last_wake = Some(receipt.clone());
        debug_assert!(self.valid());
        Ok(receipt)
    }

    /// Roll back a `Waking` intent only when proven never booted on the worker.
    /// Restores storage-only reservation.
    pub fn abort_wake(&mut self, request_id: &str) -> Result<(), Error> {
        if self.state != State::Waking || self.pending_request_id.as_deref() != Some(request_id) {
            return Err(Error::InvalidState);
        }
        self.state = State::Suspended;
        self.pending_request_id = None;
        self.reserved = self.storage_only_reserved();
        debug_assert!(self.valid());
        Ok(())
    }

    /// Irreversibly revoke wake/suspend authority on this Cell.
    pub fn revoke(&mut self) {
        self.revoked = true;
    }

    /// Transition to terminal `Deleted` after verified removal of guest and disk.
    pub fn mark_deleted(&mut self) -> Result<(), Error> {
        if self.state == State::Deleted {
            return Err(Error::Deleted);
        }
        self.state = State::Deleted;
        self.pending_request_id = None;
        self.reserved = Resources::default();
        debug_assert!(self.valid());
        Ok(())
    }

    /// Fence delayed commands targeting prior generations or non-active Cells.
    pub fn check_command_generation(&self, generation: u64, now: u64) -> Result<(), Error> {
        if self.state == State::Deleted {
            return Err(Error::Deleted);
        }
        if self.revoked {
            return Err(Error::Revoked);
        }
        if now == 0 || now >= self.expires_at {
            return Err(Error::LeaseExpired);
        }
        if generation != self.generation {
            return Err(Error::StaleGeneration);
        }
        if self.state != State::Active {
            return Err(Error::InvalidState);
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::{Value, json};

    const CELL: &str = "c-0123456789abcdef0123456789abcdef";
    const OTHER_CELL: &str = "c-fedcba9876543210fedcba9876543210";
    const REQ_SUSPEND: &str = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
    const REQ_WAKE: &str = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";
    const REQ_SUSPEND_2: &str = "cccccccccccccccccccccccccccccccc";
    const REQ_WAKE_2: &str = "dddddddddddddddddddddddddddddddd";

    fn resources() -> Resources {
        Resources {
            vcpu: 1,
            memory_mib: 1024,
            scratch_gib: 4,
        }
    }

    fn identity(generation: u64) -> Identity<'static> {
        Identity {
            cell_id: CELL,
            generation,
            host: "worker-01",
            runner: "builder",
            owner: "alice",
        }
    }

    fn active_record(idle_timeout: Option<u64>) -> Record {
        Record::active(
            CELL,
            1,
            "worker-01",
            "builder",
            "alice",
            5000,
            resources(),
            idle_timeout.map(|t| IdlePolicy::new(t).unwrap()),
            1000,
        )
        .unwrap()
    }

    #[test]
    fn idle_policy_enforces_bounds_and_strict_json() {
        assert_eq!(
            IdlePolicy::new(MIN_IDLE_TIMEOUT_SECONDS - 1),
            Err(Error::InvalidPolicy)
        );
        assert_eq!(
            IdlePolicy::new(MAX_IDLE_TIMEOUT_SECONDS + 1),
            Err(Error::InvalidPolicy)
        );
        let min = IdlePolicy::new(MIN_IDLE_TIMEOUT_SECONDS).unwrap();
        let max = IdlePolicy::new(MAX_IDLE_TIMEOUT_SECONDS).unwrap();
        assert!(min.valid());
        assert!(max.valid());
        assert!(!min.is_idle(1000, 1029));
        assert!(min.is_idle(1000, 1030));
        assert!(!min.is_idle(1000, 999));
        assert!(!min.is_idle(0, 1030));

        assert_eq!(
            IdlePolicy::parse(br#"{"idle_timeout_seconds":60}"#),
            Some(IdlePolicy {
                idle_timeout_seconds: 60
            })
        );
        for bad in [
            br#"{"idle_timeout_seconds":29}"#.as_slice(),
            br#"{"idle_timeout_seconds":3601}"#,
            br#"{"idle_timeout_seconds":60,"extra":1}"#,
            br#"{"idle_timeout_seconds":60,"idle_timeout_seconds":60}"#,
            br#"[60]"#,
            br#"{"idle_timeout_seconds":"60"}"#,
            br#"{"idle_timeout_seconds":60.0}"#,
            b"",
        ] {
            assert!(IdlePolicy::parse(bad).is_none());
        }
    }

    #[test]
    fn explicit_and_idle_suspend_free_compute_only_after_confirmation_and_retain_storage() {
        // Explicit suspend works even before idle timeout elapses.
        let mut rec = active_record(Some(300));
        assert_eq!(rec.reserved, resources());
        assert_eq!(
            rec.begin_suspend(identity(1), REQ_SUSPEND, Trigger::Idle, 1299),
            Err(Error::NotIdle)
        );
        rec.begin_suspend(identity(1), REQ_SUSPEND, Trigger::Explicit, 1050)
            .unwrap();
        assert_eq!(rec.state, State::Suspending);
        // Compute is NOT freed while stop is still unconfirmed.
        assert_eq!(rec.reserved, resources());
        assert!(rec.state.holds_compute());
        assert!(rec.state.retains_storage());

        let receipt = rec
            .confirm_suspend(REQ_SUSPEND, Trigger::Explicit, 1055)
            .unwrap();
        assert_eq!(rec.state, State::Suspended);
        assert!(!rec.state.holds_compute());
        assert!(rec.state.retains_storage());
        assert!(rec.state.blocks_disable());
        assert_eq!(rec.expires_at, 5000);
        assert_eq!(
            rec.reserved,
            Resources {
                vcpu: 0,
                memory_mib: 0,
                scratch_gib: 4
            }
        );
        assert_eq!(receipt.expires_at, 5000);
        assert_eq!(receipt.generation, 1);
        assert!(receipt.compute_released);
        assert!(receipt.storage_retained);
        assert_eq!(receipt.scratch_gib, 4);
        assert_eq!(receipt.trigger, Trigger::Explicit);

        // Idle suspend succeeds once idle_timeout_seconds has elapsed.
        let mut idle_rec = active_record(Some(300));
        idle_rec
            .begin_suspend(identity(1), REQ_SUSPEND_2, Trigger::Idle, 1300)
            .unwrap();
        let idle_receipt = idle_rec
            .confirm_suspend(REQ_SUSPEND_2, Trigger::Idle, 1301)
            .unwrap();
        assert_eq!(idle_receipt.trigger, Trigger::Idle);
        assert_eq!(idle_rec.reserved.scratch_gib, 4);
        assert_eq!(idle_rec.reserved.vcpu, 0);
        assert_eq!(idle_rec.reserved.memory_mib, 0);

        // Idle suspend without a configured IdlePolicy is refused.
        let mut no_policy = active_record(None);
        assert_eq!(
            no_policy.begin_suspend(identity(1), REQ_SUSPEND, Trigger::Idle, 4000),
            Err(Error::NotIdle)
        );
    }

    #[test]
    fn wake_increments_generation_keeps_expiry_and_fences_prior_generation() {
        let mut rec = active_record(Some(60));
        rec.begin_suspend(identity(1), REQ_SUSPEND, Trigger::Explicit, 1100)
            .unwrap();
        rec.confirm_suspend(REQ_SUSPEND, Trigger::Explicit, 1102)
            .unwrap();

        // Host has CPU+RAM headroom, 0 free scratch (scratch is already charged!).
        let compute_only_headroom = Resources {
            vcpu: 1,
            memory_mib: 1024,
            scratch_gib: 0,
        };
        rec.begin_wake(identity(1), REQ_WAKE, compute_only_headroom, 1500)
            .unwrap();
        assert_eq!(rec.state, State::Waking);
        assert_eq!(rec.reserved, resources());

        let wake = rec.confirm_wake(REQ_WAKE, 1505).unwrap();
        assert_eq!(rec.state, State::Active);
        assert_eq!(rec.generation, 2);
        assert_eq!(rec.expires_at, 5000);
        assert_eq!(rec.last_activity_at, 1505);
        assert_eq!(wake.prior_generation, 1);
        assert_eq!(wake.generation, 2);
        assert_eq!(wake.expires_at, 5000);
        assert_eq!(wake.reserved, resources());

        // Delayed commands for generation 1 are fenced; generation 2 is accepted.
        assert_eq!(
            rec.check_command_generation(1, 1510),
            Err(Error::StaleGeneration)
        );
        assert!(rec.check_command_generation(2, 1510).is_ok());

        // Second suspend/wake cycle advances generation 2 -> 3 with same expiry.
        rec.begin_suspend(identity(2), REQ_SUSPEND_2, Trigger::Idle, 1565)
            .unwrap();
        rec.confirm_suspend(REQ_SUSPEND_2, Trigger::Idle, 1566)
            .unwrap();
        rec.begin_wake(identity(2), REQ_WAKE_2, compute_only_headroom, 1600)
            .unwrap();
        let wake2 = rec.confirm_wake(REQ_WAKE_2, 1602).unwrap();
        assert_eq!(wake2.prior_generation, 2);
        assert_eq!(wake2.generation, 3);
        assert_eq!(rec.expires_at, 5000);
    }

    #[test]
    fn wake_refuses_stale_generation_expiry_deletion_revocation_capacity_and_identity_mismatch() {
        let mut suspended = active_record(Some(60));
        suspended
            .begin_suspend(identity(1), REQ_SUSPEND, Trigger::Explicit, 1100)
            .unwrap();
        suspended
            .confirm_suspend(REQ_SUSPEND, Trigger::Explicit, 1101)
            .unwrap();

        let cap = resources();

        // Stale or future generation rejected.
        assert_eq!(
            suspended.begin_wake(identity(2), REQ_WAKE, cap, 1200),
            Err(Error::StaleGeneration)
        );

        // Duplicate request ID (reusing suspend request_id) rejected.
        assert_eq!(
            suspended.begin_wake(identity(1), REQ_SUSPEND, cap, 1200),
            Err(Error::DuplicateRequest)
        );

        // Cross-host, cross-runner, cross-owner, wrong cell_id all refused.
        for bad_id in [
            Identity {
                cell_id: OTHER_CELL,
                ..identity(1)
            },
            Identity {
                host: "worker-02",
                ..identity(1)
            },
            Identity {
                runner: "other-runner",
                ..identity(1)
            },
            Identity {
                owner: "bob",
                ..identity(1)
            },
        ] {
            assert_eq!(
                suspended.begin_wake(bad_id, REQ_WAKE, cap, 1200),
                Err(Error::IdentityMismatch)
            );
        }

        // Insufficient CPU or RAM capacity refused without mutating state.
        for low in [
            Resources {
                vcpu: 0,
                memory_mib: 1024,
                scratch_gib: 10,
            },
            Resources {
                vcpu: 2,
                memory_mib: 512,
                scratch_gib: 10,
            },
        ] {
            assert_eq!(
                suspended.begin_wake(identity(1), REQ_WAKE, low, 1200),
                Err(Error::InsufficientCapacity)
            );
            assert_eq!(suspended.state, State::Suspended);
        }

        // Expired lease refused (at exact deadline and past deadline).
        assert_eq!(
            suspended.begin_wake(identity(1), REQ_WAKE, cap, 5000),
            Err(Error::LeaseExpired)
        );
        assert_eq!(
            suspended.begin_wake(identity(1), REQ_WAKE, cap, 5001),
            Err(Error::LeaseExpired)
        );

        // Revoked Cell refuses wake.
        let mut revoked = suspended.clone();
        revoked.revoke();
        assert_eq!(
            revoked.begin_wake(identity(1), REQ_WAKE, cap, 1200),
            Err(Error::Revoked)
        );

        // Deleted Cell refuses wake and releases storage.
        let mut deleted = suspended.clone();
        deleted.mark_deleted().unwrap();
        assert_eq!(deleted.state, State::Deleted);
        assert_eq!(deleted.reserved, Resources::default());
        assert!(!deleted.state.retains_storage());
        assert!(!deleted.state.blocks_disable());
        assert_eq!(
            deleted.begin_wake(identity(1), REQ_WAKE, cap, 1200),
            Err(Error::Deleted)
        );
    }

    #[test]
    fn abort_unsent_restores_prior_state_and_strict_wire_parsing_rejects_tampering() {
        let mut rec = active_record(Some(60));
        rec.begin_suspend(identity(1), REQ_SUSPEND, Trigger::Explicit, 1100)
            .unwrap();
        rec.abort_suspend(REQ_SUSPEND).unwrap();
        assert_eq!(rec.state, State::Active);
        assert_eq!(rec.reserved, resources());

        rec.begin_suspend(identity(1), REQ_SUSPEND, Trigger::Explicit, 1100)
            .unwrap();
        let sr = rec
            .confirm_suspend(REQ_SUSPEND, Trigger::Explicit, 1105)
            .unwrap();
        assert_eq!(
            SuspendReceipt::parse(&serde_json::to_vec(&sr).unwrap()),
            Some(sr.clone())
        );

        rec.begin_wake(identity(1), REQ_WAKE, resources(), 1200)
            .unwrap();
        rec.abort_wake(REQ_WAKE).unwrap();
        assert_eq!(rec.state, State::Suspended);
        assert_eq!(rec.reserved.vcpu, 0);
        assert_eq!(rec.reserved.memory_mib, 0);
        assert_eq!(rec.reserved.scratch_gib, 4);

        rec.begin_wake(identity(1), REQ_WAKE, resources(), 1200)
            .unwrap();
        let wr = rec.confirm_wake(REQ_WAKE, 1205).unwrap();
        assert_eq!(
            WakeReceipt::parse(&serde_json::to_vec(&wr).unwrap()),
            Some(wr)
        );

        // Strict Record JSON roundtrip & tamper rejection.
        let raw = serde_json::to_vec(&rec).unwrap();
        assert_eq!(Record::parse(&raw), Some(rec.clone()));
        let wire: Value = serde_json::from_slice(&raw).unwrap();

        // Duplicate key rejected.
        let dup = wire
            .to_string()
            .replace(r#""revoked":false"#, r#""revoked":false,"revoked":true"#);
        assert!(Record::parse(dup.as_bytes()).is_none());

        // Extra field rejected.
        let mut extra = wire.clone();
        extra["extra"] = json!(true);
        assert!(Record::parse(extra.to_string().as_bytes()).is_none());

        // Tampered expiry mismatch between record and receipt rejected.
        let mut extended = wire.clone();
        extended["expires_at"] = json!(6000);
        assert!(Record::parse(extended.to_string().as_bytes()).is_none());

        // Suspended record with released scratch_gib rejected.
        let mut sus = active_record(None);
        sus.begin_suspend(identity(1), REQ_SUSPEND, Trigger::Explicit, 1100)
            .unwrap();
        sus.confirm_suspend(REQ_SUSPEND, Trigger::Explicit, 1101)
            .unwrap();
        let mut zero_disk = json!(sus);
        zero_disk["reserved"]["scratch_gib"] = json!(0);
        assert!(Record::parse(zero_disk.to_string().as_bytes()).is_none());

        // Suspended record claiming compute_released=false or storage_retained=false rejected.
        let mut bad_sr = json!(sr);
        bad_sr["storage_retained"] = json!(false);
        assert!(SuspendReceipt::parse(bad_sr.to_string().as_bytes()).is_none());
        let mut bad_sr2 = json!(sr);
        bad_sr2["compute_released"] = json!(false);
        assert!(SuspendReceipt::parse(bad_sr2.to_string().as_bytes()).is_none());
    }
}
