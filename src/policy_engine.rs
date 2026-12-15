//! Pure deterministic IAM/Cedar-style Cloud Policy Engine (RC105).
//!
//! Provides strictly validated, canonical JSON-parseable RBAC, ABAC, Org SCP
//! guardrails, AI agent permission boundaries, resource-based sharing policies,
//! and human-in-the-loop (`RequireApproval`) evaluation with full audit traces.
//!
//! # Deterministic Precedence
//!
//! Evaluation is completely deterministic and independent of the input ordering
//! of `policies` or `statements`:
//!
//! 1. **Request validation**: an invalid `EvalRequest` fails closed with
//!    `Decision::Deny` (`"invalid_request"`).
//! 2. **Explicit `Forbid` wins**: any matching `Forbid` statement in ANY
//!    enabled applicable policy (`OrgScp`, `AgentBoundary`, `Team`, `User`,
//!    `Resource`) immediately returns `Decision::Deny` (`"explicit_forbid"`).
//!    Break-glass `Operator` principals (`attributes["break_glass"] == "true"`)
//!    bypass `OrgScp` policies only; non-operator principals can never invoke
//!    break-glass.
//! 3. **Org SCP Ceiling**: every enabled applicable `OrgScp` marked
//!    `enforcing_ceiling: true` acts as an allowlist ceiling — the request MUST
//!    match at least one `Permit` or `RequireApproval` statement inside each
//!    such SCP, otherwise evaluation returns `Decision::Deny`
//!    (`"denied_by_scp_ceiling"`). Guardrail SCPs (`enforcing_ceiling: false`)
//!    enforce `Forbid` and `RequireApproval` statements without requiring an
//!    explicit SCP allowlist. An `OrgScp` never grants standalone access on its
//!    own.
//! 4. **Agent Permission Boundary**: if the principal is `PrincipalKind::Agent`
//!    and one or more enabled `AgentBoundary` policies are attached to the
//!    agent itself and/or its `owner_user_id`, each attached boundary tier
//!    (agent-specific boundaries if present; owner-level boundaries if present)
//!    MUST match at least one `Permit` or `RequireApproval` statement;
//!    otherwise evaluation returns `Decision::Deny`
//!    (`"exceeds_agent_boundary"`). An `AgentBoundary` caps maximum privileges
//!    and never grants standalone access on its own.
//! 5. **`RequireApproval` (HITL)**: if any matching `RequireApproval` statement
//!    matched across any enabled applicable policy (and passed steps 2-4),
//!    evaluation returns `Decision::RequireApproval` (`"require_approval"`).
//! 6. **Explicit `Permit`**: if at least one `Permit` statement matched from a
//!    granting scope (`User`, `Team`, or `Resource`), evaluation returns
//!    `Decision::Permit` (`"explicit_permit"`).
//! 7. **Default Deny**: otherwise evaluation returns `Decision::Deny`
//!    (`"default_deny"`).

use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

pub const MAX_POLICY_BYTES: usize = 16_384;
pub const MAX_SIMULATE_BYTES: usize = 16_384;
pub const MAX_STATEMENTS_PER_POLICY: usize = 64;
pub const MAX_ITEMS_PER_LIST: usize = 64;
pub const MAX_CONDITIONS_PER_STATEMENT: usize = 32;
pub const MAX_DRAFT_POLICIES: usize = 16;
pub const MAX_CONTEXT_KEYS: usize = 64;
pub const MAX_ATTRIBUTES: usize = 32;
pub const MIN_PRIORITY: i32 = -10_000;
pub const MAX_PRIORITY: i32 = 10_000;

/// Canonical domain-namespaced actions recognized across the Cells Cloud plane.
pub const KNOWN_ACTIONS: &[&str] = &[
    "compute:launch",
    "compute:stop",
    "compute:delete",
    "compute:exec",
    "compute:ssh",
    "storage:volume_create",
    "storage:volume_attach_rwx",
    "storage:snapshot_create",
    "network:sdn_create",
    "network:egress_custom",
    "network:ingress_create",
    "gpu:attach",
    "secret:attach",
    "service:create_long_running",
];

#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ValidationError {
    PayloadTooLarge,
    MalformedJson,
    InvalidPolicyId,
    InvalidPolicyName,
    InvalidTargetId,
    InvalidPriority,
    InvalidCeilingScope,
    InvalidDescription,
    EmptyStatements,
    TooManyStatements,
    DuplicateStatementId,
    InvalidStatementId,
    EmptyActions,
    TooManyActions,
    InvalidActionPattern,
    EmptyResources,
    TooManyResources,
    InvalidResourcePattern,
    EmptyPrincipals,
    TooManyPrincipals,
    InvalidPrincipalPattern,
    TooManyConditions,
    InvalidConditionKey,
    InvalidConditionValue,
    InvalidCidr,
    InvalidPrincipal,
    InvalidAction,
    InvalidResource,
    TooManyContextEntries,
    TooManyDraftPolicies,
    DuplicateDraftPolicyId,
}

impl fmt::Display for ValidationError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let msg = match self {
            Self::PayloadTooLarge => "policy payload exceeds maximum allowed size",
            Self::MalformedJson => "payload must be a valid canonical JSON object",
            Self::InvalidPolicyId => "invalid policy id",
            Self::InvalidPolicyName => "invalid policy name",
            Self::InvalidTargetId => "invalid target_id for policy scope",
            Self::InvalidPriority => "priority out of allowed range (-10000..=10000)",
            Self::InvalidCeilingScope => "enforcing_ceiling is only valid for org_scp policies",
            Self::InvalidDescription => "invalid description",
            Self::EmptyStatements => "policy must contain at least one statement",
            Self::TooManyStatements => "policy exceeds maximum statement count",
            Self::DuplicateStatementId => "duplicate statement sid within policy",
            Self::InvalidStatementId => "invalid statement sid",
            Self::EmptyActions => "statement must contain at least one action",
            Self::TooManyActions => "statement exceeds maximum action count",
            Self::InvalidActionPattern => "invalid action pattern",
            Self::EmptyResources => "statement must contain at least one resource",
            Self::TooManyResources => "statement exceeds maximum resource count",
            Self::InvalidResourcePattern => "invalid resource pattern",
            Self::EmptyPrincipals => "statement must contain at least one principal",
            Self::TooManyPrincipals => "statement exceeds maximum principal count",
            Self::InvalidPrincipalPattern => "invalid principal pattern",
            Self::TooManyConditions => "statement exceeds maximum condition count",
            Self::InvalidConditionKey => "invalid condition key",
            Self::InvalidConditionValue => "invalid condition value",
            Self::InvalidCidr => "invalid IPv4/IPv6 CIDR notation",
            Self::InvalidPrincipal => "invalid principal reference",
            Self::InvalidAction => "invalid concrete action name",
            Self::InvalidResource => "invalid resource reference",
            Self::TooManyContextEntries => "too many context entries",
            Self::TooManyDraftPolicies => "too many draft policies in simulation request",
            Self::DuplicateDraftPolicyId => "duplicate draft policy id in simulation request",
        };
        f.write_str(msg)
    }
}

impl std::error::Error for ValidationError {}

/// Policy scope defining how a policy attaches and participates in evaluation.
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PolicyScope {
    OrgScp,
    AgentBoundary,
    Team,
    User,
    Resource,
}

impl PolicyScope {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::OrgScp => "org_scp",
            Self::AgentBoundary => "agent_boundary",
            Self::Team => "team",
            Self::User => "user",
            Self::Resource => "resource",
        }
    }

    pub fn parse_str(value: &str) -> Option<Self> {
        match value {
            "org_scp" => Some(Self::OrgScp),
            "agent_boundary" => Some(Self::AgentBoundary),
            "team" => Some(Self::Team),
            "user" => Some(Self::User),
            "resource" => Some(Self::Resource),
            _ => None,
        }
    }

    const fn sort_rank(self) -> u8 {
        match self {
            Self::OrgScp => 0,
            Self::AgentBoundary => 1,
            Self::Team => 2,
            Self::User => 3,
            Self::Resource => 4,
        }
    }

    const fn is_granting_scope(self) -> bool {
        matches!(self, Self::Team | Self::User | Self::Resource)
    }
}

/// Effect of a single policy statement.
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum StatementEffect {
    Permit,
    Forbid,
    RequireApproval,
}

impl StatementEffect {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Permit => "permit",
            Self::Forbid => "forbid",
            Self::RequireApproval => "require_approval",
        }
    }

    pub fn parse_str(value: &str) -> Option<Self> {
        match value {
            "permit" => Some(Self::Permit),
            "forbid" => Some(Self::Forbid),
            "require_approval" => Some(Self::RequireApproval),
            _ => None,
        }
    }
}

/// Kind of caller principal being authorized.
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PrincipalKind {
    User,
    Agent,
    Team,
    Operator,
    Service,
}

impl PrincipalKind {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::User => "user",
            Self::Agent => "agent",
            Self::Team => "team",
            Self::Operator => "operator",
            Self::Service => "service",
        }
    }

    pub fn parse_str(value: &str) -> Option<Self> {
        match value {
            "user" => Some(Self::User),
            "agent" => Some(Self::Agent),
            "team" => Some(Self::Team),
            "operator" => Some(Self::Operator),
            "service" => Some(Self::Service),
            _ => None,
        }
    }
}

/// Principal identity and attributes supplied for authorization evaluation.
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PrincipalRef {
    pub kind: PrincipalKind,
    pub id: String,
    #[serde(default)]
    pub teams: Vec<String>,
    #[serde(default)]
    pub owner_user_id: Option<String>,
    #[serde(default)]
    pub attributes: BTreeMap<String, String>,
}

impl PrincipalRef {
    /// Only an `Operator` explicitly carrying `break_glass == "true"` is
    /// considered break-glass (exempt from `OrgScp` guardrails).
    pub fn is_break_glass(&self) -> bool {
        self.kind == PrincipalKind::Operator
            && self
                .attributes
                .get("break_glass")
                .map(String::as_str)
                .is_some_and(|v| v == "true")
    }

    pub fn validate(&self) -> Result<(), ValidationError> {
        if !valid_slug(&self.id, 63) {
            return Err(ValidationError::InvalidPrincipal);
        }
        if self.teams.len() > MAX_ITEMS_PER_LIST || !self.teams.iter().all(|t| valid_slug(t, 63)) {
            return Err(ValidationError::InvalidPrincipal);
        }
        if let Some(owner) = &self.owner_user_id
            && !valid_slug(owner, 63)
        {
            return Err(ValidationError::InvalidPrincipal);
        }
        if self.attributes.len() > MAX_ATTRIBUTES {
            return Err(ValidationError::InvalidPrincipal);
        }
        for (k, v) in &self.attributes {
            if !valid_context_key(k) || !valid_value_text(v, 256) {
                return Err(ValidationError::InvalidPrincipal);
            }
        }
        Ok(())
    }
}

/// Concrete domain-namespaced action name (e.g. `compute:launch`).
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(transparent)]
pub struct ActionName(String);

impl ActionName {
    pub fn new(value: impl Into<String>) -> Result<Self, ValidationError> {
        let s = value.into();
        if valid_concrete_action(&s) {
            Ok(Self(s))
        } else {
            Err(ValidationError::InvalidAction)
        }
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }

    pub fn validate(&self) -> Result<(), ValidationError> {
        if valid_concrete_action(&self.0) {
            Ok(())
        } else {
            Err(ValidationError::InvalidAction)
        }
    }

    pub fn matches_pattern(&self, pattern: &str) -> bool {
        action_matches(pattern, &self.0)
    }
}

impl fmt::Display for ActionName {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

/// Target resource metadata supplied for authorization evaluation.
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ResourceRef {
    pub kind: String,
    pub id: String,
    #[serde(default)]
    pub owner: Option<String>,
    #[serde(default)]
    pub team: Option<String>,
    #[serde(default)]
    pub region: Option<String>,
    #[serde(default)]
    pub labels: BTreeMap<String, String>,
}

impl ResourceRef {
    pub fn validate(&self) -> Result<(), ValidationError> {
        if !valid_slug(&self.kind, 32) || !valid_resource_id_value(&self.id) {
            return Err(ValidationError::InvalidResource);
        }
        if let Some(owner) = &self.owner
            && !valid_slug(owner, 63)
        {
            return Err(ValidationError::InvalidResource);
        }
        if let Some(team) = &self.team
            && !valid_slug(team, 63)
        {
            return Err(ValidationError::InvalidResource);
        }
        if let Some(region) = &self.region
            && !valid_slug(region, 63)
        {
            return Err(ValidationError::InvalidResource);
        }
        if self.labels.len() > MAX_ATTRIBUTES {
            return Err(ValidationError::InvalidResource);
        }
        for (k, v) in &self.labels {
            if !valid_context_key(k) || !valid_value_text(v, 256) {
                return Err(ValidationError::InvalidResource);
            }
        }
        Ok(())
    }
}

/// Typed context value for deterministic ABAC condition evaluation.
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(untagged)]
pub enum ContextValue {
    Bool(bool),
    Int(i64),
    String(String),
    StringList(Vec<String>),
}

impl ContextValue {
    fn valid(&self) -> bool {
        match self {
            Self::Bool(_) | Self::Int(_) => true,
            Self::String(s) => valid_value_text(s, 256),
            Self::StringList(list) => {
                list.len() <= MAX_ITEMS_PER_LIST
                    && list.iter().all(|item| valid_value_text(item, 256))
            }
        }
    }
}

/// Structured, deterministic ABAC predicate (no regex or arbitrary scripting).
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "op", rename_all = "snake_case", deny_unknown_fields)]
pub enum PolicyCondition {
    StringEquals { key: String, value: String },
    StringNotEquals { key: String, value: String },
    StringIn { key: String, values: Vec<String> },
    StringPrefix { key: String, prefix: String },
    NumericLte { key: String, value: i64 },
    NumericGte { key: String, value: i64 },
    NumericLt { key: String, value: i64 },
    NumericGt { key: String, value: i64 },
    BoolEquals { key: String, value: bool },
    IpInCidr { key: String, cidr: String },
}

impl PolicyCondition {
    pub fn validate(&self) -> Result<(), ValidationError> {
        let key = self.key();
        if !valid_context_key(key) {
            return Err(ValidationError::InvalidConditionKey);
        }
        match self {
            Self::StringEquals { value, .. } | Self::StringNotEquals { value, .. } => {
                if !valid_value_text(value, 256) {
                    return Err(ValidationError::InvalidConditionValue);
                }
            }
            Self::StringPrefix { prefix, .. } => {
                if prefix.is_empty() || !valid_value_text(prefix, 256) {
                    return Err(ValidationError::InvalidConditionValue);
                }
            }
            Self::StringIn { values, .. } => {
                if values.is_empty()
                    || values.len() > MAX_ITEMS_PER_LIST
                    || !values.iter().all(|v| valid_value_text(v, 256))
                {
                    return Err(ValidationError::InvalidConditionValue);
                }
            }
            Self::NumericLte { .. }
            | Self::NumericGte { .. }
            | Self::NumericLt { .. }
            | Self::NumericGt { .. }
            | Self::BoolEquals { .. } => {}
            Self::IpInCidr { cidr, .. } => {
                if parse_cidr(cidr).is_none() {
                    return Err(ValidationError::InvalidCidr);
                }
            }
        }
        Ok(())
    }

    pub fn key(&self) -> &str {
        match self {
            Self::StringEquals { key, .. }
            | Self::StringNotEquals { key, .. }
            | Self::StringIn { key, .. }
            | Self::StringPrefix { key, .. }
            | Self::NumericLte { key, .. }
            | Self::NumericGte { key, .. }
            | Self::NumericLt { key, .. }
            | Self::NumericGt { key, .. }
            | Self::BoolEquals { key, .. }
            | Self::IpInCidr { key, .. } => key,
        }
    }

    fn matches(&self, req: &EvalRequest) -> bool {
        let Some(actual) = resolve_context(req, self.key()) else {
            return false;
        };
        match self {
            Self::StringEquals { value, .. } => {
                let expected = resolve_template_value(value, &req.principal);
                match actual {
                    ContextValue::String(s) => s == expected,
                    ContextValue::StringList(list) => list.iter().any(|s| s == &expected),
                    _ => false,
                }
            }
            Self::StringNotEquals { value, .. } => {
                let expected = resolve_template_value(value, &req.principal);
                match actual {
                    ContextValue::String(s) => s != expected,
                    ContextValue::StringList(list) => list.iter().all(|s| s != &expected),
                    _ => false,
                }
            }
            Self::StringIn { values, .. } => match actual {
                ContextValue::String(s) => values
                    .iter()
                    .any(|v| resolve_template_value(v, &req.principal) == s),
                ContextValue::StringList(list) => list.iter().any(|s| {
                    values
                        .iter()
                        .any(|v| resolve_template_value(v, &req.principal) == *s)
                }),
                _ => false,
            },
            Self::StringPrefix { prefix, .. } => match actual {
                ContextValue::String(s) => s.starts_with(prefix.as_str()),
                ContextValue::StringList(list) => {
                    list.iter().any(|s| s.starts_with(prefix.as_str()))
                }
                _ => false,
            },
            Self::NumericLte { value, .. } => match actual {
                ContextValue::Int(n) => n <= *value,
                _ => false,
            },
            Self::NumericGte { value, .. } => match actual {
                ContextValue::Int(n) => n >= *value,
                _ => false,
            },
            Self::NumericLt { value, .. } => match actual {
                ContextValue::Int(n) => n < *value,
                _ => false,
            },
            Self::NumericGt { value, .. } => match actual {
                ContextValue::Int(n) => n > *value,
                _ => false,
            },
            Self::BoolEquals { value, .. } => match actual {
                ContextValue::Bool(b) => b == *value,
                _ => false,
            },
            Self::IpInCidr { cidr, .. } => {
                let Some(parsed_cidr) = parse_cidr(cidr) else {
                    return false;
                };
                match actual {
                    ContextValue::String(ip_str) => ip_str
                        .parse::<IpAddr>()
                        .ok()
                        .is_some_and(|ip| parsed_cidr.contains(ip)),
                    _ => false,
                }
            }
        }
    }
}

fn default_principals() -> Vec<String> {
    vec!["*".to_string()]
}

fn default_true() -> bool {
    true
}

/// Single authorization rule inside a `PolicyDocument`.
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PolicyStatement {
    pub sid: String,
    pub effect: StatementEffect,
    pub actions: Vec<String>,
    pub resources: Vec<String>,
    #[serde(default = "default_principals")]
    pub principals: Vec<String>,
    #[serde(default)]
    pub conditions: Vec<PolicyCondition>,
    #[serde(default)]
    pub description: Option<String>,
}

impl PolicyStatement {
    pub fn validate(&self) -> Result<(), ValidationError> {
        if !valid_slug(&self.sid, 63) {
            return Err(ValidationError::InvalidStatementId);
        }
        if self.actions.is_empty() {
            return Err(ValidationError::EmptyActions);
        }
        if self.actions.len() > MAX_ITEMS_PER_LIST {
            return Err(ValidationError::TooManyActions);
        }
        if !self.actions.iter().all(|a| valid_action_pattern(a)) {
            return Err(ValidationError::InvalidActionPattern);
        }
        if self.resources.is_empty() {
            return Err(ValidationError::EmptyResources);
        }
        if self.resources.len() > MAX_ITEMS_PER_LIST {
            return Err(ValidationError::TooManyResources);
        }
        if !self.resources.iter().all(|r| valid_resource_pattern(r)) {
            return Err(ValidationError::InvalidResourcePattern);
        }
        if self.principals.is_empty() {
            return Err(ValidationError::EmptyPrincipals);
        }
        if self.principals.len() > MAX_ITEMS_PER_LIST {
            return Err(ValidationError::TooManyPrincipals);
        }
        if !self.principals.iter().all(|p| valid_principal_pattern(p)) {
            return Err(ValidationError::InvalidPrincipalPattern);
        }
        if self.conditions.len() > MAX_CONDITIONS_PER_STATEMENT {
            return Err(ValidationError::TooManyConditions);
        }
        for cond in &self.conditions {
            cond.validate()?;
        }
        if let Some(desc) = &self.description
            && !valid_description(desc)
        {
            return Err(ValidationError::InvalidDescription);
        }
        Ok(())
    }

    fn matches(&self, req: &EvalRequest) -> bool {
        self.principals
            .iter()
            .any(|pat| principal_matches(pat, &req.principal))
            && self
                .actions
                .iter()
                .any(|pat| req.action.matches_pattern(pat))
            && self
                .resources
                .iter()
                .any(|pat| resource_matches(pat, &req.resource, &req.principal))
            && self.conditions.iter().all(|cond| cond.matches(req))
    }
}

/// Complete IAM/Cedar-style policy document.
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PolicyDocument {
    pub id: String,
    pub name: String,
    pub scope: PolicyScope,
    #[serde(default)]
    pub target_id: Option<String>,
    #[serde(default = "default_true")]
    pub enabled: bool,
    #[serde(default)]
    pub priority: i32,
    #[serde(default)]
    pub enforcing_ceiling: bool,
    pub statements: Vec<PolicyStatement>,
    #[serde(default)]
    pub description: Option<String>,
}

impl PolicyDocument {
    /// Strictly parses and validates a canonical JSON object into a `PolicyDocument`.
    pub fn parse(bytes: &[u8]) -> Result<Self, ValidationError> {
        let doc: Self = parse_json_object(bytes, MAX_POLICY_BYTES)?;
        doc.validate()?;
        Ok(doc)
    }

    pub fn validate(&self) -> Result<(), ValidationError> {
        if !valid_slug(&self.id, 63) {
            return Err(ValidationError::InvalidPolicyId);
        }
        if !valid_name(&self.name) {
            return Err(ValidationError::InvalidPolicyName);
        }
        match self.scope {
            PolicyScope::OrgScp => {
                if self.target_id.as_deref().is_some_and(|t| !t.is_empty()) {
                    return Err(ValidationError::InvalidTargetId);
                }
            }
            PolicyScope::Team | PolicyScope::User | PolicyScope::AgentBoundary => {
                let Some(target) = self.target_id.as_deref() else {
                    return Err(ValidationError::InvalidTargetId);
                };
                if !valid_slug(target, 63) {
                    return Err(ValidationError::InvalidTargetId);
                }
            }
            PolicyScope::Resource => {
                let Some(target) = self.target_id.as_deref() else {
                    return Err(ValidationError::InvalidTargetId);
                };
                if target == "*" || !valid_resource_pattern(target) {
                    return Err(ValidationError::InvalidTargetId);
                }
            }
        }
        if !(MIN_PRIORITY..=MAX_PRIORITY).contains(&self.priority) {
            return Err(ValidationError::InvalidPriority);
        }
        if self.enforcing_ceiling && self.scope != PolicyScope::OrgScp {
            return Err(ValidationError::InvalidCeilingScope);
        }
        if let Some(desc) = &self.description
            && !valid_description(desc)
        {
            return Err(ValidationError::InvalidDescription);
        }
        if self.statements.is_empty() {
            return Err(ValidationError::EmptyStatements);
        }
        if self.statements.len() > MAX_STATEMENTS_PER_POLICY {
            return Err(ValidationError::TooManyStatements);
        }
        let mut sids = BTreeSet::new();
        for stmt in &self.statements {
            stmt.validate()?;
            if !sids.insert(stmt.sid.as_str()) {
                return Err(ValidationError::DuplicateStatementId);
            }
        }
        Ok(())
    }
}

/// Authorization request evaluated against a set of policies.
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct EvalRequest {
    pub principal: PrincipalRef,
    pub action: ActionName,
    pub resource: ResourceRef,
    #[serde(default)]
    pub context: BTreeMap<String, ContextValue>,
}

impl EvalRequest {
    pub fn parse(bytes: &[u8]) -> Result<Self, ValidationError> {
        let req: Self = parse_json_object(bytes, MAX_SIMULATE_BYTES)?;
        req.validate()?;
        Ok(req)
    }

    pub fn validate(&self) -> Result<(), ValidationError> {
        self.principal.validate()?;
        self.action.validate()?;
        self.resource.validate()?;
        if self.context.len() > MAX_CONTEXT_KEYS {
            return Err(ValidationError::TooManyContextEntries);
        }
        for (k, v) in &self.context {
            if !valid_context_key(k) {
                return Err(ValidationError::InvalidConditionKey);
            }
            if !v.valid() {
                return Err(ValidationError::InvalidConditionValue);
            }
        }
        Ok(())
    }
}

/// Admin Policy Simulator request supporting optional unsaved "what-if" draft policies.
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SimulateRequest {
    pub principal: PrincipalRef,
    pub action: ActionName,
    pub resource: ResourceRef,
    #[serde(default)]
    pub context: BTreeMap<String, ContextValue>,
    #[serde(default)]
    pub draft_policies: Vec<PolicyDocument>,
}

impl SimulateRequest {
    pub fn parse(bytes: &[u8]) -> Result<Self, ValidationError> {
        let req: Self = parse_json_object(bytes, MAX_SIMULATE_BYTES)?;
        req.validate()?;
        Ok(req)
    }

    pub fn validate(&self) -> Result<(), ValidationError> {
        self.as_eval_request().validate()?;
        if self.draft_policies.len() > MAX_DRAFT_POLICIES {
            return Err(ValidationError::TooManyDraftPolicies);
        }
        let mut seen = BTreeSet::new();
        for draft in &self.draft_policies {
            draft.validate()?;
            if !seen.insert(draft.id.as_str()) {
                return Err(ValidationError::DuplicateDraftPolicyId);
            }
        }
        Ok(())
    }

    pub fn as_eval_request(&self) -> EvalRequest {
        EvalRequest {
            principal: self.principal.clone(),
            action: self.action.clone(),
            resource: self.resource.clone(),
            context: self.context.clone(),
        }
    }
}

/// Final authorization decision.
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Decision {
    Permit,
    Deny,
    RequireApproval,
}

/// Reference to a single statement that matched during evaluation.
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MatchedStatement {
    pub policy_id: String,
    pub sid: String,
    pub scope: PolicyScope,
    pub effect: StatementEffect,
}

/// Per-policy trace record explaining how each policy participated in evaluation.
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PolicyTraceEntry {
    pub policy_id: String,
    pub policy_name: String,
    pub scope: PolicyScope,
    pub applicable: bool,
    pub status: String,
    pub matched_sids: Vec<String>,
}

/// Full deterministic evaluation trace for 403 error responses and Policy Simulator UI.
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct EvalTrace {
    pub evaluated_policies: Vec<PolicyTraceEntry>,
    pub explanation: String,
}

/// Deterministic policy evaluation outcome.
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct EvalResult {
    pub decision: Decision,
    pub reason: String,
    pub matched_forbids: Vec<MatchedStatement>,
    pub matched_approvals: Vec<MatchedStatement>,
    pub matched_permits: Vec<MatchedStatement>,
    pub trace: EvalTrace,
}

/// Evaluates an authorization request against a set of policies.
///
/// The result (decision, reason, matched statement lists, and trace order) is
/// strictly deterministic and invariant to input ordering of `policies` or
/// `statements`.
pub fn evaluate_policy(request: &EvalRequest, policies: &[PolicyDocument]) -> EvalResult {
    if let Err(err) = request.validate() {
        return EvalResult {
            decision: Decision::Deny,
            reason: "invalid_request".to_string(),
            matched_forbids: Vec::new(),
            matched_approvals: Vec::new(),
            matched_permits: Vec::new(),
            trace: EvalTrace {
                evaluated_policies: Vec::new(),
                explanation: format!("Denied: invalid authorization request ({err})"),
            },
        };
    }

    let mut ordered: Vec<&PolicyDocument> = policies.iter().collect();
    ordered.sort_by(|a, b| {
        a.scope
            .sort_rank()
            .cmp(&b.scope.sort_rank())
            .then_with(|| b.priority.cmp(&a.priority))
            .then_with(|| a.id.cmp(&b.id))
    });

    let mut matched_forbids = Vec::new();
    let mut matched_approvals = Vec::new();
    let mut matched_permits = Vec::new();
    let mut granting_permits = Vec::new();
    let mut trace_entries = Vec::with_capacity(ordered.len());

    let mut failed_scp_ceilings: Vec<String> = Vec::new();
    let mut has_agent_self_boundary = false;
    let mut agent_self_boundary_allowed = false;
    let mut agent_self_boundary_ids: Vec<String> = Vec::new();

    let mut has_owner_agent_boundary = false;
    let mut owner_agent_boundary_allowed = false;
    let mut owner_agent_boundary_ids: Vec<String> = Vec::new();

    let break_glass = request.principal.is_break_glass();

    for policy in ordered {
        if !policy.enabled {
            trace_entries.push(PolicyTraceEntry {
                policy_id: policy.id.clone(),
                policy_name: policy.name.clone(),
                scope: policy.scope,
                applicable: false,
                status: "disabled".to_string(),
                matched_sids: Vec::new(),
            });
            continue;
        }
        if policy.validate().is_err() {
            trace_entries.push(PolicyTraceEntry {
                policy_id: policy.id.clone(),
                policy_name: policy.name.clone(),
                scope: policy.scope,
                applicable: false,
                status: "invalid_policy".to_string(),
                matched_sids: Vec::new(),
            });
            continue;
        }

        if policy.scope == PolicyScope::OrgScp && break_glass {
            trace_entries.push(PolicyTraceEntry {
                policy_id: policy.id.clone(),
                policy_name: policy.name.clone(),
                scope: policy.scope,
                applicable: false,
                status: "skipped_break_glass".to_string(),
                matched_sids: Vec::new(),
            });
            continue;
        }

        if !policy_applies(policy, request) {
            trace_entries.push(PolicyTraceEntry {
                policy_id: policy.id.clone(),
                policy_name: policy.name.clone(),
                scope: policy.scope,
                applicable: false,
                status: "not_applicable".to_string(),
                matched_sids: Vec::new(),
            });
            continue;
        }

        let mut stmts: Vec<&PolicyStatement> = policy.statements.iter().collect();
        stmts.sort_by(|a, b| a.sid.cmp(&b.sid));

        let mut policy_matched_sids = Vec::new();
        let mut policy_allowed_by_permit_or_approval = false;
        let mut policy_had_forbid = false;

        for stmt in stmts {
            if !stmt.matches(request) {
                continue;
            }
            policy_matched_sids.push(stmt.sid.clone());
            let record = MatchedStatement {
                policy_id: policy.id.clone(),
                sid: stmt.sid.clone(),
                scope: policy.scope,
                effect: stmt.effect,
            };
            match stmt.effect {
                StatementEffect::Forbid => {
                    policy_had_forbid = true;
                    matched_forbids.push(record);
                }
                StatementEffect::RequireApproval => {
                    policy_allowed_by_permit_or_approval = true;
                    matched_approvals.push(record);
                }
                StatementEffect::Permit => {
                    policy_allowed_by_permit_or_approval = true;
                    if policy.scope.is_granting_scope() {
                        granting_permits.push(record.clone());
                    }
                    matched_permits.push(record);
                }
            }
        }

        let mut status = if policy_had_forbid {
            "matched_forbid"
        } else if !policy_matched_sids.is_empty() {
            "matched"
        } else {
            "no_match"
        };

        if policy.scope == PolicyScope::OrgScp
            && policy.enforcing_ceiling
            && !policy_allowed_by_permit_or_approval
        {
            failed_scp_ceilings.push(policy.id.clone());
            if !policy_had_forbid {
                status = "ceiling_failed";
            }
        }

        if policy.scope == PolicyScope::AgentBoundary
            && request.principal.kind == PrincipalKind::Agent
        {
            let target = policy.target_id.as_deref().unwrap_or("");
            if target == request.principal.id {
                has_agent_self_boundary = true;
                agent_self_boundary_ids.push(policy.id.clone());
                if policy_allowed_by_permit_or_approval {
                    agent_self_boundary_allowed = true;
                }
            }
            if request.principal.owner_user_id.as_deref() == Some(target) {
                has_owner_agent_boundary = true;
                owner_agent_boundary_ids.push(policy.id.clone());
                if policy_allowed_by_permit_or_approval {
                    owner_agent_boundary_allowed = true;
                }
            }
            if !policy_had_forbid && !policy_allowed_by_permit_or_approval {
                status = "boundary_failed";
            }
        }

        trace_entries.push(PolicyTraceEntry {
            policy_id: policy.id.clone(),
            policy_name: policy.name.clone(),
            scope: policy.scope,
            applicable: true,
            status: status.to_string(),
            matched_sids: policy_matched_sids,
        });
    }

    matched_forbids.sort();
    matched_approvals.sort();
    matched_permits.sort();
    granting_permits.sort();
    failed_scp_ceilings.sort();

    // 2. Explicit Forbid always wins.
    if !matched_forbids.is_empty() {
        let cites = format_matched_list(&matched_forbids);
        return EvalResult {
            decision: Decision::Deny,
            reason: "explicit_forbid".to_string(),
            matched_forbids,
            matched_approvals,
            matched_permits,
            trace: EvalTrace {
                evaluated_policies: trace_entries,
                explanation: format!(
                    "Denied {} for {}:{} on {}:{}: explicit forbid matched ({cites})",
                    request.action,
                    request.principal.kind.as_str(),
                    request.principal.id,
                    request.resource.kind,
                    request.resource.id
                ),
            },
        };
    }

    // 3. Enforcing Org SCP ceiling check.
    if !failed_scp_ceilings.is_empty() {
        let cites = failed_scp_ceilings.join(", ");
        return EvalResult {
            decision: Decision::Deny,
            reason: "denied_by_scp_ceiling".to_string(),
            matched_forbids,
            matched_approvals,
            matched_permits,
            trace: EvalTrace {
                evaluated_policies: trace_entries,
                explanation: format!(
                    "Denied {} for {}:{}: action is outside enforcing org SCP ceiling ({cites})",
                    request.action,
                    request.principal.kind.as_str(),
                    request.principal.id
                ),
            },
        };
    }

    // 4. Agent permission boundary cap.
    if request.principal.kind == PrincipalKind::Agent {
        let mut violated_boundaries = Vec::new();
        if has_agent_self_boundary && !agent_self_boundary_allowed {
            violated_boundaries.extend(agent_self_boundary_ids);
        }
        if has_owner_agent_boundary && !owner_agent_boundary_allowed {
            violated_boundaries.extend(owner_agent_boundary_ids);
        }
        if !violated_boundaries.is_empty() {
            violated_boundaries.sort();
            violated_boundaries.dedup();
            let cites = violated_boundaries.join(", ");
            return EvalResult {
                decision: Decision::Deny,
                reason: "exceeds_agent_boundary".to_string(),
                matched_forbids,
                matched_approvals,
                matched_permits,
                trace: EvalTrace {
                    evaluated_policies: trace_entries,
                    explanation: format!(
                        "Denied {} for agent:{}: action exceeds attached agent permission boundary ({cites})",
                        request.action, request.principal.id
                    ),
                },
            };
        }
    }

    // 5. Human-in-the-loop RequireApproval check.
    if !matched_approvals.is_empty() {
        let cites = format_matched_list(&matched_approvals);
        return EvalResult {
            decision: Decision::RequireApproval,
            reason: "require_approval".to_string(),
            matched_forbids,
            matched_approvals,
            matched_permits,
            trace: EvalTrace {
                evaluated_policies: trace_entries,
                explanation: format!(
                    "Approval required for {} by {}:{} on {}:{} ({cites})",
                    request.action,
                    request.principal.kind.as_str(),
                    request.principal.id,
                    request.resource.kind,
                    request.resource.id
                ),
            },
        };
    }

    // 6. Explicit Permit from User, Team, or Resource policies.
    if !granting_permits.is_empty() {
        let cites = format_matched_list(&granting_permits);
        return EvalResult {
            decision: Decision::Permit,
            reason: "explicit_permit".to_string(),
            matched_forbids,
            matched_approvals,
            matched_permits,
            trace: EvalTrace {
                evaluated_policies: trace_entries,
                explanation: format!(
                    "Permitted {} for {}:{} on {}:{} ({cites})",
                    request.action,
                    request.principal.kind.as_str(),
                    request.principal.id,
                    request.resource.kind,
                    request.resource.id
                ),
            },
        };
    }

    // 7. Default deny.
    EvalResult {
        decision: Decision::Deny,
        reason: "default_deny".to_string(),
        matched_forbids,
        matched_approvals,
        matched_permits,
        trace: EvalTrace {
            evaluated_policies: trace_entries,
            explanation: format!(
                "Denied {} for {}:{} on {}:{}: no matching permit policy (default deny)",
                request.action,
                request.principal.kind.as_str(),
                request.principal.id,
                request.resource.kind,
                request.resource.id
            ),
        },
    }
}

/// Merges persisted policies with ad-hoc simulation draft policies.
/// Any draft policy with the same `id` replaces the persisted policy; new draft
/// IDs are appended. Order of the output is deterministic.
pub fn merge_draft_policies(
    persisted: &[PolicyDocument],
    drafts: &[PolicyDocument],
) -> Vec<PolicyDocument> {
    let mut by_id: BTreeMap<String, PolicyDocument> = persisted
        .iter()
        .cloned()
        .map(|p| (p.id.clone(), p))
        .collect();
    for draft in drafts {
        by_id.insert(draft.id.clone(), draft.clone());
    }
    by_id.into_values().collect()
}

fn format_matched_list(items: &[MatchedStatement]) -> String {
    items
        .iter()
        .map(|m| format!("{}:{} [{}]", m.policy_id, m.sid, m.scope.as_str()))
        .collect::<Vec<_>>()
        .join(", ")
}

fn policy_applies(policy: &PolicyDocument, req: &EvalRequest) -> bool {
    let target = policy.target_id.as_deref().unwrap_or("");
    match policy.scope {
        PolicyScope::OrgScp => true,
        PolicyScope::Team => {
            (req.principal.kind == PrincipalKind::Team && req.principal.id == target)
                || req.principal.teams.iter().any(|t| t == target)
        }
        PolicyScope::User => {
            req.principal.id == target
                || (req.principal.kind == PrincipalKind::Agent
                    && req.principal.owner_user_id.as_deref() == Some(target))
        }
        PolicyScope::AgentBoundary => {
            req.principal.kind == PrincipalKind::Agent
                && (req.principal.id == target
                    || req.principal.owner_user_id.as_deref() == Some(target))
        }
        PolicyScope::Resource => resource_matches(target, &req.resource, &req.principal),
    }
}

fn resolve_template_value(raw: &str, principal: &PrincipalRef) -> String {
    match raw {
        "${principal.id}" => principal.id.clone(),
        "${principal.owner}" => principal
            .owner_user_id
            .clone()
            .unwrap_or_else(|| principal.id.clone()),
        _ => raw.to_string(),
    }
}

fn resolve_context(req: &EvalRequest, key: &str) -> Option<ContextValue> {
    match key {
        "principal.id" => Some(ContextValue::String(req.principal.id.clone())),
        "principal.kind" => Some(ContextValue::String(
            req.principal.kind.as_str().to_string(),
        )),
        "principal.owner" | "principal.owner_user_id" => req
            .principal
            .owner_user_id
            .clone()
            .map(ContextValue::String),
        "principal.team" | "principal.teams" => {
            if req.principal.teams.is_empty() {
                None
            } else {
                Some(ContextValue::StringList(req.principal.teams.clone()))
            }
        }
        "resource.kind" => Some(ContextValue::String(req.resource.kind.clone())),
        "resource.id" => Some(ContextValue::String(req.resource.id.clone())),
        "resource.owner" => req.resource.owner.clone().map(ContextValue::String),
        "resource.team" => req.resource.team.clone().map(ContextValue::String),
        "resource.region" => req.resource.region.clone().map(ContextValue::String),
        "action" => Some(ContextValue::String(req.action.as_str().to_string())),
        other => {
            if let Some(attr) = other.strip_prefix("principal.attr.") {
                return req
                    .principal
                    .attributes
                    .get(attr)
                    .cloned()
                    .map(ContextValue::String);
            }
            if let Some(label) = other.strip_prefix("resource.label.") {
                return req
                    .resource
                    .labels
                    .get(label)
                    .cloned()
                    .map(ContextValue::String);
            }
            if let Some(val) = req.context.get(other) {
                return Some(val.clone());
            }
            if other == "region" {
                return req.resource.region.clone().map(ContextValue::String);
            }
            None
        }
    }
}

fn parse_json_object<T>(bytes: &[u8], limit: usize) -> Result<T, ValidationError>
where
    T: serde::de::DeserializeOwned,
{
    if bytes.len() > limit {
        return Err(ValidationError::PayloadTooLarge);
    }
    let Some(&first) = bytes.iter().find(|b| !b.is_ascii_whitespace()) else {
        return Err(ValidationError::MalformedJson);
    };
    if first != b'{' {
        return Err(ValidationError::MalformedJson);
    }
    // Decode typed struct first so serde rejects duplicate struct keys and
    // unknown fields before any untyped map could collapse them.
    let parsed: T = serde_json::from_slice(bytes).map_err(|_| ValidationError::MalformedJson)?;
    let value: serde_json::Value =
        serde_json::from_slice(bytes).map_err(|_| ValidationError::MalformedJson)?;
    if !value.is_object() {
        return Err(ValidationError::MalformedJson);
    }
    Ok(parsed)
}

/// Validates policy/statement/principal/team slug identifiers.
pub fn valid_slug(value: &str, max_len: usize) -> bool {
    let bytes = value.as_bytes();
    if bytes.is_empty() || bytes.len() > max_len {
        return false;
    }
    if !(bytes[0].is_ascii_lowercase() || bytes[0].is_ascii_digit()) {
        return false;
    }
    if !(bytes[bytes.len() - 1].is_ascii_lowercase() || bytes[bytes.len() - 1].is_ascii_digit()) {
        return false;
    }
    bytes
        .iter()
        .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || *b == b'-' || *b == b'_')
}

fn valid_name(value: &str) -> bool {
    let trimmed = value.trim();
    !trimmed.is_empty() && value.len() <= 80 && !value.chars().any(|c| c.is_control() || c == '\0')
}

fn valid_description(value: &str) -> bool {
    value.len() <= 400
        && !value
            .chars()
            .any(|c| (c.is_control() && c != '\n' && c != '\t') || c == '\0')
}

fn valid_value_text(value: &str, max_len: usize) -> bool {
    value.len() <= max_len && !value.chars().any(|c| c.is_control() || c == '\0')
}

fn valid_context_key(key: &str) -> bool {
    let bytes = key.as_bytes();
    if bytes.is_empty() || bytes.len() > 64 {
        return false;
    }
    if !bytes[0].is_ascii_lowercase() {
        return false;
    }
    if bytes[bytes.len() - 1] == b'.' || key.contains("..") {
        return false;
    }
    bytes
        .iter()
        .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || matches!(*b, b'_' | b'-' | b'.'))
}

fn valid_action_segment(seg: &str, max_len: usize) -> bool {
    !seg.is_empty()
        && seg.len() <= max_len
        && seg
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_')
}

/// Validates a concrete action name: `[a-z0-9_]+:[a-z0-9_]+`.
pub fn valid_concrete_action(action: &str) -> bool {
    let Some((domain, verb)) = action.split_once(':') else {
        return false;
    };
    !verb.contains(':') && valid_action_segment(domain, 32) && valid_action_segment(verb, 48)
}

/// Strictly validates an action pattern: `[a-z0-9_]+:([a-z0-9_]+|\*)` or `*`.
pub fn valid_action_pattern(pattern: &str) -> bool {
    if pattern == "*" {
        return true;
    }
    let Some((domain, verb)) = pattern.split_once(':') else {
        return false;
    };
    !verb.contains(':')
        && valid_action_segment(domain, 32)
        && (verb == "*" || valid_action_segment(verb, 48))
}

/// Matches a concrete action against a validated action pattern.
pub fn action_matches(pattern: &str, action: &str) -> bool {
    if !valid_action_pattern(pattern) || !valid_concrete_action(action) {
        return false;
    }
    if pattern == "*" {
        return true;
    }
    let Some((p_domain, p_verb)) = pattern.split_once(':') else {
        return false;
    };
    let Some((a_domain, a_verb)) = action.split_once(':') else {
        return false;
    };
    p_domain == a_domain && (p_verb == "*" || p_verb == a_verb)
}

fn valid_resource_id_value(value: &str) -> bool {
    let bytes = value.as_bytes();
    !bytes.is_empty()
        && bytes.len() <= 128
        && !value.contains("..")
        && (bytes[0].is_ascii_alphanumeric())
        && bytes
            .iter()
            .all(|b| b.is_ascii_alphanumeric() || matches!(*b, b'-' | b'_' | b'.' | b'/'))
}

fn valid_trailing_wildcard_token(token: &str, max_len: usize) -> bool {
    if token.is_empty() || token.len() > max_len || token.contains("..") {
        return false;
    }
    if token == "*" {
        return true;
    }
    let prefix = token.strip_suffix('*').unwrap_or(token);
    if prefix.is_empty() || prefix.contains('*') {
        return false;
    }
    prefix
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b'/'))
}

/// Validates a deterministic, regex-free resource pattern.
///
/// Supported forms:
/// - `"*"`
/// - `"<id>"` or `"<prefix>*"` (e.g. `"vol-123"`, `"vol-*"`)
/// - `"<kind>:<id_or_prefix*>"` (e.g. `"volume:*"`, `"volume:vol-*"`)
/// - `"owner:<slug>"`, `"owner:${principal.id}"`, `"team:<slug>"`, `"region:<slug>"`
pub fn valid_resource_pattern(pattern: &str) -> bool {
    if pattern.is_empty() || pattern.len() > 128 || pattern.contains("..") {
        return false;
    }
    if pattern == "*" {
        return true;
    }
    if let Some((lhs, rhs)) = pattern.split_once(':') {
        if rhs.contains(':') || rhs.is_empty() {
            return false;
        }
        return match lhs {
            "owner" => rhs == "${principal.id}" || valid_slug(rhs, 63),
            "team" | "region" => valid_slug(rhs, 63),
            kind => valid_slug(kind, 32) && valid_trailing_wildcard_token(rhs, 95),
        };
    }
    valid_trailing_wildcard_token(pattern, 128)
}

fn wildcard_match(pattern: &str, value: &str) -> bool {
    if pattern == "*" {
        return true;
    }
    if let Some(prefix) = pattern.strip_suffix('*') {
        value.starts_with(prefix)
    } else {
        pattern == value
    }
}

/// Matches a `ResourceRef` against a validated resource pattern.
pub fn resource_matches(pattern: &str, resource: &ResourceRef, principal: &PrincipalRef) -> bool {
    if !valid_resource_pattern(pattern) {
        return false;
    }
    if pattern == "*" {
        return true;
    }
    if let Some((lhs, rhs)) = pattern.split_once(':') {
        return match lhs {
            "owner" => {
                let target = resolve_template_value(rhs, principal);
                resource.owner.as_deref() == Some(target.as_str())
            }
            "team" => resource.team.as_deref() == Some(rhs),
            "region" => resource.region.as_deref() == Some(rhs),
            kind => resource.kind == kind && wildcard_match(rhs, &resource.id),
        };
    }
    wildcard_match(pattern, &resource.id)
}

/// Validates a deterministic principal pattern: `"*"` or `"<kind>:<id_or_prefix*>"`.
pub fn valid_principal_pattern(pattern: &str) -> bool {
    if pattern == "*" {
        return true;
    }
    let Some((kind, id_pat)) = pattern.split_once(':') else {
        return false;
    };
    if id_pat.contains(':') || PrincipalKind::parse_str(kind).is_none() {
        return false;
    }
    if id_pat == "*" {
        return true;
    }
    let prefix = id_pat.strip_suffix('*').unwrap_or(id_pat);
    if prefix.is_empty() || prefix.len() > 63 || prefix.contains('*') {
        return false;
    }
    prefix
        .bytes()
        .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-' || b == b'_')
}

fn principal_matches(pattern: &str, principal: &PrincipalRef) -> bool {
    if !valid_principal_pattern(pattern) {
        return false;
    }
    if pattern == "*" {
        return true;
    }
    let Some((kind_str, id_pat)) = pattern.split_once(':') else {
        return false;
    };
    let Some(kind) = PrincipalKind::parse_str(kind_str) else {
        return false;
    };
    if kind == PrincipalKind::Team {
        if principal.kind == PrincipalKind::Team && wildcard_match(id_pat, &principal.id) {
            return true;
        }
        return principal.teams.iter().any(|t| wildcard_match(id_pat, t));
    }
    principal.kind == kind && wildcard_match(id_pat, &principal.id)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ParsedCidr {
    V4 { network: u32, prefix_len: u8 },
    V6 { network: u128, prefix_len: u8 },
}

impl ParsedCidr {
    fn contains(self, ip: IpAddr) -> bool {
        match (self, ip) {
            (
                Self::V4 {
                    network,
                    prefix_len,
                },
                IpAddr::V4(addr),
            ) => {
                let mask = if prefix_len == 0 {
                    0u32
                } else {
                    !0u32 << (32 - prefix_len)
                };
                (u32::from(addr) & mask) == (network & mask)
            }
            (
                Self::V6 {
                    network,
                    prefix_len,
                },
                IpAddr::V6(addr),
            ) => {
                let mask = if prefix_len == 0 {
                    0u128
                } else {
                    !0u128 << (128 - prefix_len)
                };
                (u128::from(addr) & mask) == (network & mask)
            }
            _ => false,
        }
    }
}

fn parse_cidr(raw: &str) -> Option<ParsedCidr> {
    let (addr_str, prefix_str) = raw.split_once('/')?;
    if prefix_str.is_empty()
        || prefix_str.len() > 3
        || !prefix_str.bytes().all(|b| b.is_ascii_digit())
    {
        return None;
    }
    let prefix_len: u8 = prefix_str.parse().ok()?;
    if let Ok(v4) = addr_str.parse::<Ipv4Addr>() {
        if prefix_len <= 32 {
            return Some(ParsedCidr::V4 {
                network: u32::from(v4),
                prefix_len,
            });
        }
        return None;
    }
    if let Ok(v6) = addr_str.parse::<Ipv6Addr>()
        && prefix_len <= 128
    {
        return Some(ParsedCidr::V6 {
            network: u128::from(v6),
            prefix_len,
        });
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn user(id: &str, teams: &[&str]) -> PrincipalRef {
        PrincipalRef {
            kind: PrincipalKind::User,
            id: id.to_string(),
            teams: teams.iter().map(|t| (*t).to_string()).collect(),
            owner_user_id: None,
            attributes: BTreeMap::new(),
        }
    }

    fn agent(id: &str, owner: &str, teams: &[&str]) -> PrincipalRef {
        PrincipalRef {
            kind: PrincipalKind::Agent,
            id: id.to_string(),
            teams: teams.iter().map(|t| (*t).to_string()).collect(),
            owner_user_id: Some(owner.to_string()),
            attributes: BTreeMap::new(),
        }
    }

    fn resource(kind: &str, id: &str, owner: Option<&str>) -> ResourceRef {
        ResourceRef {
            kind: kind.to_string(),
            id: id.to_string(),
            owner: owner.map(str::to_string),
            team: None,
            region: Some("us-east".to_string()),
            labels: BTreeMap::new(),
        }
    }

    fn stmt(
        sid: &str,
        effect: StatementEffect,
        actions: &[&str],
        resources: &[&str],
        conditions: Vec<PolicyCondition>,
    ) -> PolicyStatement {
        PolicyStatement {
            sid: sid.to_string(),
            effect,
            actions: actions.iter().map(|s| (*s).to_string()).collect(),
            resources: resources.iter().map(|s| (*s).to_string()).collect(),
            principals: vec!["*".to_string()],
            conditions,
            description: None,
        }
    }

    fn doc(
        id: &str,
        scope: PolicyScope,
        target_id: Option<&str>,
        statements: Vec<PolicyStatement>,
    ) -> PolicyDocument {
        PolicyDocument {
            id: id.to_string(),
            name: format!("Policy {id}"),
            scope,
            target_id: target_id.map(str::to_string),
            enabled: true,
            priority: 0,
            enforcing_ceiling: false,
            statements,
            description: None,
        }
    }

    #[test]
    fn default_deny_when_no_policies_match() {
        let req = EvalRequest {
            principal: user("alice", &["eng"]),
            action: ActionName::new("compute:launch").unwrap(),
            resource: resource("cell", "dev-01", Some("alice")),
            context: BTreeMap::new(),
        };
        let res = evaluate_policy(&req, &[]);
        assert_eq!(res.decision, Decision::Deny);
        assert_eq!(res.reason, "default_deny");
        assert!(res.trace.explanation.contains("default deny"));
    }

    #[test]
    fn explicit_forbid_overrides_permit_and_require_approval() {
        let policies = vec![
            doc(
                "user-alice-allow",
                PolicyScope::User,
                Some("alice"),
                vec![stmt(
                    "allow-all-compute",
                    StatementEffect::Permit,
                    &["compute:*"],
                    &["*"],
                    vec![],
                )],
            ),
            doc(
                "team-eng-approval",
                PolicyScope::Team,
                Some("eng"),
                vec![stmt(
                    "approve-ssh",
                    StatementEffect::RequireApproval,
                    &["compute:ssh"],
                    &["*"],
                    vec![],
                )],
            ),
            doc(
                "org-scp-no-ssh",
                PolicyScope::OrgScp,
                None,
                vec![stmt(
                    "forbid-ssh",
                    StatementEffect::Forbid,
                    &["compute:ssh"],
                    &["*"],
                    vec![],
                )],
            ),
        ];

        let req = EvalRequest {
            principal: user("alice", &["eng"]),
            action: ActionName::new("compute:ssh").unwrap(),
            resource: resource("cell", "prod-01", Some("alice")),
            context: BTreeMap::new(),
        };
        let res = evaluate_policy(&req, &policies);
        assert_eq!(res.decision, Decision::Deny);
        assert_eq!(res.reason, "explicit_forbid");
        assert_eq!(res.matched_forbids.len(), 1);
        assert_eq!(res.matched_forbids[0].policy_id, "org-scp-no-ssh");
        assert_eq!(res.matched_forbids[0].sid, "forbid-ssh");
        assert!(res.trace.explanation.contains("org-scp-no-ssh:forbid-ssh"));
    }

    #[test]
    fn org_scp_guardrail_and_enforcing_ceiling_and_break_glass() {
        let mut ceiling_scp = doc(
            "org-scp-ceiling",
            PolicyScope::OrgScp,
            None,
            vec![stmt(
                "allow-compute-only",
                StatementEffect::Permit,
                &["compute:*"],
                &["*"],
                vec![],
            )],
        );
        ceiling_scp.enforcing_ceiling = true;

        let user_allow_all = doc(
            "user-alice-all",
            PolicyScope::User,
            Some("alice"),
            vec![stmt("all", StatementEffect::Permit, &["*"], &["*"], vec![])],
        );

        // Compute is inside ceiling AND permitted by user policy -> Permit.
        let compute_req = EvalRequest {
            principal: user("alice", &[]),
            action: ActionName::new("compute:launch").unwrap(),
            resource: resource("cell", "c-1", Some("alice")),
            context: BTreeMap::new(),
        };
        let res = evaluate_policy(&compute_req, &[ceiling_scp.clone(), user_allow_all.clone()]);
        assert_eq!(res.decision, Decision::Permit);

        // GPU is outside enforcing SCP ceiling -> Deny with denied_by_scp_ceiling.
        let gpu_req = EvalRequest {
            principal: user("alice", &[]),
            action: ActionName::new("gpu:attach").unwrap(),
            resource: resource("gpu", "h100-0", Some("alice")),
            context: BTreeMap::new(),
        };
        let res = evaluate_policy(&gpu_req, &[ceiling_scp.clone(), user_allow_all.clone()]);
        assert_eq!(res.decision, Decision::Deny);
        assert_eq!(res.reason, "denied_by_scp_ceiling");

        // SCP Permit alone NEVER grants access without a User/Team/Resource Permit.
        let bob_req = EvalRequest {
            principal: user("bob", &[]),
            action: ActionName::new("compute:launch").unwrap(),
            resource: resource("cell", "c-2", Some("bob")),
            context: BTreeMap::new(),
        };
        let res = evaluate_policy(&bob_req, &[ceiling_scp.clone()]);
        assert_eq!(res.decision, Decision::Deny);
        assert_eq!(res.reason, "default_deny");

        // Break-glass Operator bypasses OrgScp; normal User with break_glass attribute CANNOT.
        let mut fake_break_glass_user = user("alice", &[]);
        fake_break_glass_user
            .attributes
            .insert("break_glass".into(), "true".into());
        let res = evaluate_policy(
            &EvalRequest {
                principal: fake_break_glass_user,
                ..gpu_req.clone()
            },
            &[ceiling_scp.clone(), user_allow_all.clone()],
        );
        assert_eq!(res.decision, Decision::Deny);
        assert_eq!(res.reason, "denied_by_scp_ceiling");

        let mut break_glass_op = PrincipalRef {
            kind: PrincipalKind::Operator,
            id: "operator".into(),
            teams: vec![],
            owner_user_id: None,
            attributes: BTreeMap::from([("break_glass".into(), "true".into())]),
        };
        let op_allow = doc(
            "op-allow",
            PolicyScope::User,
            Some("operator"),
            vec![stmt("all", StatementEffect::Permit, &["*"], &["*"], vec![])],
        );
        let res = evaluate_policy(
            &EvalRequest {
                principal: break_glass_op.clone(),
                ..gpu_req.clone()
            },
            &[ceiling_scp.clone(), op_allow.clone()],
        );
        assert_eq!(res.decision, Decision::Permit);

        // Regular Operator without break_glass is still governed by OrgScp.
        break_glass_op.attributes.clear();
        let res = evaluate_policy(
            &EvalRequest {
                principal: break_glass_op,
                ..gpu_req
            },
            &[ceiling_scp, op_allow],
        );
        assert_eq!(res.decision, Decision::Deny);
        assert_eq!(res.reason, "denied_by_scp_ceiling");
    }

    #[test]
    fn agent_permission_boundary_caps_maximum_privileges() {
        let user_policy = doc(
            "user-alice-admin",
            PolicyScope::User,
            Some("alice"),
            vec![stmt(
                "alice-compute",
                StatementEffect::Permit,
                &["compute:*", "secret:attach"],
                &["*"],
                vec![],
            )],
        );
        let boundary = doc(
            "boundary-coder-bot",
            PolicyScope::AgentBoundary,
            Some("coder-bot"),
            vec![stmt(
                "cap-launch-exec",
                StatementEffect::Permit,
                &["compute:launch", "compute:exec"],
                &["*"],
                vec![],
            )],
        );

        let bot = agent("coder-bot", "alice", &["eng"]);

        // Inside BOTH user policy and agent boundary -> Permit.
        let launch_req = EvalRequest {
            principal: bot.clone(),
            action: ActionName::new("compute:launch").unwrap(),
            resource: resource("cell", "c-1", Some("alice")),
            context: BTreeMap::new(),
        };
        let res = evaluate_policy(&launch_req, &[user_policy.clone(), boundary.clone()]);
        assert_eq!(res.decision, Decision::Permit);

        // Permitted by owner's user policy, but outside AgentBoundary -> Deny(exceeds_agent_boundary).
        let secret_req = EvalRequest {
            principal: bot.clone(),
            action: ActionName::new("secret:attach").unwrap(),
            resource: resource("secret", "prod-db-pw", Some("alice")),
            context: BTreeMap::new(),
        };
        let res = evaluate_policy(&secret_req, &[user_policy.clone(), boundary.clone()]);
        assert_eq!(res.decision, Decision::Deny);
        assert_eq!(res.reason, "exceeds_agent_boundary");

        // Inside AgentBoundary, but NO granting User/Team/Resource policy -> Deny(default_deny).
        let res = evaluate_policy(&launch_req, &[boundary]);
        assert_eq!(res.decision, Decision::Deny);
        assert_eq!(res.reason, "default_deny");

        // Owner-level AgentBoundary also caps all agents owned by Alice.
        let owner_boundary = doc(
            "boundary-alice-agents",
            PolicyScope::AgentBoundary,
            Some("alice"),
            vec![stmt(
                "only-exec",
                StatementEffect::Permit,
                &["compute:exec"],
                &["*"],
                vec![],
            )],
        );
        let res = evaluate_policy(&launch_req, &[user_policy, owner_boundary]);
        assert_eq!(res.decision, Decision::Deny);
        assert_eq!(res.reason, "exceeds_agent_boundary");
    }

    #[test]
    fn resource_policy_enables_explicit_cross_user_sharing() {
        let mut share_stmt = stmt(
            "share-with-bob",
            StatementEffect::Permit,
            &["storage:volume_attach_rwx"],
            &["volume:vol-shared-1"],
            vec![],
        );
        share_stmt.principals = vec!["user:bob".to_string()];

        let resource_pol = doc(
            "share-vol-shared-1",
            PolicyScope::Resource,
            Some("volume:vol-shared-1"),
            vec![share_stmt],
        );

        let bob_req = EvalRequest {
            principal: user("bob", &[]),
            action: ActionName::new("storage:volume_attach_rwx").unwrap(),
            resource: resource("volume", "vol-shared-1", Some("alice")),
            context: BTreeMap::new(),
        };
        assert_eq!(
            evaluate_policy(&bob_req, std::slice::from_ref(&resource_pol)).decision,
            Decision::Permit
        );

        // Eve is not named in principals -> default deny.
        let eve_req = EvalRequest {
            principal: user("eve", &[]),
            ..bob_req.clone()
        };
        assert_eq!(
            evaluate_policy(&eve_req, std::slice::from_ref(&resource_pol)).decision,
            Decision::Deny
        );

        // Bob on another volume -> not applicable -> default deny.
        let other_vol_req = EvalRequest {
            resource: resource("volume", "vol-private-2", Some("alice")),
            ..bob_req
        };
        assert_eq!(
            evaluate_policy(&other_vol_req, &[resource_pol]).decision,
            Decision::Deny
        );
    }

    #[test]
    fn abac_conditions_string_numeric_bool_and_cidr() {
        let pol = doc(
            "team-ml-abac",
            PolicyScope::Team,
            Some("ml"),
            vec![stmt(
                "microvm-bounded",
                StatementEffect::Permit,
                &["compute:launch"],
                &["cell:ml-*"],
                vec![
                    PolicyCondition::StringEquals {
                        key: "isolation".into(),
                        value: "microvm".into(),
                    },
                    PolicyCondition::StringNotEquals {
                        key: "network".into(),
                        value: "internet".into(),
                    },
                    PolicyCondition::StringIn {
                        key: "region".into(),
                        values: vec!["us-east".into(), "eu-west".into()],
                    },
                    PolicyCondition::StringPrefix {
                        key: "hostname".into(),
                        prefix: "ml-node-".into(),
                    },
                    PolicyCondition::NumericLte {
                        key: "vcpu".into(),
                        value: 8,
                    },
                    PolicyCondition::NumericGte {
                        key: "memory_mib".into(),
                        value: 1024,
                    },
                    PolicyCondition::NumericLt {
                        key: "lease_seconds".into(),
                        value: 86_400,
                    },
                    PolicyCondition::NumericGt {
                        key: "disk_gib".into(),
                        value: 4,
                    },
                    PolicyCondition::BoolEquals {
                        key: "long_running".into(),
                        value: false,
                    },
                    PolicyCondition::IpInCidr {
                        key: "source_ip".into(),
                        cidr: "10.20.0.0/16".into(),
                    },
                    PolicyCondition::StringEquals {
                        key: "resource.owner".into(),
                        value: "${principal.id}".into(),
                    },
                ],
            )],
        );

        let mut ctx = BTreeMap::new();
        ctx.insert("isolation".into(), ContextValue::String("microvm".into()));
        ctx.insert("network".into(), ContextValue::String("project".into()));
        ctx.insert(
            "hostname".into(),
            ContextValue::String("ml-node-04.internal".into()),
        );
        ctx.insert("vcpu".into(), ContextValue::Int(8));
        ctx.insert("memory_mib".into(), ContextValue::Int(4096));
        ctx.insert("lease_seconds".into(), ContextValue::Int(3600));
        ctx.insert("disk_gib".into(), ContextValue::Int(20));
        ctx.insert("long_running".into(), ContextValue::Bool(false));
        ctx.insert(
            "source_ip".into(),
            ContextValue::String("10.20.5.42".into()),
        );

        let req = EvalRequest {
            principal: user("alice", &["ml"]),
            action: ActionName::new("compute:launch").unwrap(),
            resource: resource("cell", "ml-train-1", Some("alice")),
            context: ctx,
        };
        assert_eq!(
            evaluate_policy(&req, std::slice::from_ref(&pol)).decision,
            Decision::Permit
        );

        // Violate vcpu > 8 -> Deny.
        let mut over_cpu = req.clone();
        over_cpu
            .context
            .insert("vcpu".into(), ContextValue::Int(16));
        assert_eq!(
            evaluate_policy(&over_cpu, std::slice::from_ref(&pol)).decision,
            Decision::Deny
        );

        // Violate CIDR -> Deny.
        let mut outside_ip = req.clone();
        outside_ip.context.insert(
            "source_ip".into(),
            ContextValue::String("192.168.1.5".into()),
        );
        assert_eq!(
            evaluate_policy(&outside_ip, std::slice::from_ref(&pol)).decision,
            Decision::Deny
        );

        // Violate owner template match -> Deny.
        let mut other_owner = req;
        other_owner.resource.owner = Some("bob".into());
        assert_eq!(
            evaluate_policy(&other_owner, &[pol]).decision,
            Decision::Deny
        );
    }

    #[test]
    fn require_approval_hitl_outcome() {
        let user_allow = doc(
            "user-alice-gpu",
            PolicyScope::User,
            Some("alice"),
            vec![stmt(
                "allow-gpu",
                StatementEffect::Permit,
                &["gpu:attach"],
                &["*"],
                vec![],
            )],
        );
        let scp_gate = doc(
            "org-scp-gpu-approval",
            PolicyScope::OrgScp,
            None,
            vec![stmt(
                "gate-large-gpu",
                StatementEffect::RequireApproval,
                &["gpu:attach"],
                &["*"],
                vec![PolicyCondition::NumericGte {
                    key: "gpu_count".into(),
                    value: 2,
                }],
            )],
        );

        let mut req = EvalRequest {
            principal: user("alice", &[]),
            action: ActionName::new("gpu:attach").unwrap(),
            resource: resource("gpu", "h100-cluster", Some("alice")),
            context: BTreeMap::from([("gpu_count".into(), ContextValue::Int(4))]),
        };
        let res = evaluate_policy(&req, &[user_allow.clone(), scp_gate.clone()]);
        assert_eq!(res.decision, Decision::RequireApproval);
        assert_eq!(res.reason, "require_approval");
        assert_eq!(res.matched_approvals.len(), 1);
        assert_eq!(res.matched_permits.len(), 1);

        // Below threshold -> Permit directly.
        req.context.insert("gpu_count".into(), ContextValue::Int(1));
        let res = evaluate_policy(&req, &[user_allow, scp_gate]);
        assert_eq!(res.decision, Decision::Permit);
    }

    #[test]
    fn evaluation_is_strictly_input_order_invariant() {
        let p1 = doc(
            "p-user",
            PolicyScope::User,
            Some("alice"),
            vec![
                stmt(
                    "s-b",
                    StatementEffect::Permit,
                    &["compute:launch"],
                    &["*"],
                    vec![],
                ),
                stmt(
                    "s-a",
                    StatementEffect::RequireApproval,
                    &["compute:launch"],
                    &["*"],
                    vec![],
                ),
            ],
        );
        let p2 = doc(
            "p-team",
            PolicyScope::Team,
            Some("eng"),
            vec![stmt(
                "s-team",
                StatementEffect::Permit,
                &["compute:*"],
                &["*"],
                vec![],
            )],
        );
        let p3 = doc(
            "p-scp",
            PolicyScope::OrgScp,
            None,
            vec![stmt(
                "s-scp",
                StatementEffect::Forbid,
                &["compute:launch"],
                &["*"],
                vec![PolicyCondition::BoolEquals {
                    key: "public_ingress".into(),
                    value: true,
                }],
            )],
        );

        let req = EvalRequest {
            principal: user("alice", &["eng"]),
            action: ActionName::new("compute:launch").unwrap(),
            resource: resource("cell", "app-1", Some("alice")),
            context: BTreeMap::from([("public_ingress".into(), ContextValue::Bool(true))]),
        };

        let r1 = evaluate_policy(&req, &[p1.clone(), p2.clone(), p3.clone()]);
        let mut p1_rev = p1.clone();
        p1_rev.statements.reverse();
        let r2 = evaluate_policy(&req, &[p3, p1_rev, p2]);
        assert_eq!(r1, r2);
    }

    #[test]
    fn rejects_invalid_policies_actions_unknown_fields_and_regex_patterns() {
        // Unknown top-level field rejected.
        let bad_unknown = br#"{"id":"p1","name":"P1","scope":"org_scp","extra":1,"statements":[{"sid":"s1","effect":"forbid","actions":["*"],"resources":["*"]}]}"#;
        assert_eq!(
            PolicyDocument::parse(bad_unknown).unwrap_err(),
            ValidationError::MalformedJson
        );

        // OrgScp with non-empty target_id rejected.
        let bad_scp_target = json!({
            "id": "scp-1",
            "name": "Bad SCP",
            "scope": "org_scp",
            "target_id": "team-1",
            "statements": [{"sid": "s1", "effect": "forbid", "actions": ["*"], "resources": ["*"]}]
        });
        assert_eq!(
            PolicyDocument::parse(bad_scp_target.to_string().as_bytes()).unwrap_err(),
            ValidationError::InvalidTargetId
        );

        // User policy without target_id rejected.
        let bad_user_target = json!({
            "id": "u-1",
            "name": "Bad User",
            "scope": "user",
            "statements": [{"sid": "s1", "effect": "permit", "actions": ["compute:launch"], "resources": ["*"]}]
        });
        assert_eq!(
            PolicyDocument::parse(bad_user_target.to_string().as_bytes()).unwrap_err(),
            ValidationError::InvalidTargetId
        );

        // Non-OrgScp with enforcing_ceiling rejected.
        let bad_ceiling = json!({
            "id": "u-2",
            "name": "Bad Ceiling",
            "scope": "user",
            "target_id": "alice",
            "enforcing_ceiling": true,
            "statements": [{"sid": "s1", "effect": "permit", "actions": ["compute:launch"], "resources": ["*"]}]
        });
        assert_eq!(
            PolicyDocument::parse(bad_ceiling.to_string().as_bytes()).unwrap_err(),
            ValidationError::InvalidCeilingScope
        );

        // Invalid action patterns (uppercase, mid-wildcard, regex metachars, extra colon).
        for bad_action in [
            "",
            "COMPUTE:launch",
            "compute:la*ch",
            "compute:.*",
            "compute:launch:extra",
            "compute:",
            ":launch",
            "compute",
        ] {
            assert!(
                !valid_action_pattern(bad_action),
                "expected invalid action pattern: {bad_action}"
            );
        }
        for good_action in [
            "*",
            "compute:*",
            "compute:launch",
            "storage:volume_attach_rwx",
        ] {
            assert!(
                valid_action_pattern(good_action),
                "expected valid action pattern: {good_action}"
            );
        }

        // Regex / traversal resource patterns rejected.
        for bad_res in [
            "",
            "vol-.*$",
            "vol-[0-9]+",
            "vol-*foo",
            "../secret",
            "volume:a:b",
            "owner:../root",
        ] {
            assert!(
                !valid_resource_pattern(bad_res),
                "expected invalid resource pattern: {bad_res}"
            );
        }

        // Invalid CIDR rejected.
        assert_eq!(
            PolicyCondition::IpInCidr {
                key: "source_ip".into(),
                cidr: "10.0.0.1/33".into(),
            }
            .validate()
            .unwrap_err(),
            ValidationError::InvalidCidr
        );
        assert!(
            PolicyCondition::IpInCidr {
                key: "source_ip".into(),
                cidr: "2001:db8::/32".into(),
            }
            .validate()
            .is_ok()
        );
    }
}
