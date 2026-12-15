//! Wire objects for handing off a cell within its original lease.

use serde::{Deserialize, Serialize, de::DeserializeOwned};

fn lowercase_hex(value: &str, len: usize) -> bool {
    value.len() == len
        && value
            .bytes()
            .all(|b| b.is_ascii_digit() || matches!(b, b'a'..=b'f'))
}

pub fn key(value: &str) -> bool {
    lowercase_hex(value, 32)
}

pub fn command(value: &str) -> bool {
    value.len() <= 1024 && !value.trim().is_empty() && !value.contains('\0')
}

fn decode<T: DeserializeOwned + Serialize>(raw: &[u8], limit: usize) -> Option<T> {
    if raw.len() > limit {
        return None;
    }
    // Decode the original bytes first so duplicate fields are still visible to Serde.
    let decoded: T = serde_json::from_slice(raw).ok()?;
    // Require named objects, explicit nulls and string enums at every level.
    let wire: serde_json::Value = serde_json::from_slice(raw).ok()?;
    (wire == serde_json::to_value(&decoded).ok()?).then_some(decoded)
}

fn valid_binding(
    binding_id: &str,
    cell_id: &str,
    generation: u64,
    expires_at: u64,
    revision: u64,
) -> bool {
    key(binding_id)
        && cell_id.strip_prefix("c-").is_some_and(key)
        && generation == 1
        && expires_at > 0
        && (1..=i64::MAX as u64).contains(&revision)
}

#[derive(Clone, Copy, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "lowercase", deny_unknown_fields)]
pub enum Role {
    Owner,
    Sender,
    Recipient,
}

#[derive(Clone, Copy, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "lowercase", deny_unknown_fields)]
pub enum State {
    Sender,
    Offered,
    Recipient,
    Revoked,
}

#[derive(Clone, Copy, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "lowercase", deny_unknown_fields)]
pub enum Action {
    Bind,
    Offer,
    Cancel,
    Accept,
    Revoke,
    Exec,
}

#[derive(Clone, Copy, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "lowercase", deny_unknown_fields)]
pub enum Outcome {
    Confirmed,
    Unconfirmed,
    /// The controller spent a command key, then stopped before worker I/O.
    #[serde(rename = "not_sent")]
    NotSent,
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct Status {
    pub binding_id: String,
    pub cell_id: String,
    pub generation: u64,
    pub expires_at: u64,
    pub revision: u64,
    /// The requester's role, independent of who currently holds the cell.
    pub role: Role,
    pub state: State,
    pub offer_id: Option<String>,
    pub offer_until: Option<u64>,
    /// A command is outstanding or uncertain, or the bound allocation changed.
    pub blocked: bool,
}

impl Status {
    pub fn parse(raw: &[u8]) -> Option<Self> {
        let status: Self = decode(raw, 4096)?;
        status.valid().then_some(status)
    }

    pub fn valid(&self) -> bool {
        valid_binding(
            &self.binding_id,
            &self.cell_id,
            self.generation,
            self.expires_at,
            self.revision,
        ) && match (self.state, self.offer_id.as_deref(), self.offer_until) {
            (State::Offered, Some(id), Some(until)) => {
                key(id) && id != self.binding_id && (1..=self.expires_at).contains(&until)
            }
            (State::Sender | State::Recipient | State::Revoked, None, None) => true,
            _ => false,
        }
    }

    pub fn active(&self, now: u64) -> bool {
        self.valid()
            && self.state != State::Revoked
            && now > 0
            && now < self.expires_at
            && self.expires_at - now <= 3600
    }

    pub fn allows(&self, action: Action, now: u64) -> bool {
        if !self.active(now) {
            return false;
        }
        if action == Action::Revoke {
            return self.role == Role::Owner;
        }
        if self.blocked {
            return false;
        }
        match (self.role, self.state, action) {
            (Role::Sender, State::Sender, Action::Offer | Action::Exec)
            | (Role::Sender, State::Offered, Action::Cancel)
            | (Role::Recipient, State::Recipient, Action::Exec) => true,
            (Role::Recipient, State::Offered, Action::Accept) => {
                self.offer_until.is_some_and(|until| now < until)
            }
            _ => false,
        }
    }
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct Receipt {
    pub binding_id: String,
    pub cell_id: String,
    pub generation: u64,
    pub expires_at: u64,
    pub revision: u64,
    pub role: Role,
    pub request_id: String,
    pub action: Action,
    pub outcome: Outcome,
    pub offer_id: Option<String>,
    pub offer_until: Option<u64>,
    pub command_sha256: Option<String>,
    pub exit_code: Option<i32>,
}

impl Receipt {
    pub fn parse(raw: &[u8]) -> Option<Self> {
        let receipt: Self = decode(raw, 4096)?;
        receipt.valid().then_some(receipt)
    }

    pub fn valid(&self) -> bool {
        if !valid_binding(
            &self.binding_id,
            &self.cell_id,
            self.generation,
            self.expires_at,
            self.revision,
        ) || !key(&self.request_id)
            || (self.binding_id == self.request_id) != (self.action == Action::Bind)
        {
            return false;
        }
        match (self.offer_id.as_deref(), self.offer_until) {
            (Some(_), Some(end)) if (1..=self.expires_at).contains(&end) => {}
            (None, None) => {}
            _ => return false,
        }
        if self.action == Action::Exec {
            return matches!(self.role, Role::Sender | Role::Recipient)
                && self.offer_id.is_none()
                && self
                    .command_sha256
                    .as_deref()
                    .is_some_and(|s| lowercase_hex(s, 64))
                && matches!(
                    (self.outcome, self.exit_code),
                    (Outcome::Confirmed, Some(0..=255))
                        | (Outcome::Unconfirmed | Outcome::NotSent, None)
                );
        }
        self.outcome == Outcome::Confirmed
            && self.command_sha256.is_none()
            && self.exit_code.is_none()
            && (self.revision == 1) == (self.action == Action::Bind)
            && match (self.role, self.action, self.offer_id.as_deref()) {
                (Role::Owner, Action::Bind | Action::Revoke, None) => true,
                (Role::Sender, Action::Offer, Some(id)) => id == self.request_id,
                (Role::Sender, Action::Cancel, Some(id))
                | (Role::Recipient, Action::Accept, Some(id)) => {
                    key(id) && id != self.binding_id && id != self.request_id
                }
                _ => false,
            }
    }
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct ExecReply {
    pub receipt: Receipt,
    pub untrusted_output: String,
}

impl ExecReply {
    pub fn parse(raw: &[u8]) -> Option<Self> {
        let reply: Self = decode(raw, 65_536)?;
        (reply.untrusted_output.len() <= 8192
            && reply.receipt.action == Action::Exec
            && reply.receipt.outcome == Outcome::Confirmed
            && reply.receipt.valid())
        .then_some(reply)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::{Value, json};

    const BIND: &str = "0123456789abcdef0123456789abcdef";
    const CELL: &str = "c-aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
    const OFFER: &str = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";
    const REQUEST: &str = "cccccccccccccccccccccccccccccccc";
    const ACTIONS: [Action; 6] = [
        Action::Bind,
        Action::Offer,
        Action::Cancel,
        Action::Accept,
        Action::Revoke,
        Action::Exec,
    ];

    fn status(role: Role, state: State) -> Status {
        Status {
            binding_id: BIND.into(),
            cell_id: CELL.into(),
            generation: 1,
            expires_at: 3700,
            revision: 2,
            role,
            state,
            offer_id: (state == State::Offered).then(|| OFFER.into()),
            offer_until: (state == State::Offered).then_some(200),
            blocked: false,
        }
    }

    fn receipt(action: Action) -> Receipt {
        let role = match action {
            Action::Bind | Action::Revoke => Role::Owner,
            Action::Offer | Action::Cancel | Action::Exec => Role::Sender,
            Action::Accept => Role::Recipient,
        };
        let request_id = match action {
            Action::Bind => BIND,
            Action::Offer => OFFER,
            _ => REQUEST,
        };
        Receipt {
            binding_id: BIND.into(),
            cell_id: CELL.into(),
            generation: 1,
            expires_at: 3700,
            revision: if action == Action::Bind { 1 } else { 2 },
            role,
            request_id: request_id.into(),
            action,
            outcome: Outcome::Confirmed,
            offer_id: matches!(action, Action::Offer | Action::Cancel | Action::Accept)
                .then(|| OFFER.into()),
            offer_until: matches!(action, Action::Offer | Action::Cancel | Action::Accept)
                .then_some(200),
            command_sha256: (action == Action::Exec).then(|| BIND.repeat(2)),
            exit_code: (action == Action::Exec).then_some(0),
        }
    }

    #[test]
    fn keys_and_commands_are_checked_in_bytes() {
        assert!(key(BIND));
        for bad in [
            BIND[1..].to_owned(),
            format!("{BIND}0"),
            BIND.to_uppercase(),
            BIND.replace('f', "g"),
            BIND.replace("ab", "é"),
        ] {
            assert!(!key(&bad));
        }
        assert!(command("  echo hello\n"));
        assert!(command(&"é".repeat(512)));
        assert!(!command(&format!("{}x", "é".repeat(512))));
        for bad in ["", " \t\n\u{2003}", "echo\0hello"] {
            assert!(!command(bad));
        }
    }

    #[test]
    fn enum_wire_names_are_lowercase_strings() {
        assert_eq!(
            json!([Role::Owner, Role::Sender, Role::Recipient]),
            json!(["owner", "sender", "recipient"])
        );
        assert_eq!(
            json!([
                State::Sender,
                State::Offered,
                State::Recipient,
                State::Revoked
            ]),
            json!(["sender", "offered", "recipient", "revoked"])
        );
        assert_eq!(
            json!(ACTIONS),
            json!(["bind", "offer", "cancel", "accept", "revoke", "exec"])
        );
        assert_eq!(
            json!([Outcome::Confirmed, Outcome::Unconfirmed, Outcome::NotSent]),
            json!(["confirmed", "unconfirmed", "not_sent"])
        );
    }

    fn check_wire<T: Serialize + PartialEq + std::fmt::Debug>(
        expected: &T,
        parse: fn(&[u8]) -> Option<T>,
        limit: usize,
        positional: Value,
    ) {
        let value = json!(expected);
        let raw = value.to_string();
        let mut padded = format!(" \n{raw}").into_bytes();
        padded.resize(limit, b' ');
        assert_eq!(parse(&padded).as_ref(), Some(expected));
        padded.push(b' ');
        assert!(parse(&padded).is_none());
        assert!(parse(b"").is_none());
        assert!(parse(format!("{raw}{{}}").as_bytes()).is_none());
        assert!(parse(positional.to_string().as_bytes()).is_none());
        for (field, original) in value.as_object().unwrap() {
            let mut missing = value.clone();
            missing.as_object_mut().unwrap().remove(field);
            assert!(parse(missing.to_string().as_bytes()).is_none(), "{field}");
            let duplicate = format!(r#"{{"{field}":{original},{}"#, &raw[1..]);
            assert!(parse(duplicate.as_bytes()).is_none(), "{field}");
        }
        let mut extra = value;
        extra["extra"] = Value::Null;
        assert!(parse(extra.to_string().as_bytes()).is_none());
    }

    #[test]
    fn bounded_named_objects_require_every_field_exactly_once() {
        let sender = status(Role::Sender, State::Sender);
        let bind = receipt(Action::Bind);
        let exec = receipt(Action::Exec);
        let reply = ExecReply {
            receipt: exec.clone(),
            untrusted_output: "hello".into(),
        };
        check_wire(
            &sender,
            Status::parse,
            4096,
            json!([
                BIND, CELL, 1, 3700, 2, "sender", "sender", null, null, false
            ]),
        );
        check_wire(
            &bind,
            Receipt::parse,
            4096,
            json!([
                BIND,
                CELL,
                1,
                3700,
                1,
                "owner",
                BIND,
                "bind",
                "confirmed",
                null,
                null,
                null
            ]),
        );
        check_wire(&reply, ExecReply::parse, 65_536, json!([exec, "hello"]));
        let positional = json!([
            BIND,
            CELL,
            1,
            3700,
            2,
            "sender",
            REQUEST,
            "exec",
            "confirmed",
            null,
            BIND.repeat(2),
            0
        ]);
        let mut nested = json!(reply);
        nested["receipt"] = positional;
        assert!(ExecReply::parse(nested.to_string().as_bytes()).is_none());
        let mut nested = json!(reply);
        nested["receipt"]
            .as_object_mut()
            .unwrap()
            .remove("offer_id");
        assert!(ExecReply::parse(nested.to_string().as_bytes()).is_none());
        let mut nested = json!(reply);
        nested["receipt"]["extra"] = json!(false);
        assert!(ExecReply::parse(nested.to_string().as_bytes()).is_none());
        let raw = serde_json::to_string(&reply).unwrap();
        let duplicate = raw.replace(r#""exit_code":0"#, r#""exit_code":0,"exit_cod\u0065":0"#);
        assert_ne!(raw, duplicate);
        assert!(ExecReply::parse(duplicate.as_bytes()).is_none());
    }

    #[test]
    fn identity_lease_revision_and_enum_forms_are_strict() {
        for (field, bad) in [
            ("binding_id", json!(BIND.to_uppercase())),
            ("cell_id", json!(BIND)),
            ("cell_id", json!(format!("c-{}", BIND.to_uppercase()))),
            ("generation", json!(0)),
            ("generation", json!(2)),
            ("generation", json!(1.0)),
            ("expires_at", json!(0)),
            ("revision", json!(0)),
            ("revision", json!(i64::MAX as u64 + 1)),
            ("role", json!("Sender")),
            ("role", json!({"sender": null})),
        ] {
            let mut s = json!(status(Role::Sender, State::Sender));
            let mut r = json!(receipt(Action::Exec));
            s[field] = bad.clone();
            r[field] = bad;
            assert!(Status::parse(s.to_string().as_bytes()).is_none(), "{s}");
            assert!(Receipt::parse(r.to_string().as_bytes()).is_none(), "{r}");
        }
        for revision in [1, i64::MAX as u64] {
            let mut s = status(Role::Sender, State::Sender);
            s.revision = revision;
            assert!(s.valid());
            let mut r = receipt(Action::Exec);
            r.revision = revision;
            assert!(r.valid());
        }
    }

    #[test]
    fn only_offered_has_an_offer_key_and_deadline_within_the_lease() {
        for state in [
            State::Sender,
            State::Offered,
            State::Recipient,
            State::Revoked,
        ] {
            for id in [None, Some("bad"), Some(BIND), Some(OFFER)] {
                for until in [None, Some(0), Some(1), Some(3700), Some(3701)] {
                    let mut s = status(Role::Recipient, state);
                    s.offer_id = id.map(str::to_owned);
                    s.offer_until = until;
                    let valid = if state == State::Offered {
                        id == Some(OFFER) && matches!(until, Some(1 | 3700))
                    } else {
                        id.is_none() && until.is_none()
                    };
                    assert_eq!(s.valid(), valid, "{s:?}");
                    let parsed = Status::parse(&serde_json::to_vec(&s).unwrap());
                    assert_eq!(parsed.as_ref(), valid.then_some(&s), "{s:?}");
                }
            }
        }
    }

    #[test]
    fn active_requires_a_valid_nonrevoked_lease_with_one_to_3600_seconds_left() {
        let mut s = status(Role::Owner, State::Sender);
        for now in [0, 99, 3700, 3701, u64::MAX] {
            assert!(!s.active(now));
            assert!(!s.allows(Action::Revoke, now));
        }
        assert!(s.active(100));
        assert!(s.active(3699));
        s.expires_at = 3600;
        assert!(!s.active(0));
        s.generation = 2;
        assert!(!s.active(100));
        assert!(!s.allows(Action::Revoke, 100));
        assert!(!status(Role::Owner, State::Revoked).active(100));
    }

    #[test]
    fn actions_depend_on_the_requester_holder_and_outstanding_command() {
        use Action::{Accept, Cancel, Exec, Offer, Revoke};
        let cases: &[(Role, State, &[Action])] = &[
            (Role::Owner, State::Sender, &[Revoke]),
            (Role::Owner, State::Offered, &[Revoke]),
            (Role::Owner, State::Recipient, &[Revoke]),
            (Role::Owner, State::Revoked, &[]),
            (Role::Sender, State::Sender, &[Offer, Exec]),
            (Role::Sender, State::Offered, &[Cancel]),
            (Role::Sender, State::Recipient, &[]),
            (Role::Sender, State::Revoked, &[]),
            (Role::Recipient, State::Sender, &[]),
            (Role::Recipient, State::Offered, &[Accept]),
            (Role::Recipient, State::Recipient, &[Exec]),
            (Role::Recipient, State::Revoked, &[]),
        ];
        for &(role, state, allowed) in cases {
            let mut s = status(role, state);
            for blocked in [false, true] {
                s.blocked = blocked;
                for action in ACTIONS {
                    let expected = allowed.contains(&action) && (!blocked || action == Revoke);
                    assert_eq!(s.allows(action, 199), expected, "{s:?} {action:?}");
                    for now in [200, 201, 3699] {
                        assert_eq!(
                            s.allows(action, now),
                            expected && action != Accept,
                            "{s:?} {action:?} at {now}"
                        );
                    }
                    assert!(!s.allows(action, 3700));
                }
            }
        }
    }

    fn check_receipt(r: &Receipt, valid: bool) {
        assert_eq!(r.valid(), valid, "{r:?}");
        let parsed = Receipt::parse(&serde_json::to_vec(r).unwrap());
        assert_eq!(parsed.as_ref(), valid.then_some(r), "{r:?}");
    }

    #[test]
    fn receipts_bind_actions_to_roles_request_keys_and_resulting_revisions() {
        for action in ACTIONS {
            let r = receipt(action);
            check_receipt(&r, true);
            for role in [Role::Owner, Role::Sender, Role::Recipient] {
                let valid = role == r.role || (action == Action::Exec && role == Role::Recipient);
                check_receipt(&Receipt { role, ..r.clone() }, valid);
            }
            let mut changed = r.clone();
            changed.request_id = "bad".into();
            check_receipt(&changed, false);
            changed.request_id = if action == Action::Bind {
                REQUEST.into()
            } else {
                BIND.into()
            };
            check_receipt(&changed, false);
            let mut changed = r.clone();
            changed.revision = if r.revision == 1 { 2 } else { 1 };
            check_receipt(&changed, action == Action::Exec);
            let mut changed = r.clone();
            changed.offer_id = r.offer_id.is_none().then(|| OFFER.into());
            check_receipt(&changed, false);
            if r.offer_id.is_some() {
                for id in ["bad", BIND, REQUEST] {
                    changed.offer_id = Some(id.into());
                    check_receipt(&changed, false);
                }
            }
            if action != Action::Exec {
                let mut changed = r.clone();
                changed.outcome = Outcome::Unconfirmed;
                check_receipt(&changed, false);
                let mut changed = r.clone();
                changed.command_sha256 = Some(BIND.repeat(2));
                check_receipt(&changed, false);
                let mut changed = r;
                changed.exit_code = Some(0);
                check_receipt(&changed, false);
            }
        }
    }

    #[test]
    fn exec_always_requires_a_digest_and_only_confirmed_exec_has_an_exit_code() {
        for outcome in [Outcome::Confirmed, Outcome::Unconfirmed, Outcome::NotSent] {
            let mut r = receipt(Action::Exec);
            r.outcome = outcome;
            for code in [None, Some(-1), Some(0), Some(255), Some(256)] {
                r.exit_code = code;
                let valid = match outcome {
                    Outcome::Confirmed => matches!(code, Some(0 | 255)),
                    Outcome::Unconfirmed | Outcome::NotSent => code.is_none(),
                };
                check_receipt(&r, valid);
            }
            r.exit_code = (outcome == Outcome::Confirmed).then_some(1);
            for digest in [
                None,
                Some("a".repeat(63)),
                Some("a".repeat(65)),
                Some("A".repeat(64)),
                Some("g".repeat(64)),
            ] {
                r.command_sha256 = digest;
                check_receipt(&r, false);
            }
        }
    }

    #[test]
    fn reply_requires_a_valid_confirmed_exec_and_bounded_decoded_output() {
        let mut reply = ExecReply {
            receipt: receipt(Action::Exec),
            untrusted_output: "é".repeat(4096),
        };
        let parse = |r: &ExecReply| ExecReply::parse(&serde_json::to_vec(r).unwrap());
        assert_eq!(parse(&reply).as_ref(), Some(&reply));
        reply.untrusted_output.push('x');
        assert!(parse(&reply).is_none());
        reply.untrusted_output = "\0".repeat(8192);
        assert_eq!(parse(&reply).as_ref(), Some(&reply));
        reply.untrusted_output.clear();
        reply.receipt.exit_code = Some(-1);
        assert!(parse(&reply).is_none());
        reply.receipt.outcome = Outcome::Unconfirmed;
        reply.receipt.exit_code = None;
        assert!(reply.receipt.valid());
        assert!(parse(&reply).is_none());
        reply.receipt = receipt(Action::Offer);
        assert!(parse(&reply).is_none());
    }
}
