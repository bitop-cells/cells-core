//! A separate portal proof for confirming one specific lifecycle transition.
//! The controller must check the source state (running for stop, stopped for
//! start or delete) when offering and applying the transition.
use super::{MAX, MAX_OFFERS, PortalKey, WINDOW, hex, label};
use aws_lc_rs::hmac;
use base64::{Engine, engine::general_purpose::STANDARD};
use serde::{Deserialize, Serialize, de::DeserializeOwned};
use serde_json::{Value, json};

const DOMAIN: &[u8] = b"bitop-cells/member-lifecycle/v1\0";

#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum Action {
    Stop,
    Start,
    Delete,
}

impl Action {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Stop => "stop",
            Self::Start => "start",
            Self::Delete => "delete",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Offer {
    pub approval_id: String,
    pub agent: String,
    pub cell_id: String,
    pub generation: u64,
    pub action: Action,
    pub expires_at: u64,
}

fn valid_target(approval_id: &str, cell_id: &str, generation: u64) -> bool {
    hex(approval_id, 32)
        && cell_id.strip_prefix("c-").is_some_and(|s| hex(s, 32))
        && (1..MAX).contains(&generation)
}

impl Offer {
    fn checked(raw: &Value, owner: &str, at: u64) -> Option<Self> {
        let o = Self::deserialize(raw).ok()?;
        (valid_target(&o.approval_id, &o.cell_id, o.generation)
            && label(&o.agent)
            && o.agent != owner
            && o.agent != "operator"
            && o.expires_at > at
            && o.expires_at <= at + WINDOW
            && json!(o) == *raw)
            .then_some(o)
    }
}

#[derive(Deserialize, Serialize)]
#[serde(tag = "op", rename_all = "lowercase", deny_unknown_fields)]
pub enum Command {
    Offers {},
    // The portal sends this only after removing its local session.
    Logout {},
    Confirm {
        approval_id: String,
        cell_id: String,
        generation: u64,
        action: Action,
    },
}

// Decode the original bytes to catch duplicates. Comparing the typed shape
// also rejects positional structs and alternate encodings of unit variants.
fn parse<T: DeserializeOwned + Serialize>(body: &[u8], limit: usize) -> Option<T> {
    if body.len() > limit {
        return None;
    }
    let parsed: T = serde_json::from_slice(body).ok()?;
    (serde_json::from_slice::<Value>(body).ok()? == json!(parsed)).then_some(parsed)
}

impl Command {
    fn valid(&self) -> bool {
        match self {
            Self::Offers {} | Self::Logout {} => true,
            Self::Confirm {
                approval_id,
                cell_id,
                generation,
                ..
            } => valid_target(approval_id, cell_id, *generation),
        }
    }

    pub fn browser(body: &[u8]) -> Option<Self> {
        let cmd: Self = parse(body, 256)?;
        (matches!(cmd, Self::Confirm { .. }) && cmd.valid()).then_some(cmd)
    }
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Claim {
    pub owner: String,
    pub login: String,
    pub request_id: String,
    pub issued_at: u64,
    pub ends_at: u64,
    pub command: Command,
}

impl Claim {
    pub fn timely(&self, now: u64) -> bool {
        (1..=MAX - WINDOW).contains(&self.issued_at)
            && self.issued_at.abs_diff(now) <= 5
            && self.ends_at > now
            && self.ends_at > self.issued_at
            && self.ends_at <= self.issued_at + WINDOW
    }

    fn valid(&self, now: u64) -> bool {
        self.timely(now)
            && label(&self.owner)
            && self.owner != "operator"
            && hex(&self.login, 64)
            && hex(&self.request_id, 32)
            && self.command.valid()
    }

    fn message(&self) -> Option<Vec<u8>> {
        let mut bytes = DOMAIN.to_vec();
        serde_json::to_writer(&mut bytes, self).ok()?;
        Some(bytes)
    }
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct Signed {
    claim: Claim,
    tag: String,
}

impl PortalKey {
    pub fn seal_lifecycle(&self, c: &Claim) -> Option<Vec<u8>> {
        if !c.valid(c.issued_at) {
            return None;
        }
        let tag = STANDARD.encode(hmac::sign(&self.0, &c.message()?).as_ref());
        serde_json::to_vec(&json!({"claim":c,"tag":tag})).ok()
    }

    pub fn open_lifecycle(&self, body: &[u8], principal: &str, now: u64) -> Option<Claim> {
        let Signed { claim, tag } = parse(body, 16384)?;
        if claim.owner != principal || !claim.valid(now) || tag.len() != 44 {
            return None;
        }
        let tag = STANDARD.decode(tag).ok()?;
        hmac::verify(&self.0, &claim.message()?, &tag).ok()?;
        Some(claim)
    }
}

impl Claim {
    /// Check the private reply binding and rebuild only the browser's view.
    pub fn project(&self, v: &Value, now: u64) -> Option<Value> {
        let len = v.as_object()?.len();
        let at = v["observed_at"].as_u64()?;
        if !self.valid(self.issued_at)
            || v["task_owner"] != self.owner
            || v["request_id"] != self.request_id
            || v["login"] != self.login
            || !(1..=MAX - WINDOW).contains(&at)
            || at.saturating_add(5) < self.issued_at
            || now.saturating_add(5) < self.issued_at
            || at.abs_diff(now) > 5
            || now >= self.ends_at
            || at >= self.ends_at
        {
            return None;
        }
        match &self.command {
            Command::Offers {} if len == 5 => {
                let list = v["offers"].as_array()?;
                if list.len() > MAX_OFFERS {
                    return None;
                }
                let mut offers = Vec::<Offer>::with_capacity(list.len());
                for raw in list {
                    let mut o = Offer::checked(raw, &self.owner, at)?;
                    if offers
                        .iter()
                        .any(|p| p.approval_id >= o.approval_id || p.cell_id == o.cell_id)
                    {
                        return None;
                    }
                    o.expires_at = o.expires_at.min(self.ends_at);
                    offers.push(o);
                }
                // Check ordering and uniqueness even for offers that expired in transit.
                offers.retain(|o| o.expires_at > now);
                Some(json!({"observed_at":at,"offers":offers}))
            }
            Command::Confirm {
                approval_id,
                cell_id,
                generation,
                action,
            } if len == 6 => {
                let o = Offer::checked(&v["offer"], &self.owner, at)?;
                if o.approval_id != *approval_id
                    || o.cell_id != *cell_id
                    || o.generation != *generation
                    || o.action != *action
                    || o.expires_at > self.ends_at
                    || o.expires_at <= now
                {
                    return None;
                }
                let (state, next) = match action {
                    Action::Stop => ("stopped", *generation),
                    Action::Start => ("running", *generation + 1),
                    Action::Delete => ("deleted", *generation),
                };
                let result = json!({"state":state,"generation":next});
                (v["result"] == result).then(|| json!({"observed_at":at,"offer":o,"result":result}))
            }
            _ => None,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const ID: &str = "0123456789abcdef0123456789abcdef";
    const CELL: &str = "c-ffeeddccbbaa99887766554433221100";

    fn confirm(action: Action) -> Command {
        Command::Confirm {
            approval_id: ID.into(),
            cell_id: CELL.into(),
            generation: MAX - 1,
            action,
        }
    }

    fn claim(command: Command) -> Claim {
        Claim {
            owner: "alice".into(),
            login: "d".repeat(64),
            request_id: "c".repeat(32),
            issued_at: 1000,
            ends_at: 1010,
            command,
        }
    }

    fn reply() -> Value {
        json!({"task_owner":"alice","login":"d".repeat(64),
            "request_id":"c".repeat(32),"observed_at":1000})
    }

    fn changed(v: &Value, path: &str, field: &str, value: Value) -> Value {
        let mut copy = v.clone();
        copy.pointer_mut(path).unwrap()[field] = value;
        copy
    }

    #[test]
    fn browser_requires_one_explicit_bounded_confirmation() {
        let v = json!({"op":"confirm","approval_id":ID,"cell_id":CELL,
            "generation":1,"action":"stop"});
        let mut body = v.to_string().into_bytes();
        body.resize(256, b' ');
        assert_eq!(json!(Command::browser(&body).unwrap()), v);
        body.push(b' ');
        assert!(Command::browser(&body).is_none());

        let mut missing = v.clone();
        missing.as_object_mut().unwrap().remove("action");
        for bad in [
            missing,
            json!({"op":"offers"}),
            json!(["confirm", ID, CELL, 1, "stop"]),
            changed(&v, "", "yes", json!(true)),
            changed(&v, "", "action", json!("yes")),
            changed(&v, "", "action", json!({"stop":null})),
            changed(&v, "", "approval_id", json!(ID.to_uppercase())),
            changed(&v, "", "cell_id", json!(ID)),
            changed(&v, "", "generation", json!(0)),
            changed(&v, "", "generation", json!(1.0)),
            changed(&v, "", "generation", json!(MAX)),
        ] {
            assert!(Command::browser(bad.to_string().as_bytes()).is_none());
        }
        for field in [r#""op":"confirm""#, r#""action":"stop""#] {
            let duplicate = v.to_string().replace(field, &format!("{field},{field}"));
            assert!(Command::browser(duplicate.as_bytes()).is_none());
        }
    }

    #[test]
    fn only_the_portal_may_cancel_a_login() {
        let key = PortalKey::new(&[42; 32]);
        let c = claim(Command::Logout {});
        let wire = key.seal_lifecycle(&c).unwrap();
        let opened = key.open_lifecycle(&wire, &c.owner, c.issued_at).unwrap();
        assert!(matches!(opened.command, Command::Logout {}));
        assert!(Command::browser(br#"{"op":"logout"}"#).is_none());
        assert!(
            opened
                .project(&json!({"signed_out":true}), c.issued_at)
                .is_none()
        );
    }

    #[test]
    fn proof_binds_domain_login_principal_and_command() {
        let key = PortalKey::new(&[42; 32]);
        let c = claim(confirm(Action::Delete));
        let mut body = key.seal_lifecycle(&c).unwrap();
        let v: Value = serde_json::from_slice(&body).unwrap();
        let open = |body: &[u8], now| key.open_lifecycle(body, "alice", now);
        assert_eq!(json!(open(&body, 995).unwrap()), json!(c));
        assert!(key.open_lifecycle(&body, "bob", 1000).is_none());
        assert!(key.open(&body, "alice", 1000).is_none());
        assert!(open(&body, 994).is_none() && open(&body, 1006).is_none());
        body.resize(16384, b' ');
        assert!(open(&body, 1005).is_some());
        body.push(b' ');
        assert!(open(&body, 1005).is_none());

        // Keep the exact same claim bytes so wire-shape checks cannot mask
        // a shared or incorrect HMAC domain.
        for (domain, accepted) in [
            ("bitop-cells/member-lifecycle/v1\0", true),
            ("bitop-cells/member-access/v1\0", false),
        ] {
            let mut message = domain.as_bytes().to_vec();
            serde_json::to_writer(&mut message, &c).unwrap();
            let tag = STANDARD.encode(hmac::sign(&key.0, &message).as_ref());
            let signed = changed(&v, "", "tag", json!(tag));
            assert_eq!(
                open(signed.to_string().as_bytes(), 1000).is_some(),
                accepted
            );
        }
        let owner = r#""owner":"alice""#;
        let duplicate = v.to_string().replace(owner, &format!("{owner},{owner}"));
        assert!(open(duplicate.as_bytes(), 1000).is_none());
        let fields = json!([c.owner, c.login, c.request_id, 1000, 1010, c.command]);
        for bad in [
            json!([v["claim"], v["tag"]]),
            changed(&v, "", "claim", fields),
            changed(&v, "", "extra", json!(1)),
            changed(&v, "/claim", "login", json!("e".repeat(64))),
            changed(&v, "/claim/command", "action", json!("start")),
            changed(&v, "/claim/command", "extra", json!(1)),
        ] {
            assert!(open(bad.to_string().as_bytes(), 1000).is_none());
        }
    }

    #[test]
    fn signed_list_requires_a_valid_login_and_delivery_window() {
        let key = PortalKey::new(&[42; 32]);
        let mut c = claim(Command::Offers {});
        for (field, value) in [
            ("owner", json!("operator")),
            ("login", json!("D".repeat(64))),
            ("request_id", json!("a".repeat(31))),
            ("issued_at", json!(0)),
            ("ends_at", json!(1000)),
            ("ends_at", json!(1000 + WINDOW + 1)),
        ] {
            let bad = serde_json::from_value(changed(&json!(c), "", field, value)).unwrap();
            assert!(key.seal_lifecycle(&bad).is_none());
        }
        c.ends_at = 1005;
        let wire = key.seal_lifecycle(&c).unwrap();
        assert!(key.open_lifecycle(&wire, "alice", 1005).is_none());
        c.issued_at = MAX - WINDOW;
        c.ends_at = MAX;
        let wire = key.seal_lifecycle(&c).unwrap();
        assert!(key.open_lifecycle(&wire, "alice", c.issued_at).is_some());
        c.issued_at += 1;
        assert!(!c.timely(c.issued_at));
    }

    #[test]
    fn listing_checks_the_whole_snapshot_before_filtering_and_clamping() {
        let c = claim(Command::Offers {});
        let mut r = reply();
        let offers: Vec<_> = (0..=MAX_OFFERS)
            .map(|i| {
                json!({"approval_id":format!("{i:032x}"),"agent":"worker-1",
                    "cell_id":format!("c-{i:032x}"),"generation":1,
                    "action":"stop","expires_at":1120})
            })
            .collect();
        r["offers"] = json!(offers);
        assert!(c.project(&r, 1000).is_none());
        r["offers"] = json!(&offers[..MAX_OFFERS]);
        assert!(c.project(&r, 1000).is_some());
        r["offers"] = json!(&offers[..2]);
        r["offers"][0]["expires_at"] = json!(1005);
        let live = changed(&offers[1], "", "expires_at", json!(1010));
        assert_eq!(
            c.project(&r, 1005).unwrap(),
            json!({"observed_at":1000,"offers":[live]})
        );
        assert!(c.project(&r, 1006).is_none());
        for (path, field, value) in [
            ("", "login", json!("e".repeat(64))),
            ("", "request_id", json!(ID)),
            ("", "task_owner", json!("bob")),
            ("", "extra", json!(1)),
            (
                "",
                "offers",
                json!([[ID, "worker-1", CELL, 1, "stop", 1010]]),
            ),
            ("/offers/0", "approval_id", json!(ID)),
            ("/offers/1", "approval_id", offers[0]["approval_id"].clone()),
            ("/offers/1", "cell_id", offers[0]["cell_id"].clone()),
            ("/offers/0", "agent", json!("alice")),
            ("/offers/0", "agent", json!("operator")),
            ("/offers/0", "attached", json!(false)),
            ("/offers/0", "expires_at", json!(1000)),
            ("/offers/0", "expires_at", json!(1121)),
        ] {
            assert!(c.project(&changed(&r, path, field, value), 1005).is_none());
        }
        r["offers"] = json!([]);
        for (at, now, ok) in [
            (994, 995, false),
            (995, 994, false),
            (995, 995, true),
            (1009, 1009, true),
            (1010, 1009, false),
            (1009, 1010, false),
        ] {
            r["observed_at"] = json!(at);
            assert_eq!(c.project(&r, now).is_some(), ok);
        }
    }

    #[test]
    fn confirmation_requires_the_requested_transition_and_an_unexpired_offer() {
        for (action, name, state, next) in [
            (Action::Stop, "stop", "stopped", MAX - 1),
            (Action::Start, "start", "running", MAX),
            (Action::Delete, "delete", "deleted", MAX - 1),
        ] {
            assert_eq!(action.as_str(), name);
            let c = claim(confirm(action));
            let mut r = reply();
            r["offer"] = json!({"approval_id":ID,"agent":"worker-1","cell_id":CELL,
                "generation":MAX - 1,"action":name,"expires_at":1010});
            r["result"] = json!({"state":state,"generation":next});
            assert_eq!(
                c.project(&r, 1005).unwrap(),
                json!({"observed_at":1000,"offer":r["offer"],"result":r["result"]})
            );
            let (other, wrong_state) = match action {
                Action::Stop => ("start", "running"),
                Action::Start | Action::Delete => ("stop", "stopped"),
            };
            for (path, field, value) in [
                ("/offer", "approval_id", json!("a".repeat(32))),
                ("/offer", "cell_id", json!(format!("c-{ID}"))),
                ("/offer", "generation", json!(1)),
                ("/offer", "action", json!(other)),
                ("/offer", "expires_at", json!(1005)),
                ("/offer", "expires_at", json!(1011)),
                ("/result", "state", json!(wrong_state)),
                ("/result", "generation", json!(next - 1)),
                ("/result", "extra", json!(true)),
                ("", "result", json!([state, next])),
            ] {
                assert!(c.project(&changed(&r, path, field, value), 1005).is_none());
            }
        }
    }
}
