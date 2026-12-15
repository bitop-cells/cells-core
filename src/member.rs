//! Temporary member access. Only the portal and controller use this
//! contract. The browser never sees a login binding or a signed request.
use crate::compute::label;
use base64::{Engine, engine::general_purpose::STANDARD};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

#[cfg(feature = "lifecycle")]
pub mod lifecycle;
#[cfg(feature = "policy")]
pub mod policy;
mod proof;
pub use proof::{Claim, PortalKey};
#[cfg(test)]
mod tests;

pub const WINDOW: u64 = 120;
pub const MAX: u64 = (1 << 53) - 1;
pub const MAX_OFFERS: usize = 8;

fn hex(s: &str, n: usize) -> bool {
    s.len() == n && s.bytes().all(|b| matches!(b,b'0'..=b'9' | b'a'..=b'f'))
}

fn bytes(s: &str, cap: usize) -> Option<usize> {
    if s.len() > cap.div_ceil(3) * 4 {
        return None;
    }
    let decoded = STANDARD.decode(s).ok()?;
    (decoded.len() <= cap && STANDARD.encode(&decoded) == s).then_some(decoded.len())
}

fn name(s: &str) -> bool {
    (1..=96).contains(&s.len())
        && !s.starts_with(['.', '-'])
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"._-".contains(&b))
}

fn path(s: &str) -> bool {
    s.len() <= 384 && s.split('/').count() <= 8 && s.split('/').all(name)
}

#[derive(Clone, Copy, Deserialize, Serialize, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
pub enum Access {
    Files,
    Terminal,
}

#[derive(Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Offer {
    pub access_id: String,
    pub agent: String,
    pub cell_id: String,
    pub generation: u64,
    pub access: Access,
    pub expires_at: u64,
    pub attached: bool,
}

impl Offer {
    fn valid(&self, owner: &str, at: u64) -> bool {
        hex(&self.access_id, 32)
            && label(&self.agent)
            && self.agent != owner
            && self.agent != "operator"
            && self.cell_id.strip_prefix("c-").is_some_and(|s| hex(s, 32))
            && (1..=MAX).contains(&self.generation)
            && self.expires_at > at
            && self.expires_at <= at.saturating_add(WINDOW)
    }
}

// Attachments distinguish a reloaded tab from an older one in the same
// login. They are freshness labels, never credentials or guest keys.
#[derive(Deserialize, Serialize)]
#[serde(tag = "action", rename_all = "snake_case", deny_unknown_fields)]
pub enum Command {
    Offers {},
    Logout {},
    ConnectFiles {
        access_id: String,
        attachment: String,
    },
    ConnectTerminal {
        access_id: String,
        attachment: String,
        rows: u16,
        cols: u16,
    },
    Resume {
        access_id: String,
        attachment: String,
    },
    Entries {
        access_id: String,
        attachment: String,
        path: String,
    },
    File {
        access_id: String,
        attachment: String,
        path: String,
    },
    Read {
        access_id: String,
        attachment: String,
        cursor: u64,
    },
    Input {
        access_id: String,
        attachment: String,
        sequence: u64,
        data: String,
    },
    Resize {
        access_id: String,
        attachment: String,
        sequence: u64,
        rows: u16,
        cols: u16,
    },
    Close {
        access_id: String,
        attachment: String,
    },
}

impl Command {
    pub fn target(&self) -> Option<(&str, &str)> {
        use Command::*;
        let (key, tab) = match self {
            Offers {} | Logout {} => return None,
            ConnectFiles {
                access_id,
                attachment,
            }
            | ConnectTerminal {
                access_id,
                attachment,
                ..
            }
            | Resume {
                access_id,
                attachment,
            }
            | Entries {
                access_id,
                attachment,
                ..
            }
            | File {
                access_id,
                attachment,
                ..
            }
            | Read {
                access_id,
                attachment,
                ..
            }
            | Input {
                access_id,
                attachment,
                ..
            }
            | Resize {
                access_id,
                attachment,
                ..
            }
            | Close {
                access_id,
                attachment,
            } => (access_id, attachment),
        };
        Some((key, tab))
    }

    pub fn allowed(&self, access: Access) -> bool {
        use Command::*;
        match self {
            Offers {} | Logout {} => false,
            ConnectFiles { .. } => access == Access::Files,
            ConnectTerminal { .. } | Read { .. } | Input { .. } | Resize { .. } => {
                access == Access::Terminal
            }
            Resume { .. } | Entries { .. } | File { .. } | Close { .. } => true,
        }
    }

    fn valid(&self) -> bool {
        use Command::*;
        if let Some((a, b)) = self.target()
            && (!hex(a, 32) || !hex(b, 32) || a == b)
        {
            return false;
        }
        let dims = |r: &u16, c: &u16| (2..=200).contains(r) && (10..=400).contains(c);
        match self {
            ConnectTerminal { rows, cols, .. } => dims(rows, cols),
            Resize {
                sequence,
                rows,
                cols,
                ..
            } => (1..=MAX).contains(sequence) && dims(rows, cols),
            Input { sequence, data, .. } => {
                (1..=MAX).contains(sequence) && !data.is_empty() && bytes(data, 4096).is_some()
            }
            Read { cursor, .. } => *cursor <= MAX,
            File { path: p, .. } => path(p),
            Entries { path: p, .. } => p.is_empty() || path(p),
            _ => true,
        }
    }

    /// The browser may neither mint an internal listing action nor end
    /// another login. Parse original bytes to reject duplicate JSON keys.
    pub fn browser(body: &[u8]) -> Option<Self> {
        // Internally tagged Serde enums can also decode a positional
        // sequence. The browser protocol only accepts named fields.
        if body.len() > 8192 || body.iter().find(|b| !b.is_ascii_whitespace()) != Some(&b'{') {
            return None;
        }
        let cmd: Self = serde_json::from_slice(body).ok()?;
        cmd.target()?;
        cmd.valid().then_some(cmd)
    }

    // Validate at both ends of the controller-to-portal connection. Never
    // reflect unrecognized fields or unbounded text from a worker.
    pub fn result_ok(&self, access: Access, v: &Value) -> bool {
        use Command::*;
        let Some(obj) = v.as_object() else {
            return false;
        };
        if !self.allowed(access) {
            return false;
        }
        let len = obj.len();
        match self {
            ConnectFiles { .. } => len == 0,
            ConnectTerminal { .. } => len == 1 && v["sequence"] == 0,
            Resume { .. } if access == Access::Files => len == 0,
            Resume { .. } | Read { .. } => {
                let (Some(cursor), Some(n), Some(done)) = (
                    v["cursor"].as_u64(),
                    v["data"].as_str().and_then(|s| bytes(s, 16384)),
                    v["done"].as_bool(),
                ) else {
                    return false;
                };
                len == 5
                    && (!done || n == 0)
                    && v["sequence"].as_u64().is_some_and(|s| s <= MAX)
                    && !matches!(self,Read{cursor:c,..} if *c!=cursor)
                    && cursor
                        .checked_add(n as u64)
                        .is_some_and(|next| next <= MAX && v["next_cursor"] == next)
            }
            Input { sequence, .. } | Resize { sequence, .. } => {
                len == 1 && v["sequence"] == *sequence
            }
            Close { .. } => len == 1 && v["closed"] == true,
            Entries { .. } => {
                let Some(list) = v["entries"].as_array() else {
                    return false;
                };
                len == 2
                    && v["truncated"].is_boolean()
                    && list.len() <= 128
                    && list.iter().all(|e| {
                        e.as_object()
                            .is_some_and(|x| x.len() == 3 && x.contains_key("size"))
                            && e["name"].as_str().is_some_and(name)
                            && match e["kind"].as_str() {
                                Some("directory") => e["size"].is_null(),
                                Some("file") => file_size(e).is_some(),
                                _ => false,
                            }
                    })
                    && list
                        .windows(2)
                        .all(|w| w[0]["name"].as_str() < w[1]["name"].as_str())
            }
            File { .. } => file_size(v).is_some_and(|n| {
                len == 3
                    && v["truncated"] == (n > 32768)
                    && v["data"].as_str().and_then(|s| bytes(s, 32768))
                        == Some(n.min(32768) as usize)
            }),
            Offers {} | Logout {} => false,
        }
    }
}

fn file_size(v: &Value) -> Option<u64> {
    v["size"].as_u64().filter(|n| *n <= 8 * 1024 * 1024 * 1024)
}

fn checked_offer(v: &Value, owner: &str, at: u64) -> Option<Offer> {
    let offer: Offer = serde_json::from_value(v.clone()).ok()?;
    (offer.valid(owner, at) && json!(offer) == *v).then_some(offer)
}

impl Claim {
    /// Rebuild only the member-visible projection. Private identifiers
    /// and late or malformed replies never cross the portal.
    pub fn project(&self, v: &Value, now: u64) -> Option<Value> {
        let len = v.as_object()?.len();
        let at = v["observed_at"].as_u64()?;
        if !self.valid()
            || at.saturating_add(5) < self.issued_at
            || now.saturating_add(5) < self.issued_at
            || v["task_owner"] != self.owner
            || v["request_id"] != self.request_id
            || !(1..=MAX - WINDOW).contains(&at)
            || at.abs_diff(now) > 5
            || now >= self.ends_at
            || at >= self.ends_at
        {
            return None;
        }
        match &self.command {
            Command::Offers {} if len == 4 => {
                let list = v["offers"].as_array()?;
                if list.len() > MAX_OFFERS {
                    return None;
                }
                let mut ids = std::collections::BTreeSet::new();
                let mut offers = Vec::new();
                let mut previous = String::new();
                for raw in list {
                    let mut o = checked_offer(raw, &self.owner, at)?;
                    // A later login may still be able to claim an unbound
                    // offer. Display only what the current login can use.
                    o.expires_at = o.expires_at.min(self.ends_at);
                    if previous >= o.access_id || !ids.insert(o.cell_id.clone()) {
                        return None;
                    }
                    previous = o.access_id.clone();
                    if o.expires_at > now {
                        offers.push(o);
                    }
                }
                Some(json!({"observed_at":at,"offers":offers}))
            }
            cmd if len == 5 => {
                let o = checked_offer(&v["offer"], &self.owner, at)?;
                if !o.attached
                    || o.access_id != cmd.target()?.0
                    || o.expires_at > self.ends_at
                    || o.expires_at <= now
                    || !cmd.result_ok(o.access, &v["result"])
                {
                    return None;
                }
                Some(json!({"observed_at":at,"offer":o,"result":v["result"]}))
            }
            _ => None,
        }
    }
}
