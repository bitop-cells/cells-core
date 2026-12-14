//! One private HTTP service per explicitly authorized pair of Cells.
//! Callers supply authenticated attachments and current state, never guest claims.
//! A lookup is advisory. Recheck the grant on every request at both ends.
use crate::{State, compute::label};

pub(crate) mod dns;

/// Host address inside each private TAP namespace.
pub const GATEWAY: std::net::Ipv4Addr = std::net::Ipv4Addr::new(192, 0, 2, 1);

/// Trusted controller assignment, including the immutable plan and execution.
#[derive(Clone, Copy, Debug, Eq, PartialEq, serde::Serialize)]
pub struct Attachment<'a> {
    pub owner: &'a str,
    pub plan_sha256: &'a str,
    pub task: &'a str,
    pub host: &'a str,
    pub cell: &'a str,
    pub generation: u64,
}

/// Current authoritative observation. Do not reuse across requests.
#[derive(Clone, Copy, Debug)]
pub struct Observation<'a> {
    pub attachment: Attachment<'a>,
    pub network: &'a str,
    pub state: State,
    pub expires_at: u64,
    /// False for cancellation, task completion or a withdrawn project grant.
    pub task_active: bool,
}

/// A controller-issued, directed authorization. Obtain the current grant by
/// authenticated source attachment. Revocation removes it from the caller's map.
#[derive(Clone, Copy, Debug, Eq, PartialEq, serde::Serialize)]
pub struct Grant<'a> {
    pub source: Attachment<'a>,
    pub destination: Attachment<'a>,
    pub service: &'a str,
    pub port: u16,
    pub issued_at: u64,
    pub expires_at: u64,
}

fn hex(s: &str, len: usize) -> bool {
    s.len() == len
        && s.bytes()
            .all(|c| c.is_ascii_hexdigit() && !c.is_ascii_uppercase())
}

impl Attachment<'_> {
    fn matches(&self, observed: &Observation<'_>, until: u64) -> bool {
        self == &observed.attachment
            && label(self.owner)
            && hex(self.plan_sha256, 64)
            && hex(self.task, 32)
            && crate::valid_id(self.host)
            && self.cell.strip_prefix("c-").is_some_and(|id| hex(id, 32))
            && self.generation > 0
            && observed.task_active
            && observed.network == "private"
            && observed.state == State::Running
            && observed.expires_at >= until
    }
}

/// The only possible upstream action is a generation-fenced fetch of GET /.
/// No guest-supplied IP, path, headers or request body goes to the destination.
#[derive(Debug, Eq, PartialEq, serde::Serialize)]
pub struct Fetch<'a>(Grant<'a>);

impl<'a> Fetch<'a> {
    pub fn grant(&self) -> &Grant<'a> {
        &self.0
    }

    /// Compare this opaque, deterministic string whole on the receiving
    /// end. Never parse the untrusted string as JSON or dispatch its fields.
    #[cfg(feature = "link")]
    pub fn wire(&self) -> String {
        serde_json::to_string(&self.0).expect("grant contains only strings and integers")
    }
}

/// Reply without revealing any registered names when no grant is present.
pub fn denied_dns(packet: &[u8]) -> Option<Vec<u8>> {
    dns::reply(packet, None)
}

impl<'a> Grant<'a> {
    fn active(&self, src: &Observation<'_>, dst: &Observation<'_>, now: u64) -> bool {
        self.issued_at > 0
            && self.issued_at <= now
            && now < self.expires_at
            && self.expires_at - self.issued_at <= 300
            && label(self.service)
            && self.port >= 1024
            && self.source.cell != self.destination.cell
            && self.source.owner == self.destination.owner
            && self.source.plan_sha256 == self.destination.plan_sha256
            && self.source.matches(src, self.expires_at)
            && self.destination.matches(dst, self.expires_at)
    }

    /// Build the exact permitted action independently at the destination.
    /// Match the pinned peer to source.host, then require equality with the
    /// entire received action before dispatch. Recheck before relaying results.
    pub fn permitted(
        &self,
        src: &Observation<'_>,
        dst: &Observation<'_>,
        now: u64,
    ) -> Option<Fetch<'a>> {
        self.active(src, dst, now).then_some(Fetch(*self))
    }

    /// Read through CRLFCRLF under a deadline, across as many TCP reads as
    /// needed up to 4096 bytes. Supply the actual port of the TAP listener.
    pub fn fetch(
        &self,
        src: &Observation<'_>,
        dst: &Observation<'_>,
        now: u64,
        listener: u16,
        request: &[u8],
    ) -> Option<Fetch<'a>> {
        if !matches_root(self.service, self.port, listener, request) {
            return None;
        }
        self.permitted(src, dst, now)
    }

    /// A single, non-recursive DNS question from this source's private TAP.
    pub fn dns(
        &self,
        src: &Observation<'_>,
        dst: &Observation<'_>,
        now: u64,
        packet: &[u8],
    ) -> Option<Vec<u8>> {
        let visible = self.active(src, dst, now).then_some(self.service);
        dns_for(packet, visible)
    }
}

/// Syntax only. Supply the name visible to this authenticated source
/// after checking current policy, or None to answer without revealing it.
pub fn dns_for(packet: &[u8], visible: Option<&str>) -> Option<Vec<u8>> {
    dns::reply(packet, visible.filter(|s| label(s)))
}

/// Parse the same bounded root request across service policies. This
/// checks framing and authority only and never creates a fetch permit.
pub fn matches_root(name: &str, port: u16, listener: u16, request: &[u8]) -> bool {
    port >= 1024
        && port == listener
        && label(name)
        && authority(request).is_some_and(|host| {
            host.eq_ignore_ascii_case(&format!("{name}.svc.cells.internal:{port}"))
        })
}

/// Strict request subset for the private GET relay. The caller reads at most
/// 4096 bytes, closes after one response, and never forwards the input bytes.
fn authority(request: &[u8]) -> Option<&str> {
    if request.len() > 4096 || !request.is_ascii() {
        return None;
    }
    let mut lines = std::str::from_utf8(request)
        .ok()?
        .strip_suffix("\r\n\r\n")?
        .split("\r\n");
    if !matches!(lines.next()?, "GET / HTTP/1.0" | "GET / HTTP/1.1") {
        return None;
    }
    let mut host = None;
    for line in lines {
        if line.bytes().any(|c| c.is_ascii_control()) {
            return None;
        }
        let (key, value) = line.split_once(':')?;
        match key.to_ascii_lowercase().as_str() {
            "host" if host.is_none() => host = Some(value.trim()),
            "user-agent" | "accept" => {}
            "connection" if value.trim().eq_ignore_ascii_case("close") => {}
            _ => return None,
        }
    }
    host.filter(|value| !value.is_empty())
}
