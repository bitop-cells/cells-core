//! Pinned mTLS authenticates the member. This separate proof authenticates
//! the portal's live login binding, chosen action and delivery window.
use super::*;
use aws_lc_rs::hmac;
use std::{io, path::Path};

const DOMAIN: &[u8] = b"bitop-cells/member-access/v1\0";

pub struct PortalKey(pub(super) hmac::Key);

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
    pub(super) fn valid(&self) -> bool {
        label(&self.owner)
            && self.owner != "operator"
            && hex(&self.login, 64)
            && hex(&self.request_id, 32)
            && self.command.valid()
            && self.timely(self.issued_at)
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
    pub fn new(key: &[u8; 32]) -> Self {
        Self(hmac::Key::new(hmac::HMAC_SHA256, key))
    }

    /// Load once at startup. Lab provisioning supplies a dedicated binary
    /// key in a private directory outside any served tree.
    #[cfg(unix)]
    pub fn load(path: &Path) -> io::Result<Self> {
        use std::{
            fs::OpenOptions,
            io::Read,
            os::unix::fs::{MetadataExt, OpenOptionsExt},
        };
        use zeroize::Zeroizing;
        let invalid = || io::Error::new(io::ErrorKind::InvalidData, "invalid portal proof key");
        if !path.is_absolute() || path.canonicalize()? != path {
            return Err(invalid());
        }
        let directory = path.parent().ok_or_else(invalid)?.metadata()?;
        let original = path.symlink_metadata()?;
        if !directory.is_dir()
            || directory.mode() & 0o022 != 0
            || original.uid() != directory.uid()
            || !original.is_file()
            || original.len() != 32
            || original.nlink() != 1
            || original.mode() & 0o7777 != 0o600
        {
            return Err(invalid());
        }
        let f = OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
            .open(path)?;
        let meta = f.metadata()?;
        if !meta.is_file()
            || meta.ino() != original.ino()
            || meta.dev() != original.dev()
            || meta.mode() != original.mode()
            || meta.uid() != original.uid()
            || meta.nlink() != 1
        {
            return Err(invalid());
        }
        let mut bytes = Zeroizing::new(Vec::with_capacity(33));
        f.take(33).read_to_end(&mut bytes)?;
        let key = Self::new(bytes.as_slice().try_into().map_err(|_| invalid())?);
        Ok(key)
    }

    #[cfg(not(unix))]
    pub fn load(_: &Path) -> io::Result<Self> {
        Err(io::ErrorKind::Unsupported.into())
    }

    pub fn seal(&self, claim: &Claim) -> Option<Vec<u8>> {
        if !claim.valid() {
            return None;
        }
        let tag = STANDARD.encode(hmac::sign(&self.0, &claim.message()?).as_ref());
        serde_json::to_vec(&json!({"claim":claim,"tag":tag})).ok()
    }

    pub fn open(&self, body: &[u8], principal: &str, now: u64) -> Option<Claim> {
        if body.len() > 16384 {
            return None;
        }
        let signed: Signed = serde_json::from_slice(body).ok()?;
        let c = &signed.claim;
        if c.owner != principal
            || !c.valid()
            || !c.timely(now)
            || signed.tag.len() != 44
            || serde_json::from_slice::<Value>(body).ok()? != json!(signed)
        {
            return None;
        }
        let tag = STANDARD.decode(signed.tag.as_bytes()).ok()?;
        hmac::verify(&self.0, &c.message()?, &tag).ok()?;
        Some(signed.claim)
    }
}
