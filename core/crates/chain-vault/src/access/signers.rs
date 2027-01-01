//! Local OpenPGP references. Never write one to KeePass or turn a fingerprint
//! into a field grant. Listing and removal must work without the original keyring.
use super::{denied, Access, Session};
use crate::{
    dpapi, files,
    gnupg::{self, Inventory, Source},
};
use serde::{Deserialize, Serialize};
use std::{collections::HashSet, io, path::PathBuf};
use uuid::Uuid;
use zeroize::Zeroizing;

const MAX_LINKS: usize = 128;
const MAX_BYTES: u64 = 2 * 1024 * 1024;

#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SigningLink {
    pub name: String,
    pub primary: String,
    pub fingerprint: String,
    pub source: Source,
}

#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SavedSigner {
    pub id: Uuid,
    pub revision: String,
    pub link: SigningLink,
}

pub struct SignerReview {
    vault: Uuid,
    image: String,
    link: SigningLink,
    token: bool,
}

/// One signing request, bound to a saved revision, a vault image and exact bytes.
pub struct SignatureReview {
    signer: SavedSigner,
    image: String,
    vault: Uuid,
    token: bool,
    digest: String,
}

impl SignatureReview {
    pub(crate) fn signer(&self) -> &SavedSigner {
        &self.signer
    }
    pub fn link(&self) -> &SigningLink {
        &self.signer.link
    }
    pub fn digest(&self) -> &str {
        &self.digest
    }
}

impl SignerReview {
    pub fn link(&self) -> &SigningLink {
        &self.link
    }
}

fn valid_name(s: &str) -> bool {
    (1..=48).contains(&s.len())
        && s.as_bytes()[0].is_ascii_alphanumeric()
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"._-".contains(&b))
}

fn fingerprint(s: &str) -> bool {
    matches!(s.len(), 40 | 64)
        && s.bytes()
            .all(|b| b.is_ascii_hexdigit() && !b.is_ascii_lowercase())
}

impl SigningLink {
    fn select(name: &str, fp: &str, inventory: &Inventory) -> io::Result<(Self, bool)> {
        let fp = fp.to_ascii_uppercase();
        if !valid_name(name) || !fingerprint(&fp) {
            return Err(denied());
        }
        let key = inventory
            .keys
            .iter()
            .find(|k| k.fingerprint == fp)
            .ok_or_else(denied)?;
        if !matches!(key.status, "signer" | "token") {
            return Err(denied());
        }
        Ok((
            Self {
                name: name.into(),
                primary: key.primary.clone(),
                fingerprint: fp,
                source: inventory.source.clone(),
            },
            key.status == "token",
        ))
    }

    fn valid(&self) -> bool {
        valid_name(&self.name)
            && fingerprint(&self.primary)
            && fingerprint(&self.fingerprint)
            && self.source.valid()
    }
}

impl SavedSigner {
    fn revision(id: Uuid, link: &SigningLink) -> io::Result<String> {
        Ok(files::digest(&serde_json::to_vec(&(id, link))?))
    }
}

fn validate(rows: &[SavedSigner]) -> io::Result<()> {
    let (mut ids, mut names, mut fingerprints) = (HashSet::new(), HashSet::new(), HashSet::new());
    if rows.len() > MAX_LINKS {
        return Err(denied());
    }
    for row in rows {
        if row.id.is_nil()
            || !ids.insert(row.id)
            || !row.link.valid()
            || !names.insert(row.link.name.to_ascii_lowercase())
            || !fingerprints.insert(&row.link.fingerprint)
            || row.revision != SavedSigner::revision(row.id, &row.link)?
        {
            return Err(denied());
        }
    }
    Ok(())
}

impl Access {
    fn links_file(&self) -> PathBuf {
        self.directory.join("signers.v1.dat")
    }
    fn links_scope(&self) -> String {
        format!("Chain/v1/signers/{}/{}", self.vault, self.root)
    }

    fn load_signers(&self) -> io::Result<Vec<SavedSigner>> {
        chain_windows::private(&self.directory)?;
        let path = self.links_file();
        match std::fs::symlink_metadata(&path) {
            Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(Vec::new()),
            result => result?,
        };
        let sealed = files::read_private(&path, MAX_BYTES)?;
        let bytes = dpapi::open(&sealed, self.links_scope().as_bytes())?;
        let rows: Vec<SavedSigner> = serde_json::from_slice(&bytes).map_err(|_| denied())?;
        validate(&rows)?;
        Ok(rows)
    }

    pub fn signers(&self, session: &Session) -> io::Result<Vec<SavedSigner>> {
        self.owner_metadata(session, None, || self.load_signers())
    }

    pub fn require_signer(&self, session: &Session, saved: &SavedSigner) -> io::Result<()> {
        self.check(session)?;
        if !self
            .load_signers()?
            .iter()
            .any(|s| s.id == saved.id && s.revision == saved.revision && s.link == saved.link)
        {
            return Err(denied());
        }
        Ok(())
    }

    /// Audit each explicit owner decision without recording repository paths,
    /// messages, identities or signatures. A changed link cancels the decision.
    pub fn approve_signer(
        &self,
        session: &Session,
        signer: &SavedSigner,
        agent: Option<(&str, super::AgentAccess)>,
        approve: impl FnOnce() -> io::Result<()>,
    ) -> io::Result<()> {
        let check = || {
            if let Some((_, policy)) = agent {
                policy.require(self)?;
            }
            self.require_signer(session, signer)
        };
        let Some((label, _)) = agent else {
            return self.owner_read(session, "authentication", Some(signer.id), || {
                check()?;
                approve()?;
                check()
            });
        };
        if !chain_engine::policy::valid_agent(label.as_bytes()) {
            return Err(denied());
        }
        let actor = format!("agent:{label}");
        let id = Uuid::new_v4();
        let receipt =
            |outcome| self.receipt(&actor, "authentication", Some(signer.id), outcome, id);
        check()?;
        receipt("started")?;
        let result = (|| {
            self.require_signer(session, signer)?;
            approve()?;
            check()
        })();
        receipt(if result.is_ok() {
            "succeeded"
        } else {
            "denied"
        })?;
        result?;
        check().inspect_err(|_| {
            let _ = receipt("denied");
        })
    }

    pub(crate) fn publish_signature(
        &self,
        session: &Session,
        signer: &SavedSigner,
        publish: impl FnOnce() -> io::Result<()>,
    ) -> io::Result<()> {
        let _lock = files::lock(&self.directory.join("access.lock"))?;
        self.require_signer(session, signer)?;
        publish()
    }

    pub fn review_signature(
        &self,
        session: &Session,
        id: Uuid,
        revision: &str,
        bytes: &[u8],
        current: impl Fn() -> bool,
    ) -> io::Result<SignatureReview> {
        if !(1..=1_048_576).contains(&bytes.len()) || !current() {
            return Err(denied());
        }
        let signer = self
            .signers(session)?
            .into_iter()
            .find(|s| s.id == id && s.revision == revision)
            .ok_or_else(denied)?;
        let link = &signer.link;
        let inventory = gnupg::rediscover(&link.source, &current)?;
        let (fresh, token) = SigningLink::select(&link.name, &link.fingerprint, &inventory)?;
        if fresh != *link || !current() {
            return Err(denied());
        }
        self.require_signer(session, &signer)?;
        Ok(SignatureReview {
            signer,
            image: self.image.clone(),
            vault: self.vault,
            token,
            digest: files::digest(bytes),
        })
    }

    /// Owner use only. Obtain fresh approval after showing the review. Never
    /// hold the access lock across pinentry: a concurrent removal must work.
    pub fn sign_reviewed(
        &self,
        session: &Session,
        review: SignatureReview,
        bytes: &[u8],
        current: impl Fn() -> bool,
    ) -> io::Result<gnupg::Signature> {
        if review.vault != self.vault
            || review.image != self.image
            || !(1..=1_048_576).contains(&bytes.len())
            || review.digest != files::digest(bytes)
            || !current()
        {
            return Err(denied());
        }
        let saved = review.signer;
        let check = || {
            if !current() {
                return Err(denied());
            }
            self.require_signer(session, &saved)
        };
        let result = self.owner_read(session, "read", Some(saved.id), || {
            check()?;
            gnupg::signature(&saved.link, review.token, bytes, &current, check)
        })?;
        check()?;
        Ok(result)
    }

    pub fn review_signer(
        &self,
        session: &Session,
        name: &str,
        fp: &str,
        inventory: &Inventory,
    ) -> io::Result<SignerReview> {
        let (link, token) = SigningLink::select(name, fp, inventory)?;
        let rows = self.signers(session)?;
        if rows.len() >= MAX_LINKS
            || rows.iter().any(|s| {
                s.link.name.eq_ignore_ascii_case(&link.name)
                    || s.link.fingerprint == link.fingerprint
            })
        {
            return Err(denied());
        }
        Ok(SignerReview {
            vault: self.vault,
            image: self.image.clone(),
            link,
            token,
        })
    }

    /// The owner has separately approved this exact proposal. Check the device,
    /// vault, keyring and signing availability again after the prompt.
    pub fn save_signer(
        &self,
        session: &Session,
        review: SignerReview,
        current: impl Fn() -> bool,
    ) -> io::Result<SavedSigner> {
        self.check(session)?;
        if self.vault != review.vault || self.image != review.image || !current() {
            return Err(denied());
        }
        let link = review.link;
        let inventory = gnupg::rediscover(&link.source, &current)?;
        let (fresh, token) = SigningLink::select(&link.name, &link.fingerprint, &inventory)?;
        if fresh != link || token != review.token || !current() {
            return Err(denied());
        }
        let id = Uuid::new_v4();
        let row = SavedSigner {
            id,
            revision: SavedSigner::revision(id, &link)?,
            link,
        };
        self.change_signers(session, "create", id, current, |rows| {
            rows.push(row.clone());
            rows.sort_by(|a, b| a.link.name.cmp(&b.link.name));
            Ok(())
        })?;
        Ok(row)
    }

    pub fn remove_signer(
        &self,
        session: &Session,
        id: Uuid,
        revision: &str,
        current: impl Fn() -> bool,
    ) -> io::Result<()> {
        self.change_signers(session, "delete", id, current, |rows| {
            let index = rows
                .iter()
                .position(|s| s.id == id && s.revision == revision)
                .ok_or_else(denied)?;
            rows.remove(index);
            Ok(())
        })
    }

    fn change_signers(
        &self,
        session: &Session,
        operation: &str,
        id: Uuid,
        current: impl Fn() -> bool,
        edit: impl FnOnce(&mut Vec<SavedSigner>) -> io::Result<()>,
    ) -> io::Result<()> {
        if !current() {
            return Err(denied());
        }
        let _lock = files::lock(&self.directory.join("access.lock"))?;
        self.owner_read(session, operation, Some(id), || {
            let mut rows = self.load_signers()?;
            edit(&mut rows)?;
            validate(&rows)?;
            let bytes = Zeroizing::new(serde_json::to_vec(&rows)?);
            let sealed = dpapi::seal(&bytes, self.links_scope().as_bytes())?;
            if sealed.len() as u64 > MAX_BYTES {
                return Err(denied());
            }
            let path = self.links_file();
            let stage = files::stage(&path, &sealed)?;
            chain_windows::private_file(stage.as_file())?;
            self.check(session)?;
            if !current() {
                return Err(denied());
            }
            stage.persist(&path).map_err(|e| e.error)?;
            Ok(())
        })
    }
}
