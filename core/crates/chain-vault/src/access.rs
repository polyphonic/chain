//! Device-local grants and audit for one authenticated KDBX catalog entry.
//! The policy directory is independent of the portable database and its backups.
use crate::{files, invalid, kdbx::Session};
use chain_engine::{
    authz::{self, Approval, Audience, AuditEvent, Grant, Lifetime},
    record::{self, json, Item},
};
use std::{
    collections::HashSet,
    io,
    path::{Path, PathBuf},
    time::{SystemTime, UNIX_EPOCH},
};
use uuid::Uuid;

fn denied() -> io::Error {
    io::Error::new(io::ErrorKind::PermissionDenied, "Access denied")
}
#[cfg(target_os = "macos")]
mod mac_policy;
#[cfg(target_os = "macos")]
pub use mac_policy::MacAgentPolicy;
#[cfg(windows)]
mod key_files;
#[cfg(windows)]
pub(crate) use key_files::{local_directory, private_parent, safe_name, ssh_companion};
#[cfg(windows)]
pub use key_files::{KeyBatch, KeyExport, KeyRestore};
#[cfg(windows)]
mod signers;
#[cfg(windows)]
pub use signers::{SavedSigner, SignatureReview, SignerReview, SigningLink};
#[cfg(windows)]
mod windows_policy;
#[cfg(windows)]
pub use windows_policy::AgentAccess;

#[derive(serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct Policy {
    version: u8,
    root: Uuid,
    image: String,
    grants: Vec<serde_json::Value>,
    #[cfg(windows)]
    #[serde(default)]
    agents: Option<windows_policy::Switch>,
}

fn now() -> io::Result<f64> {
    Ok(SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_err(io::Error::other)?
        .as_secs() as f64)
}

#[cfg(windows)]
pub fn verify_local_peer(pid: u32) -> io::Result<()> {
    files::windows::same_user_pid(pid)
}

pub struct Access {
    #[cfg(windows)]
    history: Option<crate::activity::History>,
    #[cfg(target_vendor = "apple")]
    history: Option<crate::document_audit::History>,
    directory: PathBuf,
    catalog: PathBuf,
    vault: Uuid,
    root: Uuid,
    vault_path: PathBuf,
    session_path: PathBuf,
    image: String,
}

#[cfg_attr(not(target_vendor = "apple"), allow(dead_code))]
#[derive(Clone, Copy)]
pub(crate) enum ReceiptContext<'a> {
    Ordinary,
    #[cfg(windows)]
    OwnerField(Option<&'a str>),
    #[cfg(windows)]
    Edit(chain_audit::Edit),
    Attachment {
        sharing: bool,
    },
    Agent(Option<(&'a Grant, &'a str)>),
}

/// Version the stored receipt separately from the event returned over MCP.
/// A fixed suffix on the receipt file carries the purpose in the same atomic write.
/// Neither the attachment name nor its contents enter the receipt directory.
pub(crate) struct PortableReceipt {
    event: AuditEvent,
    #[cfg(not(windows))]
    value: json::Json,
    #[cfg_attr(not(target_vendor = "apple"), allow(dead_code))]
    context: ReceiptContext<'static>,
}

impl PortableReceipt {
    #[cfg(not(windows))]
    pub(crate) fn write(
        dir: &Path,
        event: &AuditEvent,
        context: ReceiptContext<'_>,
    ) -> io::Result<()> {
        let suffix = match context {
            ReceiptContext::Attachment { sharing: true } => ".attachmentShare",
            ReceiptContext::Attachment { sharing: false } => ".attachmentPreview",
            _ => "",
        };
        let path = dir.join(format!("{}-{}{suffix}.json", event.time as u64, event.id));
        let bytes = format!(r#"{{"version":1,"event":{}}}"#, event.encode());
        Self::decode(&path, bytes.as_bytes())?;
        files::new_receipt(&path, bytes.as_bytes())
    }

    pub(crate) fn decode(path: &Path, bytes: &[u8]) -> io::Result<Self> {
        let receipt = json::parse(bytes).map_err(|_| denied())?;
        receipt
            .only_keys(&["version", "event"])
            .map_err(|_| denied())?;
        if receipt.get("version").and_then(|v| v.int().ok()) != Some(1) {
            return Err(denied());
        }
        let value = receipt.get("event").ok_or_else(denied)?.clone();
        let event = AuditEvent::from_json(&value).map_err(|_| denied())?;
        let stem = path.file_stem().map(Path::new).ok_or_else(denied)?;
        let context = match stem.extension().and_then(|s| s.to_str()) {
            Some(action @ ("attachmentPreview" | "attachmentShare")) => {
                let expected = format!("{}-{}", event.time as u64, event.id.to_ascii_lowercase());
                if event.actor != "human"
                    || event.operation != "read"
                    || event.item_id.is_none()
                    || stem.file_stem().and_then(|s| s.to_str()) != Some(&expected)
                {
                    return Err(denied());
                }
                ReceiptContext::Attachment {
                    sharing: action == "attachmentShare",
                }
            }
            Some(action) if action.starts_with("attachment") => return Err(denied()),
            _ => ReceiptContext::Ordinary,
        };
        Ok(Self {
            event,
            #[cfg(not(windows))]
            value,
            context,
        })
    }

    #[cfg(any(windows, target_vendor = "apple"))]
    pub(crate) fn into_row(self) -> io::Result<chain_audit::Row> {
        Ok(chain_audit::Row {
            details: self.context.details(&self.event)?,
            event: self.event,
        })
    }
}

#[cfg(any(windows, target_vendor = "apple"))]
impl ReceiptContext<'_> {
    fn details(self, event: &AuditEvent) -> io::Result<chain_audit::Details> {
        use chain_audit::Action;
        let mut details = chain_audit::Details::for_event(event);
        match self {
            #[cfg(windows)]
            Self::Edit(change) => details.action = Action::Edit(change),
            #[cfg(windows)]
            Self::OwnerField(None) => {
                details.action = Action::LiveCode;
                details.fields.push("code".into());
            }
            #[cfg(windows)]
            Self::OwnerField(Some(field)) => {
                if chain_engine::cli::field_name(field) {
                    details.fields.push(field.into());
                }
            }
            Self::Attachment { sharing } => {
                details.action = if sharing {
                    Action::ShareAttachment
                } else {
                    Action::PreviewAttachment
                };
                // Native binary names can contain private information.
                details.fields.push("attachment".into());
            }
            Self::Agent(Some((grant, field))) => {
                details.fields.push(field.into());
                details.grant = Some(Uuid::parse_str(&grant.id).map_err(|_| denied())?);
                details.approval = Some(match grant.approval {
                    Approval::OnUse => chain_audit::Approval::OnUse,
                    Approval::Automatic => chain_audit::Approval::Automatic,
                });
            }
            Self::Ordinary | Self::Agent(None) => {}
        }
        Ok(details)
    }
}

pub struct OwnerField {
    pub value: zeroize::Zeroizing<String>,
    pub expires_at: Option<f64>,
}

#[cfg(all(test, target_vendor = "apple"))]
#[test]
fn native_attachment_receipts_distinguish_sharing_without_filenames() {
    let event = AuditEvent {
        id: Uuid::new_v4().to_string(),
        time: 1.0,
        actor: "human".into(),
        operation: "read".into(),
        item_id: Some(Uuid::new_v4().to_string()),
        outcome: "succeeded".into(),
        request_id: Uuid::new_v4().to_string(),
    };
    for (sharing, expected) in [
        (false, chain_audit::Action::PreviewAttachment),
        (true, chain_audit::Action::ShareAttachment),
    ] {
        let details = ReceiptContext::Attachment { sharing }
            .details(&event)
            .unwrap();
        assert_eq!(details.action, expected);
        assert_eq!(details.fields, ["attachment"]);
        assert!(details.grant.is_none() && details.approval.is_none());
    }
}

pub struct HistorySpace {
    /// None when access events go to the native encrypted store.
    pub access_remaining: Option<usize>,
    pub edits_remaining: Option<usize>,
    /// Percentage of the encrypted database page limit in use.
    pub capacity_percent: Option<u8>,
}

impl Access {
    pub(crate) fn open(catalog: PathBuf, vault: Uuid, session: &Session) -> io::Result<Self> {
        let access = Self::prepare(catalog, vault, session)?;
        // Verify the actual registration before opening history. Other windows
        // may change the selected vault without invalidating this editor.
        access.check(session)?;
        #[cfg(windows)]
        let access = Self {
            history: Some(access.open_history()?),
            ..access
        };
        #[cfg(target_vendor = "apple")]
        let access = Self {
            history: crate::document_audit::open(
                &access.catalog,
                crate::document_audit::identity(&access.vault_path, access.root, vault)?,
            )?,
            ..access
        };
        Ok(access)
    }
    #[cfg(windows)]
    fn open_history(&self) -> io::Result<crate::activity::History> {
        crate::activity::History::keepass(
            &self.catalog,
            &self.directory,
            self.vault,
            &self.vault_path,
            self.root,
        )
    }
    #[cfg(windows)]
    fn windows_history(&self) -> io::Result<&crate::activity::History> {
        self.history
            .as_ref()
            .ok_or_else(crate::activity::unavailable)
    }
    pub(crate) fn encrypted_history(&self) -> bool {
        #[cfg(target_vendor = "apple")]
        {
            self.history.is_some()
        }
        #[cfg(windows)]
        {
            true
        }
        #[cfg(not(any(windows, target_vendor = "apple")))]
        {
            false
        }
    }
    fn prepare(catalog: PathBuf, vault: Uuid, session: &Session) -> io::Result<Self> {
        let directory = catalog
            .with_file_name("permissions")
            .join(vault.to_string());
        let parent = directory.parent().ok_or_else(denied)?;
        files::private_dir(parent)?;
        files::sync_parent(parent)?;
        files::private_dir(&directory)?;
        files::sync_parent(&directory)?;
        Ok(Self {
            #[cfg(any(windows, target_vendor = "apple"))]
            history: None,
            directory,
            catalog,
            vault,
            root: session.root_id(),
            vault_path: session.path().into(),
            session_path: session.path().into(),
            image: session.fingerprint(),
        })
    }

    fn catalog_binding(&self) -> io::Result<()> {
        self.current_catalog().map(drop)
    }

    fn current_catalog(&self) -> io::Result<crate::catalog::Catalog> {
        #[cfg(windows)]
        files::windows::private(&self.catalog)?;
        let bytes = files::read(&self.catalog, 1024 * 1024)?;
        let current: crate::catalog::Catalog = serde_json::from_slice(&bytes)?;
        current.validate()?;
        if !current.entries.iter().any(|e| e.id==self.vault && matches!(&e.location,crate::catalog::Location::Kdbx{path,..} if path==&self.vault_path)) {return Err(denied());}
        Ok(current)
    }
    fn check(&self, session: &Session) -> io::Result<()> {
        if session.root_id() != self.root
            || session.path() != self.session_path
            || session.fingerprint() != self.image
        {
            return Err(denied());
        }
        self.catalog_binding()?;
        if self.vault_path != self.session_path {
            session.verify_source(&self.vault_path)?;
        }
        session.unchanged()
    }

    fn policy(&self) -> io::Result<Option<Policy>> {
        let bytes = match files::read(&self.directory.join("grants.json"), 16 * 1024 * 1024) {
            Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(None),
            result => result?,
        };
        #[cfg(windows)]
        files::windows::private(&self.directory.join("grants.json"))?;
        let policy: Policy = serde_json::from_slice(&bytes)?;
        #[cfg(windows)]
        let supported = match (policy.version, policy.agents) {
            (1, None) => true,
            (2, Some(s)) => s.vault == self.vault && !s.revision.is_nil(),
            _ => false,
        };
        #[cfg(not(windows))]
        let supported = policy.version == 1;
        if !supported || policy.root != self.root || policy.grants.len() > 10_000 {
            return Err(invalid(
                "Vault identity or local permissions changed. Access denied",
            ));
        }
        Ok(Some(policy))
    }

    fn read(&self) -> io::Result<Vec<Grant>> {
        let Some(policy) = self.policy()? else {
            return Ok(vec![]);
        };
        self.grants(policy)
    }

    fn grants(&self, policy: Policy) -> io::Result<Vec<Grant>> {
        if policy.image != self.image {
            return Ok(Vec::new());
        }
        let mut ids = HashSet::new();
        policy
            .grants
            .into_iter()
            .map(|row| {
                let grant = Grant::decode(&serde_json::to_vec(&row)?).map_err(|_| denied())?;
                if !ids.insert(grant.id.clone()) {
                    return Err(denied());
                }
                Ok(grant)
            })
            .collect()
    }

    fn save(&self, grants: &[Grant], image: &str) -> io::Result<()> {
        #[cfg(windows)]
        let agents = self
            .policy()?
            .and_then(|policy| policy.agents)
            .unwrap_or_else(|| windows_policy::Switch::new(self.vault, false));
        self.save_policy(
            grants,
            image,
            #[cfg(windows)]
            agents,
        )
    }

    fn save_policy(
        &self,
        grants: &[Grant],
        image: &str,
        #[cfg(windows)] agents: windows_policy::Switch,
    ) -> io::Result<()> {
        #[cfg(windows)]
        let header = format!(
            r#""version":2,"agents":{}"#,
            serde_json::to_string(&agents)?
        );
        #[cfg(not(windows))]
        let header = r#""version":1"#;
        let encoded: Vec<_> = grants.iter().map(Grant::encode).collect();
        let bytes = format!(
            r#"{{{header},"root":"{}","image":"{image}","grants":[{}]}}"#,
            self.root,
            encoded.join(",")
        );
        if grants.len() > 10_000 || bytes.len() > 16 * 1024 * 1024 {
            return Err(invalid("Device grant limit reached. Revoke unused grants"));
        }
        let path = self.directory.join("grants.json");
        files::stage(&path, bytes.as_bytes())?
            .persist(&path)
            .map_err(|e| e.error)?;
        files::sync_parent(&path)
    }

    /// Carry forward only the local grants that survived this authenticated edit.
    /// File and policy writes share the permission lock. A crash between them
    /// leaves the old policy bound to the old ciphertext and access fails closed.
    pub(crate) fn persist_edit(
        &self,
        session: &mut Session,
        new_key: Option<crate::kdbx::DatabaseKey>,
    ) -> io::Result<()> {
        let _guard = files::lock(&self.directory.join("access.lock"))?;
        self.check(session)?;
        let grants = self.surviving_grants(session)?;
        let image = session.save_with_backup(new_key, |bytes| {
            #[cfg(target_os = "macos")]
            if let Some(crate::document_audit::Backend::Terminal(client)) = self.history.as_deref()
            {
                return client.lock().map_err(|_| denied())?.preserve(bytes);
            }
            self.local_backups()?.preserve(bytes)
        })?;
        if !grants.is_empty() {
            self.save(&grants, &image).map_err(|_| {
                io::Error::other(
                    "Vault saved locally. Review device permissions before sharing again.",
                )
            })?;
        }
        Ok(())
    }

    fn local_backups(&self) -> io::Result<crate::backups::Backups> {
        let id = crate::backups::identity(&self.vault_path, self.root)?;
        Ok(crate::backups::Backups::new(
            self.catalog.parent().ok_or_else(denied)?,
            id,
        ))
    }

    pub fn versions(&self, session: &Session) -> io::Result<Vec<PathBuf>> {
        self.check(session)?;
        #[cfg(target_os = "macos")]
        if let Some(crate::document_audit::Backend::Terminal(client)) = self.history.as_deref() {
            return client.lock().map_err(|_| denied())?.versions();
        }
        self.local_backups()?.versions()
    }

    /// Checkpoint only this authenticated image, without changing the vault,
    /// catalog or grants. Serialize with edits and other desktop instances.
    #[cfg(windows)]
    pub fn local_snapshot(&self, session: &Session, current: impl Fn() -> bool) -> io::Result<bool> {
        let _guard = files::lock(&self.directory.join("access.lock"))?;
        self.owner_read(session, "backup", None, || {
            if !current() {
                return Err(denied());
            }
            let bytes = session.backup_image()?;
            self.local_backups()?.snapshot(bytes, || {
                self.check(session)?;
                current().then_some(()).ok_or_else(denied)
            })
        })
    }

    fn surviving_grants(&self, session: &Session) -> io::Result<Vec<Grant>> {
        let mut grants = self.read()?;
        let count = grants.len();
        if !session.invalidate_grants.is_empty() {
            grants.retain(|grant| {
                !session
                    .invalidate_grants
                    .iter()
                    .any(|id| grant.covers_item(&id.to_string()))
            });
        }
        // Clear stale policies even if an older backup later returns to this path.
        if grants.len() != count
            || (count == 0 && self.directory.join("grants.json").try_exists()?)
        {
            self.save(&grants, &self.image)?;
        }
        Ok(grants)
    }

    pub fn list(&self, session: &Session) -> io::Result<Vec<Grant>> {
        self.check(session)?;
        self.read()
    }

    pub(crate) fn replace_item(
        &self,
        session: &Session,
        id: Uuid,
        revision: &str,
        expected: &[Grant],
        desired: &[Grant],
    ) -> io::Result<()> {
        let _guard = files::lock(&self.directory.join("access.lock"))?;
        self.check(session)?;
        let item = session.record(id)?;
        if item.summary.revision_token() != revision {
            return Err(denied());
        }
        let mut policy = self.read()?;
        authz::abi::validate_item_replacement(
            &id.to_string().to_uppercase(),
            &policy,
            expected,
            desired,
        )
        .map_err(|_| denied())?;
        let time = now()?;
        let fields: Vec<_> = item
            .fields
            .0
            .iter()
            .map(|(k, _)| (k.clone(), item.field_type(k)))
            .collect();
        for grant in desired {
            if grant.audience != Audience::Exact
                || grant.lifetime != Lifetime::Temporary
                || grant.fields.len() != 1
                || !grant.valid_at(time)
                || !authz::preview_allows(
                    &grant.fields,
                    item.summary.category,
                    record::require_user_record(&item).is_err(),
                    &fields,
                )
            {
                return Err(denied());
            }
        }
        policy.retain(|g| !g.covers_item(&id.to_string()));
        policy.extend_from_slice(desired);
        self.change(
            session,
            if desired.is_empty() {
                "revoke"
            } else {
                "grant"
            },
            Some(id),
            &policy,
        )
    }

    /// The reviewed record, field and complete policy are checked under the same
    /// device lock used by revocation. Never persist the field or the factors.
    pub fn issue(
        &self,
        session: &Session,
        item: &Item,
        agent: &str,
        field: &str,
        minutes: u16,
        approval: Approval,
    ) -> io::Result<Grant> {
        let _guard = files::lock(&self.directory.join("access.lock"))?;
        let (id, mut grants) =
            self.prepare_grants(session, item, &[agent], field, minutes, approval)?;
        let grant = grants.pop().ok_or_else(denied)?;
        let mut policy = self.read()?;
        policy.push(grant.clone());
        self.change(session, "grant", Some(id), &policy)?;
        Ok(grant)
    }

    /// Add a reviewed set of exact grants in one policy write. An overlapping
    /// automatic grant would defeat a new request for per-read approval.
    pub fn issue_named(
        &self,
        session: &Session,
        item: &Item,
        agents: &[&str],
        field: &str,
        minutes: u16,
        approval: Approval,
    ) -> io::Result<Vec<Grant>> {
        let _guard = files::lock(&self.directory.join("access.lock"))?;
        let (id, grants) = self.prepare_grants(session, item, agents, field, minutes, approval)?;
        let mut policy = self.read()?;
        let time = now()?;
        for agent in agents {
            if authz::select_read_grant(&policy, agent, time, &item.summary.id, field)
                .map_err(|_| denied())?
                .is_some()
            {
                return Err(io::Error::new(
                    io::ErrorKind::AlreadyExists,
                    "Review the existing field permission before granting access",
                ));
            }
        }
        policy.extend_from_slice(&grants);
        self.change(session, "grant", Some(id), &policy)?;
        Ok(grants)
    }

    fn prepare_grants(
        &self,
        session: &Session,
        item: &Item,
        agents: &[&str],
        field: &str,
        minutes: u16,
        approval: Approval,
    ) -> io::Result<(Uuid, Vec<Grant>)> {
        self.check(session)?;
        if !(1..=32).contains(&agents.len())
            || agents.iter().collect::<HashSet<_>>().len() != agents.len()
        {
            return Err(invalid("Choose 1 to 32 distinct agent names"));
        }
        if !(1..=1440).contains(&minutes) {
            return Err(invalid("Choose a duration between 1 and 1440 minutes"));
        }
        let id = Uuid::parse_str(&item.summary.id).map_err(|_| denied())?;
        let actual = session.record(id)?;
        if actual.summary != item.summary {
            return Err(denied());
        }
        let fields = vec![field.to_string()];
        if !authz::preview_allows(
            &fields,
            actual.summary.category,
            record::require_user_record(&actual).is_err(),
            &actual
                .fields
                .0
                .iter()
                .map(|(k, _)| (k.clone(), actual.field_type(k)))
                .collect::<Vec<_>>(),
        ) {
            return Err(invalid(
                "This field or record type cannot be granted to an agent",
            ));
        }
        let time = now()?;
        let mut grants = Vec::with_capacity(agents.len());
        for &agent in agents {
            let grant = Grant::new(
                &Uuid::new_v4().to_string(),
                Some(agent),
                Audience::Exact,
                Lifetime::Temporary,
                approval,
                vec![id.to_string()],
                fields.clone(),
                Some(time + f64::from(minutes) * 60.),
                time,
            )
            .map_err(|_| invalid("Invalid agent or grant"))?;
            grants.push(grant);
        }
        Ok((id, grants))
    }

    pub fn revoke(&self, session: &Session, reviewed: &Grant) -> io::Result<()> {
        let _guard = files::lock(&self.directory.join("access.lock"))?;
        self.check(session)?;
        let mut grants = self.read()?;
        let index = grants
            .iter()
            .position(|g| g == reviewed)
            .ok_or_else(|| invalid("Permissions changed. Review the grant again"))?;
        let id =
            Uuid::parse_str(reviewed.item_ids.first().ok_or_else(denied)?).map_err(|_| denied())?;
        grants.remove(index);
        self.change(session, "revoke", Some(id), &grants)
    }

    pub fn revoke_agent(
        &self,
        session: &Session,
        agent: &str,
        reviewed_revision: &str,
    ) -> io::Result<usize> {
        if !chain_engine::policy::valid_agent(agent.as_bytes()) {
            return Err(invalid("Invalid agent name"));
        }
        let _guard = files::lock(&self.directory.join("access.lock"))?;
        self.check(session)?;
        let mut grants = self.read()?;
        let plan = authz::revocation_plan(agent, &grants).map_err(|_| denied())?;
        if plan.revision != reviewed_revision {
            return Err(invalid("Permissions changed. Review the grants again"));
        }
        let count = grants.len();
        grants.retain(|g| g.audience != Audience::Exact || !g.includes(agent));
        let removed = count - grants.len();
        if removed != 0 {
            self.change(session, "revoke", None, &grants)?;
        }
        Ok(removed)
    }

    fn change(
        &self,
        session: &Session,
        operation: &str,
        id: Option<Uuid>,
        policy: &[Grant],
    ) -> io::Result<()> {
        let request = Uuid::new_v4();
        self.receipt("human", operation, id, "started", request)?;
        self.check(session)?;
        self.save(policy, &self.image)?;
        self.receipt("human", operation, id, "succeeded", request)
            .map_err(|_| io::Error::other("Permission changed, but the completion receipt failed. Reload permissions before retrying"))
    }

    // Like the agent route, finish the receipt and recheck the selected image before
    // releasing a result. A later denial supersedes the provisional success.
    pub(crate) fn owner_read<T>(
        &self,
        session: &Session,
        operation: &str,
        item: Option<Uuid>,
        read: impl FnOnce() -> io::Result<T>,
    ) -> io::Result<T> {
        self.owner_read_with_context(session, operation, item, ReceiptContext::Ordinary, read)
    }

    pub(crate) fn owner_read_with_context<T>(
        &self,
        session: &Session,
        operation: &str,
        item: Option<Uuid>,
        context: ReceiptContext<'_>,
        read: impl FnOnce() -> io::Result<T>,
    ) -> io::Result<T> {
        self.audited_read(|| self.check(session), operation, item, context, read)
    }

    pub(crate) fn check_code_image(&self) -> io::Result<()> {
        self.catalog_binding()?;
        let bytes = files::read(&self.vault_path, crate::kdbx::MAX_FILE)?;
        if files::digest(&bytes) != self.image {
            return Err(denied());
        }
        Ok(())
    }

    // The codes-only handle has no working copy or database key. Check the
    // registered provider image itself on both sides of the receipt.
    pub(crate) fn owner_code<T>(
        &self,
        id: Uuid,
        read: impl FnOnce(f64) -> io::Result<T>,
    ) -> io::Result<T> {
        self.audited_read(
            || self.check_code_image(),
            "read",
            Some(id),
            ReceiptContext::Ordinary,
            || read(now()?),
        )
    }

    fn audited_read<T>(
        &self,
        check: impl Fn() -> io::Result<()>,
        operation: &str,
        item: Option<Uuid>,
        context: ReceiptContext<'_>,
        read: impl FnOnce() -> io::Result<T>,
    ) -> io::Result<T> {
        check()?;
        let request = Uuid::new_v4();
        let receipt = |outcome| {
            self.receipt_with_context("human", operation, item, outcome, request, context)
        };
        receipt("started")?;
        let value = match read() {
            Ok(value) => value,
            Err(error) => {
                receipt("failed")?;
                return Err(error);
            }
        };
        receipt("succeeded")?;
        if let Err(error) = check() {
            receipt("denied")?;
            return Err(error);
        }
        Ok(value)
    }

    pub fn merge_copy(
        &self,
        session: &Session,
        base: &Session,
        other: &Session,
        destination: &std::path::Path,
    ) -> io::Result<String> {
        self.owner_read(session, "backup", None, || {
            session.merge_copy(base, other, destination)
        })
    }
    pub fn backup(&self, session: &Session, destination: &std::path::Path) -> io::Result<()> {
        self.owner_read(session, "backup", None, || {
            session.restore_copy(destination)
        })
    }

    pub fn owner_metadata<T>(
        &self,
        session: &Session,
        item: Option<Uuid>,
        read: impl FnOnce() -> io::Result<T>,
    ) -> io::Result<T> {
        self.owner_read(session, "list", item, read)
    }

    #[cfg(windows)]
    pub fn use_passkey<T>(
        &self,
        session: &Session,
        id: Uuid,
        revision: &str,
        sign: impl FnOnce(&record::Item) -> io::Result<T>,
    ) -> io::Result<T> {
        self.owner_read(session, "read", Some(id), || {
            let item = session.record(id)?;
            if item.summary.category != chain_engine::policy::Category::Passkey
                || item.summary.revision_token() != revision
                || record::require_user_record(&item).is_err()
            {
                return Err(invalid("Review the passkey again"));
            }
            sign(&item)
        })
    }

    #[cfg(windows)]
    pub fn transfer_password(
        &self,
        session: &Session,
        id: Uuid,
    ) -> io::Result<(String, record::Interchange)> {
        self.owner_read(session, "read", Some(id), || {
            Ok((session.password_revision(id)?, session.export_password(id)?))
        })
    }

    /// Only the interactive owner can opt into a subsequent range lookup.
    /// Complete the local read receipts before releasing findings or a plan.
    pub fn password_health(
        &self,
        session: &Session,
        breaches: bool,
    ) -> io::Result<(record::health::Report, Option<record::health::RangePlan>)> {
        self.owner_read(session, "read", None, || {
            let mut rows = Vec::new();
            for (id, _) in session.entries() {
                let Ok(item) = session.record(id) else {
                    continue;
                };
                if item.summary.category != chain_engine::policy::Category::Login
                    || record::require_user_record(&item).is_err()
                {
                    continue;
                }
                let key = if item.field("password").is_some() {
                    "password"
                } else {
                    "value"
                };
                if item.field_type(key) != chain_engine::policy::FieldType::Password {
                    continue;
                }
                if let Some(value) = item.field(key) {
                    if rows.len() >= 10_000 {
                        return Err(invalid("Too many logins to check in one scan"));
                    }
                    rows.push((id.to_string(), zeroize::Zeroizing::new(value.to_owned())));
                }
            }
            let passwords = || rows.iter().map(|(id, value)| (id.as_str(), value.as_str()));
            let report = record::health::inspect(passwords())
                .map_err(|_| invalid("Could not check passwords in this vault"))?;
            let plan = breaches
                .then(|| record::health::range_plan(passwords()))
                .transpose()
                .map_err(|_| invalid("Breach lookup exceeds the scan limit"))?;
            Ok((report, plan))
        })
    }

    /// Release the reviewed record only to an authenticated owner editor.
    pub fn editable_record(
        &self,
        session: &Session,
        id: Uuid,
        revision: &str,
    ) -> io::Result<record::Item> {
        self.owner_read(session, "read", Some(id), || {
            let item = session.record(id)?;
            record::require_user_record(&item).map_err(|_| invalid("Choose an active record"))?;
            if item.summary.category == chain_engine::policy::Category::Passkey {
                return Err(invalid("Use the passkey provider"));
            }
            if item.summary.revision_token() != revision {
                return Err(invalid("Record changed since review"));
            }
            Ok(item)
        })
    }

    /// A missing field selects the current code of an authenticator record.
    pub fn reveal_field(
        &self,
        session: &Session,
        id: Uuid,
        revision: &str,
        field: Option<&str>,
    ) -> io::Result<zeroize::Zeroizing<String>> {
        self.owner_field(session, id, revision, field)
            .map(|field| field.value)
    }

    pub fn owner_field(
        &self,
        session: &Session,
        id: Uuid,
        revision: &str,
        field: Option<&str>,
    ) -> io::Result<OwnerField> {
        #[cfg(windows)]
        let context = ReceiptContext::OwnerField(field);
        #[cfg(not(windows))]
        let context = ReceiptContext::Ordinary;
        self.owner_read_with_context(session, "read", Some(id), context, || {
            let item = session.record(id)?;
            if item.summary.revision_token() != revision {
                return Err(invalid("Record changed. List it again"));
            }
            record::require_user_record(&item).map_err(|_| invalid("Choose an active record"))?;
            use chain_engine::policy::Category;
            if item.summary.category == Category::Passkey {
                return Err(invalid("Use the passkey provider"));
            }
            if item.summary.category == Category::RecoveryCode {
                return Err(invalid("Use Consume recovery code"));
            }
            let name = field
                .or_else(|| crate::kdbx::code_field(&item))
                .ok_or_else(|| invalid("Choose an authenticator record"))?;
            let field =
                record::presentation::copyable(&item, name, now()?).map_err(
                    |error| match error {
                        record::Code::NotFound => {
                            invalid("No such field. Inspect the record for its field names.")
                        }
                        record::Code::Unsupported => invalid("Choose a text field"),
                        _ => invalid("The field could not be revealed"),
                    },
                )?;
            Ok(OwnerField {
                value: zeroize::Zeroizing::new(
                    field
                        .value
                        .ok_or_else(|| invalid("The field is concealed"))?,
                ),
                expires_at: field.expires_at,
            })
        })
    }

    /// Aggregate storage diagnostic only, available even if a new audit read
    /// cannot be recorded. Never return event metadata through this path.
    pub fn history_space(&self, session: &Session) -> io::Result<HistorySpace> {
        self.check(session)?;
        let portable = !self.encrypted_history();
        Ok(HistorySpace {
            #[cfg(target_vendor = "apple")]
            capacity_percent: self
                .history
                .as_ref()
                .map(|db| db.capacity_percent())
                .transpose()?,
            #[cfg(windows)]
            capacity_percent: Some(self.windows_history()?.capacity_percent()?),
            #[cfg(not(any(windows, target_vendor = "apple")))]
            capacity_percent: None,
            access_remaining: portable
                .then(|| files::receipt_space(&self.directory.join("audit")))
                .transpose()?,
            edits_remaining: portable
                .then(|| files::receipt_space(&self.catalog.with_file_name("edit-audit")))
                .transpose()?,
        })
    }

    #[cfg(windows)]
    pub fn activity(&self, session: &Session) -> io::Result<crate::activity::Snapshot> {
        self.query_activity(
            session,
            &authz::AuditQuery {
                limit: 10_000,
                ..Default::default()
            },
        )
    }

    #[cfg(windows)]
    pub fn activity_page(
        &self,
        session: &Session,
        before: Option<crate::activity::Cursor>,
    ) -> io::Result<crate::activity::Snapshot> {
        self.owner_read(session, "audit", None, || {
            self.windows_history()?.snapshot(
                &authz::AuditQuery {
                    limit: 100,
                    ..Default::default()
                },
                before,
            )
        })
    }

    #[cfg(windows)]
    pub fn query_activity(
        &self,
        session: &Session,
        query: &authz::AuditQuery,
    ) -> io::Result<crate::activity::Snapshot> {
        self.owner_read(session, "audit", None, || {
            self.windows_history()?.snapshot(query, None)
        })
    }

    pub fn recent_activity(&self, session: &Session) -> io::Result<Vec<AuditEvent>> {
        self.owner_read(session, "audit", None, || {
            Ok(self
                .events(None)?
                .into_iter()
                .map(|(event, _)| event)
                .collect())
        })
    }

    pub fn export_key(
        &self,
        session: &Session,
        id: Uuid,
        revision: &str,
        destination: &std::path::Path,
    ) -> io::Result<()> {
        let bytes = self.reviewed_key(session, id, revision)?;
        session.write_attachment(destination, &bytes)
    }

    /// A single reviewed attachment for an owner export or local GnuPG import.
    pub fn reviewed_key(
        &self,
        session: &Session,
        id: Uuid,
        revision: &str,
    ) -> io::Result<zeroize::Zeroizing<Vec<u8>>> {
        use record::presentation::{note_kind, NoteKind};
        self.owner_read_with_context(
            session,
            "read",
            Some(id),
            ReceiptContext::Attachment { sharing: true },
            || {
                let item = session.record(id)?;
                record::require_user_record(&item).map_err(|_| denied())?;
                if item.summary.revision_token() != revision || note_kind(&item) != NoteKind::KeyFile
                {
                    return Err(invalid("Review the current key backup again"));
                }
                let (name, bytes) = if let Some(name) = record::presentation::native_file(&item) {
                    (name.to_owned(), session.attachment_bytes(id, revision, name)?)
                } else {
                    let raw = item.field("attachment").ok_or_else(denied)?;
                    let (name, bytes) = record::validate::attachment(raw).map_err(|_| denied())?;
                    (name, zeroize::Zeroizing::new(bytes))
                };
                // A native editor can add a binary outside Chain's field bindings.
                let attachments = session.attachments(id)?;
                if bytes.is_empty()
                    || name.eq_ignore_ascii_case("chain-profile-1.part")
                    || !matches!(attachments.as_slice(), [(file, size)] if file == &name && *size == bytes.len())
                    || item
                        .metadata
                        .get("chain")
                        .and_then(|m| m.as_object())
                        .and_then(|m| m.get("keyFilesV1"))
                        .is_some()
                    || item.field_types.0.iter().any(|(field, kind)| {
                        field != "attachment" && *kind == chain_engine::policy::FieldType::Attachment
                    })
                    || ["chainPublicKey", "chainPart2", "chainPart3", "chainPart4"]
                        .iter()
                        .any(|field| item.field(field).is_some())
                {
                    return Err(invalid("Use the original app to export a multipart backup"));
                }
                Ok(bytes)
            },
        )
    }

    /// Owner terminal JSON disclosure. Files added by another editor above
    /// the import bound still use direct, reviewed export to a private file.
    pub fn read_attachment(
        &self,
        session: &Session,
        id: Uuid,
        revision: &str,
        field: &str,
    ) -> io::Result<serde_json::Value> {
        use base64::{engine::general_purpose::STANDARD, Engine};
        self.owner_read_with_context(
            session, "read", Some(id), ReceiptContext::Attachment { sharing: true }, || {
                let item = session.record(id)?;
                record::require_user_record(&item).map_err(|_| denied())?;
                if item.summary.revision_token() != revision {
                    return Err(invalid("Review the current file again"));
                }
                if let ("attachment", Some(name)) = (field, record::presentation::native_file(&item)) {
                    let bytes = session.attachment_bytes(id, revision, name)?;
                    if bytes.len() as u64 > crate::kdbx::MAX_ATTACHMENT {
                        return Err(invalid("Use attachment export for files above 16 MiB"));
                    }
                    return Ok(serde_json::json!({"name": name, "data": STANDARD.encode(bytes.as_slice())}));
                }
                if item.field_type(field) != chain_engine::policy::FieldType::Attachment {
                    return Err(invalid("Choose an attachment field"));
                }
                let raw = item.field(field).ok_or_else(denied)?;
                let (name, data) = record::validate::attachment(raw).map_err(|_| denied())?;
                Ok(serde_json::json!({"name":name, "data": STANDARD.encode(data)}))
            },
        )
    }

    /// Owner review of an existing recovery list, including ordinary KeePass
    /// binaries with no Chain field binding. Never stage the codes on disk.
    #[cfg(windows)]
    pub fn preview_login_attachment(
        &self,
        session: &Session,
        id: Uuid,
        revision: &str,
        name: &str,
    ) -> io::Result<zeroize::Zeroizing<Vec<u8>>> {
        self.owner_read_with_context(
            session,
            "read",
            Some(id),
            ReceiptContext::Attachment { sharing: false },
            || {
                if session.record(id)?.summary.category != chain_engine::policy::Category::Login
                    || !session
                        .attachments(id)?
                        .iter()
                        .any(|(file, size)| file == name && (1..=8192).contains(size))
                {
                    return Err(denied());
                }
                session.attachment_bytes(id, revision, name)
            },
        )
    }

    pub fn export_attachment(
        &self,
        session: &Session,
        id: Uuid,
        revision: &str,
        name: &str,
        destination: &std::path::Path,
    ) -> io::Result<()> {
        let bytes = self.owner_read_with_context(
            session,
            "read",
            Some(id),
            ReceiptContext::Attachment { sharing: true },
            || session.attachment_bytes(id, revision, name),
        )?;
        session.write_attachment(destination, &bytes)
    }

    /// A Wi-Fi QR discloses the network password, just like an owner field read.
    pub fn wifi_qr(
        &self,
        session: &Session,
        id: Uuid,
        revision: &str,
    ) -> io::Result<zeroize::Zeroizing<String>> {
        self.owner_read(session, "read", Some(id), || {
            let item = session.record(id)?;
            if item.summary.revision_token() != revision {
                return Err(invalid("Record changed. Review it again"));
            }
            record::validate::wifi_payload(&item)
                .map(zeroize::Zeroizing::new)
                .map_err(|_| invalid("Choose a valid Wi-Fi record"))
        })
    }

    pub(crate) fn receipt(
        &self,
        actor: &str,
        operation: &str,
        item: Option<Uuid>,
        outcome: &str,
        request: Uuid,
    ) -> io::Result<()> {
        self.receipt_with_context(
            actor,
            operation,
            item,
            outcome,
            request,
            ReceiptContext::Ordinary,
        )
    }

    pub(crate) fn receipt_with_context(
        &self,
        actor: &str,
        operation: &str,
        item: Option<Uuid>,
        outcome: &str,
        request: Uuid,
        context: ReceiptContext<'_>,
    ) -> io::Result<()> {
        let event = AuditEvent {
            id: Uuid::new_v4().to_string(),
            #[cfg(windows)]
            time: UNIX_EPOCH
                .elapsed()
                .map_err(io::Error::other)?
                .as_secs_f64(),
            #[cfg(not(windows))]
            time: now()?,
            actor: actor.into(),
            operation: operation.into(),
            item_id: item.map(|i| i.to_string()),
            outcome: outcome.into(),
            request_id: request.to_string(),
        };
        #[cfg(target_vendor = "apple")]
        if let Some(history) = &self.history {
            let details = context.details(&event)?;
            return history.append(&event, &details);
        }
        #[cfg(windows)]
        {
            self.windows_history()?
                .append(&event, &context.details(&event)?)
        }
        #[cfg(not(windows))]
        PortableReceipt::write(&self.directory.join("audit"), &event, context)
    }
}

/// Material held during an explicitly opened sharing window. It contains only
/// granted fields and their summaries. The database key and Session stay out of it.
pub struct Share {
    #[cfg(windows)]
    policy: AgentAccess,
    #[cfg(target_os = "macos")]
    policy: MacAgentPolicy,
    access: Access,
    agent: String,
    fingerprint: String,
    opened: std::time::Instant,
    wall: f64,
    latest: std::cell::Cell<f64>,
    grants: Vec<Grant>,
    rows: std::collections::BTreeMap<String, SharedRow>,
    limiter: authz::ApprovalLimiter,
}

// Apple edits an encrypted working file and coordinates installation separately.
// Never treat that temporary path as the vault to which local grants belong.
pub(crate) struct DocumentBinding {
    #[cfg(target_vendor = "apple")]
    history: Option<crate::document_audit::History>,
    catalog: PathBuf,
    vault: Uuid,
    source: PathBuf,
    root: Uuid,
}

impl DocumentBinding {
    #[cfg(target_vendor = "apple")]
    pub(crate) fn activity_page(
        &self,
        session: &Session,
        before: Option<chain_audit::Cursor>,
        portable: Option<(f64, &str)>,
    ) -> io::Result<Vec<u8>> {
        let access = self.access(session)?;
        access.owner_read(session, "audit", None, || {
            // An unenrolled local document uses the existing receipt directory.
            // Never fall back to that directory after a database error.
            if self.history.is_none() {
                if before.is_some() {
                    return Err(denied());
                }
                let mut events = access.portable_events(None, portable, 101)?;
                let more = events.len() > 100;
                events.truncate(100);
                let next = events.last().filter(|_| more).map(
                    |r| serde_json::json!({"time": r.event.time, "sequence": 0, "portableID": r.event.id}),
                );
                let rows = events
                    .into_iter()
                    .map(PortableReceipt::into_row)
                    .collect::<io::Result<Vec<_>>>()?;
                return chain_audit::Page { rows, next: None }
                    .owner_json_with_cursor(next, None)
                    .map_err(|_| crate::document_audit::unavailable());
            }
            if portable.is_some() {
                return Err(denied());
            }
            let db = self
                .history
                .as_ref()
                .ok_or_else(crate::document_audit::unavailable)?
                .local()?;
            db.query(
                &authz::AuditQuery {
                    limit: 100,
                    ..Default::default()
                },
                before,
            )
            .and_then(|page| page.owner_json(&db))
            .map_err(|_| crate::document_audit::unavailable())
        })
    }

    #[cfg(target_vendor = "apple")]
    pub(crate) fn history_batch(
        &self,
        session: &Session,
        after: i64,
        end: i64,
    ) -> io::Result<Vec<u8>> {
        let access = self.access(session)?;
        access.check(session)?;
        let db = self
            .history
            .as_ref()
            .ok_or_else(crate::document_audit::unavailable)?
            .local()?;
        let (_, bytes) = db
            .export_batch(after, end)
            .map_err(|_| crate::document_audit::unavailable())?;
        access.check(session)?;
        Ok(bytes)
    }
    pub(crate) fn catalog_id(&self) -> Uuid {
        self.vault
    }
    pub(crate) fn backup_id(&self) -> io::Result<Uuid> {
        crate::backups::identity(&self.source, self.root)
    }

    pub(crate) fn register(
        directory: &std::path::Path,
        source: &std::path::Path,
        session: &Session,
        _history_failed: impl FnOnce(Uuid),
    ) -> io::Result<Self> {
        let source = source.canonicalize()?;
        session.verify_source(&source)?;
        let mut store = crate::catalog::Store::open(directory)?;
        use crate::catalog::Location;
        let existing = store
            .catalog
            .entries
            .iter()
            .find(|entry| matches!(&entry.location, Location::Kdbx {path, ..} if path == &source))
            .map(|entry| entry.id);
        let vault = match existing {
            Some(id) => id,
            None => {
                let selected = store.catalog.selected;
                let name = source
                    .file_stem()
                    .and_then(|s| s.to_str())
                    .ok_or_else(denied)?;
                let id = store.catalog.add(
                    name.into(),
                    Location::Kdbx {
                        path: source.clone(),
                        writable_digest: Some(session.fingerprint()),
                    },
                )?;
                store.catalog.selected = selected;
                store.save()?;
                id
            }
        };
        let catalog = directory.join("vault-catalog.json");
        #[cfg(target_vendor = "apple")]
        let history_id = crate::document_audit::identity(&source, session.root_id(), vault)?;
        Ok(Self {
            #[cfg(target_vendor = "apple")]
            history: crate::document_audit::open(&catalog, history_id)
                .inspect_err(|_| _history_failed(history_id))?,
            catalog,
            vault,
            source,
            root: session.root_id(),
        })
    }

    pub(crate) fn access(&self, session: &Session) -> io::Result<Access> {
        if session.root_id() != self.root {
            return Err(denied());
        }
        let mut access = Access::prepare(self.catalog.clone(), self.vault, session)?;
        #[cfg(target_vendor = "apple")]
        {
            access.history = self.history.clone();
        }
        access.vault_path = self.source.clone();
        access.catalog_binding()?;
        #[cfg(windows)]
        {
            access.history = Some(access.open_history()?);
        }
        Ok(access)
    }

    pub(crate) fn check_replacement(
        &self,
        session: &Session,
        source: &std::path::Path,
    ) -> io::Result<()> {
        if source.canonicalize()? != self.source || session.path() == self.source {
            return Err(denied());
        }
        self.access(session)?.check(session)
    }

    /// Polling hint only. Reading grants still requires the authenticated image.
    #[cfg(target_vendor = "apple")]
    pub(crate) fn grant_stamp(&self) -> io::Result<String> {
        use std::os::unix::fs::MetadataExt;
        let file = self
            .catalog
            .with_file_name("permissions")
            .join(self.vault.to_string())
            .join("grants.json");
        match std::fs::symlink_metadata(file) {
            Ok(meta) if meta.is_file() => Ok(format!(
                "{}:{}:{}:{}:{}",
                meta.dev(),
                meta.ino(),
                meta.len(),
                meta.ctime(),
                meta.ctime_nsec()
            )),
            Ok(_) => Err(denied()),
            Err(error) if error.kind() == io::ErrorKind::NotFound => Ok("absent".into()),
            Err(error) => Err(error),
        }
    }

    pub(crate) fn begin_edit(&self, session: &Session) -> io::Result<DocumentEdit> {
        let store = crate::catalog::Store::open(self.catalog.parent().ok_or_else(denied)?)?;
        let catalog_lock = store.lock_current()?;
        let access = self.access(session)?;
        let lock = files::lock(&access.directory.join("access.lock"))?;
        let request = Uuid::new_v4();
        access.receipt("human", "update", None, "started", request)?;
        let grants = if session.verify_source(&self.source).is_ok() {
            access.surviving_grants(session)?
        } else {
            Vec::new()
        };
        Ok(DocumentEdit {
            access,
            grants,
            request,
            store,
            _catalog_lock: catalog_lock,
            _lock: lock,
        })
    }
}

pub(crate) struct DocumentEdit {
    store: crate::catalog::Store,
    _catalog_lock: std::fs::File,
    access: Access,
    grants: Vec<Grant>,
    request: Uuid,
    _lock: std::fs::File,
}
impl DocumentEdit {
    pub(crate) fn finish(&mut self, session: &Session, merged: bool) -> io::Result<()> {
        self.access.catalog_binding()?;
        session.verify_source(&self.access.vault_path)?;
        if session.root_id() != self.access.root {
            return Err(denied());
        }
        let digest = session.fingerprint();
        if self.access.directory.join("grants.json").try_exists()? {
            self.access
                .save(if merged { &[] } else { &self.grants }, &digest)?;
        }
        self.store
            .confirm_document_save(self.access.vault, &self.access.vault_path, digest)?;
        self.access
            .receipt("human", "update", None, "succeeded", self.request)
    }
}
struct SharedRow {
    summary: record::Summary,
    fields: std::collections::HashMap<
        String,
        (chain_engine::policy::FieldType, zeroize::Zeroizing<String>),
    >,
}
pub struct Disclosure {
    pub response: zeroize::Zeroizing<String>,
    original: Vec<Grant>,
    request: Uuid,
    operation: &'static str,
    item: Option<Uuid>,
    field: Option<String>,
}
pub struct ReadApproval<'a> {
    pub agent: &'a str,
    pub label: &'a str,
    pub item: &'a str,
    pub revision: &'a str,
    pub grant: &'a str,
    pub field: &'a str,
}

impl Access {
    pub fn share(
        self,
        session: &Session,
        agent: &str,
        #[cfg(target_os = "macos")] device_policy: MacAgentPolicy,
    ) -> io::Result<Share> {
        #[cfg(target_os = "macos")]
        device_policy.require(self.vault)?;
        self.check(session)?;
        #[cfg(windows)]
        let device_policy = self.agent_access(session)?;
        #[cfg(windows)]
        device_policy.require(&self)?;
        let time = now()?;
        let policy = self.read()?;
        let grants: Vec<_> = authz::permitted(&policy, agent, time)
            .map_err(|_| denied())?
            .into_iter()
            .cloned()
            .collect();
        let mut rows = std::collections::BTreeMap::new();
        for grant in &grants {
            for id in &grant.item_ids {
                if !rows.contains_key(id) {
                    let Ok(item) = session.record(Uuid::parse_str(id).map_err(|_| denied())?)
                    else {
                        continue;
                    };
                    if record::require_user_record(&item).is_err()
                        || !item.summary.category.agent_readable()
                    {
                        continue;
                    }
                    let mut fields = std::collections::HashMap::new();
                    for (name, value) in &item.fields.0 {
                        let kind = item.field_type(name);
                        if kind.agent_readable()
                            && grants
                                .iter()
                                .any(|g| g.covers_item(id) && g.covers_field(name))
                        {
                            fields.insert(
                                record::text::canonical(name),
                                (kind, zeroize::Zeroizing::new(value.clone())),
                            );
                        }
                    }
                    rows.insert(
                        id.clone(),
                        SharedRow {
                            summary: item.summary,
                            fields,
                        },
                    );
                }
            }
        }
        self.check(session)?;
        #[cfg(windows)]
        device_policy.require(&self)?;
        Ok(Share {
            #[cfg(any(windows, target_os = "macos"))]
            policy: device_policy,
            access: self,
            agent: agent.into(),
            fingerprint: session.fingerprint(),
            opened: std::time::Instant::now(),
            wall: time,
            latest: std::cell::Cell::new(time),
            grants,
            rows,
            limiter: Default::default(),
        })
    }
    fn events(&self, actor: Option<&str>) -> io::Result<Vec<(AuditEvent, json::Json)>> {
        #[cfg(windows)]
        let history = Some(self.windows_history()?);
        #[cfg(target_vendor = "apple")]
        let history = self.history.as_ref();
        #[cfg(any(windows, target_vendor = "apple"))]
        if let Some(history) = history {
            return history
                .events(actor)?
                .into_iter()
                .map(|event| {
                    let value = json::parse(event.encode().as_bytes()).map_err(|_| denied())?;
                    Ok((event, value))
                })
                .collect();
        }
        #[cfg(windows)]
        return Err(crate::activity::unavailable());
        #[cfg(not(windows))]
        Ok(self
            .portable_events(actor, None, 100)?
            .into_iter()
            .map(|r| (r.event, r.value))
            .collect())
    }
    #[cfg(not(windows))]
    fn portable_events(
        &self,
        actor: Option<&str>,
        before: Option<(f64, &str)>,
        limit: usize,
    ) -> io::Result<Vec<PortableReceipt>> {
        let newest_first = |a: &PortableReceipt, b: &PortableReceipt| {
            b.event
                .time
                .total_cmp(&a.event.time)
                .then_with(|| b.event.id.cmp(&a.event.id))
        };
        let mut selected = Vec::new();
        let dir = self.directory.join("audit");
        let mut entries = std::fs::read_dir(dir)?;
        for (index, path) in entries.by_ref().enumerate() {
            if index >= 100_000 {
                return Err(invalid("Local audit exceeds the query limit"));
            }
            let path = path?.path();
            if path.extension().and_then(|x| x.to_str()) != Some("json") {
                continue;
            }
            let bytes = files::read(&path, 4096)?;
            let receipt = PortableReceipt::decode(&path, &bytes)?;
            let event = &receipt.event;
            if before.is_some_and(|bound| (event.time, event.id.as_str()) >= bound) {
                continue;
            }
            if actor.is_none_or(|name| name == event.actor) {
                selected.push(receipt);
                if selected.len() == 2 * limit {
                    selected.sort_unstable_by(newest_first);
                    selected.truncate(limit);
                }
            }
        }
        selected.sort_unstable_by(newest_first);
        selected.truncate(limit);
        Ok(selected)
    }
}

impl Share {
    pub fn lock_window(&self) -> io::Result<std::fs::File> {
        files::lock(&self.access.directory.join(format!(
            "{}.window.lock",
            files::digest(self.agent.as_bytes())
        )))
    }
    fn time(&self) -> record::Result<f64> {
        let elapsed = self.opened.elapsed().as_secs_f64();
        let time = authz::authorization_time(
            self.latest.get(),
            now().map_err(|_| record::Code::Denied)?,
            self.wall,
            0.,
            elapsed,
        );
        if elapsed >= 300. || time >= self.wall + 300. {
            return Err(record::Code::Expired);
        }
        self.latest.set(time);
        Ok(time)
    }
    fn current(&self) -> record::Result<Vec<Grant>> {
        #[cfg(target_os = "macos")]
        self.policy
            .require(self.access.vault)
            .map_err(|_| record::Code::Denied)?;
        #[cfg(windows)]
        let policy = self
            .policy
            .grants(&self.access)
            .map_err(|_| record::Code::Denied)?;
        #[cfg(not(windows))]
        let policy = self.access.read().map_err(|_| record::Code::Denied)?;
        Ok(authz::permitted(&policy, &self.agent, self.time()?)?
            .into_iter()
            .filter(|g| self.grants.contains(g))
            .cloned()
            .collect())
    }
    fn check_grants(&self, original: &[Grant]) -> record::Result<()> {
        #[cfg(not(windows))]
        self.access
            .catalog_binding()
            .map_err(|_| record::Code::Denied)?;
        let current = self.current()?;
        if !original.iter().all(|g| current.contains(g)) {
            return Err(record::Code::Denied);
        }
        Ok(())
    }
    fn check(&self, original: &[Grant]) -> record::Result<()> {
        self.check_grants(original)?;
        let bytes = files::read(&self.access.vault_path, crate::kdbx::MAX_FILE)
            .map_err(|_| record::Code::Denied)?;
        if files::digest(&bytes) != self.fingerprint {
            return Err(record::Code::Conflict);
        }
        // A provider read may block while the owner removes the registration,
        // revokes a grant or the window expires. Check again before delivery.
        self.check_grants(original)
    }
    pub fn validate(&self, pending: &Disclosure) -> record::Result<()> {
        #[cfg(windows)]
        self.access
            .windows_history()
            .and_then(|h| h.check_binding())
            .map_err(|_| record::Code::Denied)?;
        self.check(&pending.original)
    }
    pub fn reject(&self, pending: &Disclosure) -> io::Result<()> {
        self.access.receipt_with_context(
            &format!("agent:{}", self.agent),
            pending.operation,
            pending.item,
            "denied",
            pending.request,
            ReceiptContext::Agent(pending.original.first().zip(pending.field.as_deref())),
        )
    }
    pub fn answer(
        &mut self,
        id: &chain_engine::mcp::RequestId,
        call: &chain_engine::mcp::Call,
        approve: impl FnOnce(ReadApproval<'_>) -> bool,
    ) -> record::Result<Disclosure> {
        use chain_engine::{
            mcp::{self, Call},
            record::Code,
        };
        let (operation, item) = match call {
            Call::List { .. } => ("list", None),
            Call::Read { item, .. } => (
                "read",
                Some(Uuid::parse_str(item).map_err(|_| Code::InvalidInput)?),
            ),
            Call::Audit => ("audit", None),
            Call::GitCommit { .. } | Call::Chainpass(_) => return Err(Code::Denied),
        };
        let actor = format!("agent:{}", self.agent);
        let request = Uuid::new_v4();
        let receipt = |access: &Access, outcome: &str, granted: Option<(&Grant, &str)>| {
            access
                .receipt_with_context(
                    &actor,
                    operation,
                    item,
                    outcome,
                    request,
                    ReceiptContext::Agent(granted),
                )
                .map_err(|_| Code::Denied)
        };
        receipt(&self.access, "started", None)?;
        let mut reviewed = None;
        let result = (|| {
            let mut original = self.current()?;
            self.check(&original)?;
            let response = match call {
                Call::List { .. } => {
                    let summaries: Vec<_> = self
                        .rows
                        .values()
                        .map(|r| (r.summary.id.clone(), r.summary.category))
                        .collect();
                    let ids = authz::visible(&original, &self.agent, self.time()?, &summaries)?;
                    let rows = ids
                        .iter()
                        .map(|i| json::parse(self.rows[i].summary.encode().as_bytes()))
                        .collect::<record::Result<Vec<_>>>()?;
                    let permissions = original
                        .iter()
                        .map(|g| json::parse(g.encode().as_bytes()))
                        .collect::<record::Result<Vec<_>>>()?;
                    mcp::finish_list(
                        id,
                        call,
                        &json::Json::Array(rows),
                        &ids,
                        &json::Json::Array(permissions),
                    )?
                }
                Call::Read { item, field } => {
                    let time = self.time()?;
                    let grant =
                        authz::select_read_grant(&original, &self.agent, time, item, field)?
                            .ok_or(Code::Denied)?
                            .clone();
                    reviewed = Some((grant.clone(), field.as_str()));
                    let row = self.rows.get(item).ok_or(Code::Denied)?;
                    let (kind, value) = row
                        .fields
                        .get(&record::text::canonical(field))
                        .ok_or(Code::Denied)?;
                    if grant.approval == Approval::OnUse {
                        self.limiter.reserve(self.opened.elapsed().as_secs_f64())?;
                        if !approve(ReadApproval {
                            agent: &self.agent,
                            label: &row.summary.label,
                            item,
                            revision: &row.summary.revision_token(),
                            grant: &grant.id,
                            field,
                        }) {
                            return Err(Code::Denied);
                        }
                    }
                    if !authz::disclosure_allowed(
                        &grant,
                        &self.current()?,
                        &self.agent,
                        self.time()?,
                        row.summary.category,
                        *kind,
                        false,
                    )? {
                        return Err(Code::Denied);
                    }
                    original = vec![grant];
                    mcp::finish_read(id, call, value, true)?
                }
                Call::GitCommit { .. } | Call::Chainpass(_) => return Err(Code::Denied),
                Call::Audit => {
                    original.clear();
                    mcp::finish_audit(
                        id,
                        &json::Json::Array(
                            self.access
                                .events(Some(&actor))
                                .map_err(|_| Code::Denied)?
                                .into_iter()
                                .map(|(_, value)| value)
                                .collect(),
                        ),
                    )?
                }
            };
            self.check(&original)?;
            if response.len() > mcp::MAXIMUM_RESPONSE_BYTES {
                return Err(Code::InvalidInput);
            }
            Ok(Disclosure {
                response: zeroize::Zeroizing::new(response),
                original,
                request,
                operation,
                item,
                field: reviewed.as_ref().map(|(_, field)| (*field).to_owned()),
            })
        })();
        match result {
            Ok(pending) => {
                let granted = reviewed.as_ref().map(|(grant, field)| (grant, *field));
                receipt(&self.access, "succeeded", granted)?;
                if let Err(error) = self.validate(&pending) {
                    receipt(&self.access, "denied", granted)?;
                    return Err(error);
                }
                Ok(pending)
            }
            Err(error) => {
                receipt(
                    &self.access,
                    authz::failure_outcome(error.as_str()),
                    reviewed.as_ref().map(|(grant, field)| (grant, *field)),
                )?;
                Err(error)
            }
        }
    }
}
