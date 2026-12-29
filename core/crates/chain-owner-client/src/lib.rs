//! Owner-only inherited pipes. The operator chooses a trusted native helper;
//! this client neither authenticates a human itself nor supplies an MCP capability.
#![cfg(unix)]
mod clipboard;
mod owner_files;
pub use owner_files::{FileJob, FileReview};
#[cfg(target_os = "macos")]
pub mod transfer;
use chain_engine::wire::{self, Envelope, Otp, Summary};
pub use clipboard::Lease;
use serde_json::{json, Value};
use std::{
    io::{Read, Write},
    os::fd::AsRawFd,
    path::PathBuf,
    process::{Child, ChildStdin, ChildStdout, Command, Stdio},
    sync::{
        atomic::{AtomicBool, Ordering},
        mpsc::{self, Receiver, SyncSender},
        Arc, Mutex,
    },
    thread::{self, JoinHandle},
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};

const MAX_FRAME: usize = 17 * 1024 * 1024;
const REQUEST_TIMEOUT: Duration = Duration::from_secs(90);
#[derive(Clone)]
pub struct Config {
    pub helper: PathBuf,
    pub vault: String,
    /// Name for a vault the owner chose to create: initialized on unlock only
    /// when the selected vault does not exist yet.
    pub create: Option<String>,
}
impl Config {
    pub fn validate(&self) -> Result<(), Failure> {
        if !self.helper.is_absolute() || !self.helper.is_file() || !wire::valid_uuid(&self.vault) {
            return Err(Failure::Unavailable);
        }
        Ok(())
    }
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Field {
    Label,
    Tags,
    Username,
    Password,
    Url,
    Notes,
    Value,
    Number,
    Expiry,
    Cardholder,
    SecurityCode,
    Ssid,
    Authentication,
    Hidden,
    Service,
    Account,
    Issuer,
    Algorithm,
    Digits,
    Period,
}
impl Field {
    /// Maps a helper-reported field name; anything not on this list is ignored.
    pub fn from_wire(name: &str) -> Option<Self> {
        Some(match name {
            "label" => Self::Label,
            "tags" => Self::Tags,
            "username" => Self::Username,
            "password" => Self::Password,
            "url" => Self::Url,
            "notes" => Self::Notes,
            "value" => Self::Value,
            "number" => Self::Number,
            "expiry" => Self::Expiry,
            "cardholder" => Self::Cardholder,
            "securityCode" => Self::SecurityCode,
            "ssid" => Self::Ssid,
            "authentication" => Self::Authentication,
            "hidden" => Self::Hidden,
            "service" => Self::Service,
            "account" => Self::Account,
            "issuer" => Self::Issuer,
            "algorithm" => Self::Algorithm,
            "digits" => Self::Digits,
            "period" => Self::Period,
            _ => return None,
        })
    }
    pub fn wire(self) -> &'static str {
        match self {
            Self::Label => "label",
            Self::Tags => "tags",
            Self::Username => "username",
            Self::Password => "password",
            Self::Url => "url",
            Self::Notes => "notes",
            Self::Value => "value",
            Self::Number => "number",
            Self::Expiry => "expiry",
            Self::Cardholder => "cardholder",
            Self::SecurityCode => "securityCode",
            Self::Ssid => "ssid",
            Self::Authentication => "authentication",
            Self::Hidden => "hidden",
            Self::Service => "service",
            Self::Account => "account",
            Self::Issuer => "issuer",
            Self::Algorithm => "algorithm",
            Self::Digits => "digits",
            Self::Period => "period",
        }
    }
    pub fn message(self) -> &'static str {
        match self {
            Self::Label => "Check the title. Nothing was retried.",
            Self::Tags => "Check the tags. Nothing was retried.",
            Self::Username => "Check the username. Nothing was retried.",
            Self::Password => "Check the password. Nothing was retried.",
            Self::Url => "Check the website. Nothing was retried.",
            Self::Notes => "Check the notes. Nothing was retried.",
            Self::Value => "Check the value. Nothing was retried.",
            Self::Number => "Check the card number. Nothing was retried.",
            Self::Expiry => "Check the expiry (MM/YYYY). Nothing was retried.",
            Self::Cardholder => "Check the cardholder. Nothing was retried.",
            Self::SecurityCode => "Check the security code. Nothing was retried.",
            Self::Ssid => "Check the network name. Nothing was retried.",
            Self::Authentication => "Check the Wi-Fi security type. Nothing was retried.",
            Self::Hidden => "Check the hidden-network setting. Nothing was retried.",
            Self::Service => "Check the service. Nothing was retried.",
            Self::Account => "Check the account. Nothing was retried.",
            Self::Issuer => "Check the issuer. Nothing was retried.",
            Self::Algorithm => "Check the algorithm. Nothing was retried.",
            Self::Digits => "Check the digits. Nothing was retried.",
            Self::Period => "Check the period. Nothing was retried.",
        }
    }
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Failure {
    Unavailable,
    Protocol,
    Cancelled,
    Timeout,
    Locked,
    Conflict,
    InvalidInput,
    /// `invalidInput` naming one known field. Only names from a fixed list are
    /// accepted; the helper never supplies display text.
    InvalidField(Field),
    Unsupported,
    SaveUncertain,
    NotInitialized,
    Storage,
    /// The helper stopped before it was ready because its audit folder is not
    /// private. Recognised only from the helper's fixed `auditFailure` code.
    AuditFolder,
}
impl Failure {
    pub fn message(self) -> &'static str {
        match self {
            Self::InvalidInput => "Check the field values. Nothing was retried.",
            Self::InvalidField(field) => field.message(),
            Self::Unsupported => {
                "This operation requires a current helper or the existing Chain workflow."
            }
            Self::SaveUncertain => {
                "Save result unconfirmed. Unlock and refresh before editing again."
            }
            Self::Unavailable => "Cannot start owner helper. Choose a current signed Chain helper.",
            Self::AuditFolder => {
                "Chain's data folder must be private: run chmod 700 ~/Library/Application\\ Support/Chain (or your CHAIN_HOME), then press Enter."
            }
            Self::Protocol => "Incompatible owner response. The session was closed.",
            Self::Cancelled => "Session cancelled.",
            Self::Timeout => "Owner request timed out. Unlock again to retry.",
            Self::Locked => "Owner session locked. Unlock to continue.",
            Self::Conflict => "The record changed. Refresh and try again.",
            Self::NotInitialized => {
                "This vault is not initialized. Use the existing Chain setup workflow."
            }
            Self::Storage => "The native operation could not be verified. The session was closed.",
        }
    }
}
impl From<wire::Invalid> for Failure {
    fn from(error: wire::Invalid) -> Self {
        match error {
            wire::Invalid::Malformed => Self::Protocol,
            wire::Invalid::Stale => Self::Conflict,
        }
    }
}
#[derive(Clone, Copy)]
pub enum TrashOperation {
    Archive,
    Unarchive,
    Move,
    Restore(chain_engine::policy::Category),
    Purge,
}
pub struct CodeValue {
    pub summary: Summary,
    pub field: String,
    pub revision: String,
    pub code: String,
    pub expires: f64,
}
pub struct UsedRecovery {
    pub item: Summary,
    pub revision: String,
    pub code: String,
}

pub enum Action {
    PrepareRecoveryUse(u64, Summary),
    UseRecovery(u64, Summary, String),
    Validate(u64, wire::Record, bool),
    Create(u64, wire::Record),
    ParseOtp(u64, String),
    Generate(u64, String, usize),
    Codes(u64, Vec<Summary>),
    Link(u64, Summary, Option<String>),
    Refresh(u64),
    Deleted(u64, Summary),
    PrepareDelete(u64, Summary),
    Trash(u64, Summary, String, TrashOperation),
    Present(u64, Summary),
    Reveal(u64, Summary),
    Code(u64, Summary),
    Edit(u64, Summary),
    Save(u64, Envelope),
    EditPassword(u64, Summary, String, String),
    Inspect(u64, Summary),
    Copy(u64, Summary, String, String),
    /// Existing vaults in this namespace (owner metadata only).
    Vaults(u64),
    Projects(u64),
    SaveProjects(u64, ProjectCatalog),
    File(u64, FileJob, Option<String>),
    /// Folder catalog plus the item's current revision, for assignment.
    Folders(u64, Summary),
    /// Assign (`Some(folder)`) or clear (`None`) an item's folder.
    Assign(u64, Summary, Option<String>, String),
    /// Toggle the native favorite flag, bound to the item's current revision.
    Favorite(u64, Summary),
    /// Agent grants covering one item.
    Grants(u64, Summary),
    /// Revoke exactly the reviewed grant, then reload the item's grants.
    RevokeGrant(u64, Summary, GrantView),
    /// Create one owner-reviewed grant for this item, then reload its grants.
    CreateGrant(u64, Summary, GrantRequest),
    /// Replace only the tags of an existing record (revision-checked).
    SetTags(u64, Summary, Vec<String>),
    /// Save one attachment's original bytes to a new private file.
    ExportAttachment(u64, Summary, String, PathBuf),
    /// Decode a private QR image into an unsaved OTP draft.
    DecodeQr(u64, PathBuf),
    /// Rename the selected vault, then reload the catalog.
    RenameVault(u64, String),
    /// Owner metadata search (titles, usernames, domains, tags, Wi-Fi names and
    /// recovery-code labels). Only matching summaries return; never values.
    Search(u64, String),
    /// Local password check: no network lookup, no values in the result.
    Health(u64),
    Activity(u64),
    /// Preview every grant one client label holds in this vault on this device.
    RevocationPlan(u64, String),
    /// Revoke exactly the reviewed plan; shared grants only when reviewed.
    RevokeAgent(u64, RevocationPlan),
    /// Render a Wi-Fi record's QR (it encodes the network password). With a
    /// path, write the PNG to a new owner-only file instead of returning it.
    WifiQr(u64, Summary, Option<PathBuf>),
    /// Delete the current vault; the helper refuses unless it is empty.
    DeleteVault(u64),
    /// Parse an authenticator for a login (no write): an otpauth URI or a
    /// private QR image, using the helper's existing rules.
    PrepareMfa(u64, Summary, MfaSource),
    /// Save the reviewed authenticator under the new ID and link it to the login.
    AddMfa(u64, Summary, PreparedMfa, String),
}
#[derive(Clone)]
pub struct ProjectCatalog {
    pub folders: Vec<Value>,
    revision: Option<String>,
}
impl ProjectCatalog {
    fn parse(value: Value) -> Result<Self, Failure> {
        let folders = value.get("folders").ok_or(Failure::Protocol)?;
        named_rows(folders, 64, 128)?;
        let folders = folders.as_array().ok_or(Failure::Protocol)?.clone();
        let revision = match value.get("revision") {
            None | Some(Value::Null) if folders.is_empty() => None,
            Some(Value::String(s))
                if wire::valid_uuid(s)
                    || (s.len() == 71
                        && s.starts_with("legacy-")
                        && s[7..].bytes().all(|b| b.is_ascii_hexdigit())) =>
            {
                Some(s.clone())
            }
            _ => return Err(Failure::Protocol),
        };
        Ok(Self { folders, revision })
    }
}
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum MfaSource {
    Uri(String),
    Qr(PathBuf),
}
/// A parsed authenticator awaiting review. Holds the seed only in memory and
/// exposes nothing but the issuer/account for display.
#[derive(Clone)]
pub struct PreparedMfa {
    pub issuer: String,
    pub account: String,
    secret: PreparedSecret,
}
#[derive(Clone)]
enum PreparedSecret {
    Uri(String),
    Draft(Box<wire::Record>),
}
impl std::fmt::Debug for PreparedMfa {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("PreparedMfa(redacted)")
    }
}
fn otp_label(login: &str) -> String {
    let mut label: String = login.chars().take(60).collect();
    label.push_str(" MFA");
    label
}
/// Grants a client label holds in this vault (identifiers only).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RevocationPlan {
    pub agent: String,
    pub grants: usize,
    /// Any-agent grants: revoking them removes access for every other client.
    pub shared: usize,
    pub revision: String,
}
impl RevocationPlan {
    fn parse(value: &Value, agent: &str) -> Result<Self, Failure> {
        let ids = |key: &str| -> Result<Vec<String>, Failure> {
            let rows = value
                .get(key)
                .and_then(Value::as_array)
                .filter(|r| r.len() <= 10_000)
                .ok_or(Failure::Protocol)?;
            let mut seen = std::collections::HashSet::new();
            rows.iter()
                .map(|r| {
                    r.as_str()
                        .filter(|i| wire::valid_uuid(i))
                        .map(str::to_ascii_lowercase)
                        .filter(|i| seen.insert(i.clone()))
                        .ok_or(Failure::Protocol)
                })
                .collect()
        };
        let grants = ids("grantIDs")?;
        let shared = ids("sharedGrantIDs")?;
        let revision = value
            .get("revision")
            .and_then(Value::as_str)
            .filter(|r| !r.is_empty() && r.len() <= 256)
            .ok_or(Failure::Protocol)?;
        if value.get("agent") != Some(&json!(agent)) || shared.iter().any(|s| !grants.contains(s)) {
            return Err(Failure::Protocol);
        }
        Ok(Self {
            agent: agent.to_owned(),
            grants: grants.len(),
            shared: shared.len(),
            revision: revision.to_owned(),
        })
    }
}
/// A client-wide revocation receipt. `complete` is recomputed locally.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RevocationReceipt {
    pub revoked: usize,
    pub complete: bool,
}
impl RevocationReceipt {
    fn parse(value: &Value, agent: &str) -> Result<Self, Failure> {
        let list = |key: &str| value.get(key).and_then(Value::as_array);
        let revoked = list("revokedIDs").ok_or(Failure::Protocol)?;
        let failures = list("failures").ok_or(Failure::Protocol)?;
        let remaining = match value.get("remainingGrantIDs") {
            None | Some(Value::Null) => None,
            Some(v) => Some(v.as_array().ok_or(Failure::Protocol)?),
        };
        let reconciliation = match value.get("reconciliationError") {
            None | Some(Value::Null) => false,
            Some(Value::String(_)) => true,
            Some(_) => return Err(Failure::Protocol),
        };
        let complete =
            remaining.is_some_and(Vec::is_empty) && failures.is_empty() && !reconciliation;
        if value.get("agent") != Some(&json!(agent))
            || value.get("complete") != Some(&json!(complete))
            || revoked.len() > 10_000
            || revoked
                .iter()
                .any(|i| !i.as_str().is_some_and(wire::valid_uuid))
        {
            return Err(Failure::Protocol);
        }
        Ok(Self {
            revoked: revoked.len(),
            complete,
        })
    }
}
/// An owner-composed grant. Fields must be agent-readable; values never travel.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct GrantRequest {
    pub agent: Option<String>,
    pub fields: Vec<String>,
    /// `None` is standing access until revoked.
    pub ttl_seconds: Option<u32>,
    pub on_use: bool,
}
/// A validated agent grant for owner review. Values are never part of a grant.
#[derive(Clone, Debug, PartialEq)]
pub struct GrantView {
    pub raw: Value,
    pub id: String,
    pub agent: String,
    pub any_agent: bool,
    pub on_use: bool,
    pub standing: bool,
    pub expires: Option<String>,
    pub items: usize,
    pub fields: Vec<String>,
}
impl GrantView {
    fn parse(raw: Value) -> Result<Self, Failure> {
        let bytes = serde_json::to_vec(&raw).map_err(|_| Failure::Protocol)?;
        let grant = chain_engine::authz::Grant::decode(&bytes).map_err(|_| Failure::Protocol)?;
        let mut fields = grant.fields.clone();
        fields.sort();
        Ok(Self {
            id: grant.id.to_ascii_lowercase(),
            agent: grant.agent.clone(),
            any_agent: grant.audience == chain_engine::authz::Audience::AnyAgent,
            on_use: grant.approval == chain_engine::authz::Approval::OnUse,
            standing: grant.lifetime == chain_engine::authz::Lifetime::UntilRevoked,
            expires: raw
                .get("expiresAt")
                .and_then(Value::as_str)
                .map(str::to_owned),
            items: grant.item_ids.len(),
            fields,
            raw,
        })
    }
}
fn grant_views(value: Value, item: &str) -> Result<Vec<GrantView>, Failure> {
    let rows = value.as_array().ok_or(Failure::Protocol)?;
    if rows.len() > 1000 {
        return Err(Failure::Protocol);
    }
    let mut views = rows
        .iter()
        .cloned()
        .map(GrantView::parse)
        .collect::<Result<Vec<_>, _>>()?
        .into_iter()
        .filter(|g| {
            g.raw
                .get("itemIDs")
                .and_then(Value::as_array)
                .is_some_and(|ids| {
                    ids.iter()
                        .any(|i| i.as_str().is_some_and(|i| i.eq_ignore_ascii_case(item)))
                })
        })
        .collect::<Vec<_>>();
    views.sort_by(|a, b| a.id.cmp(&b.id));
    if views.windows(2).any(|w| w[0].id == w[1].id) {
        return Err(Failure::Protocol);
    }
    Ok(views)
}
fn named_rows(
    value: &Value,
    limit: usize,
    name_limit: usize,
) -> Result<Vec<(String, String)>, Failure> {
    let rows = value.as_array().ok_or(Failure::Protocol)?;
    if rows.len() > limit {
        return Err(Failure::Protocol);
    }
    rows.iter()
        .map(|row| {
            let id = row
                .get("id")
                .and_then(Value::as_str)
                .filter(|i| wire::valid_uuid(i))
                .ok_or(Failure::Protocol)?;
            let name = row
                .get("name")
                .and_then(Value::as_str)
                .filter(|n| !n.is_empty() && n.len() <= name_limit)
                .ok_or(Failure::Protocol)?;
            Ok((id.to_ascii_lowercase(), name.to_owned()))
        })
        .collect()
}
/// Concerns from the local password check. Identifiers only; never values.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Concern {
    ShortLength,
    LowVariety,
    CommonPattern,
    Reused,
    KnownBreach,
}
impl Concern {
    fn parse(value: &Value) -> Result<Self, Failure> {
        Ok(match value.as_str().ok_or(Failure::Protocol)? {
            "shortLength" => Self::ShortLength,
            "lowVariety" => Self::LowVariety,
            "commonPattern" => Self::CommonPattern,
            "reused" => Self::Reused,
            "knownBreach" => Self::KnownBreach,
            _ => return Err(Failure::Protocol),
        })
    }
    pub fn message(self) -> &'static str {
        match self {
            Self::ShortLength => "Shorter than 12 characters",
            Self::LowVariety => "Only one or two distinct characters",
            Self::CommonPattern => "Contains a common password pattern",
            Self::Reused => "Reused in another login in this vault",
            Self::KnownBreach => "Found in the Pwned Passwords dataset",
        }
    }
}
#[derive(Clone, Debug, PartialEq)]
pub struct Health {
    pub checked: usize,
    pub breach_checked: bool,
    /// (lowercase item ID, concerns), in helper order.
    pub findings: Vec<(String, Vec<Concern>)>,
}
impl Health {
    fn parse(value: &Value) -> Result<Self, Failure> {
        let checked = value
            .get("checked")
            .and_then(Value::as_u64)
            .filter(|n| *n <= 10_000)
            .ok_or(Failure::Protocol)? as usize;
        let breach_checked = value
            .get("breachChecked")
            .and_then(Value::as_bool)
            .ok_or(Failure::Protocol)?;
        let rows = value
            .get("findings")
            .and_then(Value::as_array)
            .filter(|rows| rows.len() <= checked)
            .ok_or(Failure::Protocol)?;
        let mut seen = std::collections::HashSet::new();
        let findings = rows
            .iter()
            .map(|row| {
                let id = row
                    .get("itemID")
                    .and_then(Value::as_str)
                    .filter(|id| wire::valid_uuid(id))
                    .map(str::to_ascii_lowercase)
                    .filter(|id| seen.insert(id.clone()))
                    .ok_or(Failure::Protocol)?;
                let concerns = row
                    .get("concerns")
                    .and_then(Value::as_array)
                    .filter(|c| !c.is_empty() && c.len() <= 5)
                    .ok_or(Failure::Protocol)?
                    .iter()
                    .map(Concern::parse)
                    .collect::<Result<Vec<_>, _>>()?;
                Ok((id, concerns))
            })
            .collect::<Result<Vec<_>, Failure>>()?;
        Ok(Self {
            checked,
            breach_checked,
            findings,
        })
    }
}
pub enum Event {
    Opened {
        rows: Vec<Summary>,
        favorites: Vec<String>,
        name: String,
        started: Instant,
        idle: Duration,
        lifetime: Duration,
    },
    Rows(u64, Vec<Summary>),
    Validated(u64, String),
    ParsedOtp(u64, wire::Record),
    Generated(u64, String),
    Codes(u64, Vec<CodeValue>),
    Linked(u64, Vec<Summary>),
    Deleted(u64, wire::Deleted),
    DeleteReady(u64, wire::Inspection),
    RecoveryReady(u64, wire::Inspection),
    RecoveryUsed(u64, UsedRecovery, Vec<Summary>),
    Trashed(u64, Vec<Summary>, TrashOperation),
    Presented(u64, wire::Presentation),
    Record(u64, Envelope),
    Code(u64, Otp, f64),
    Editing(u64, Envelope),
    Saved(u64, Summary),
    Inspected(u64, wire::Inspection),
    Copied(u64, Lease, f64),
    Vaults(u64, Vec<(String, String)>),
    Projects(u64, ProjectCatalog),
    FileReview(u64, FileReview),
    FileSaved(u64, bool),
    Folders(u64, Summary, Vec<(String, String)>, String),
    Assigned(u64, Vec<Summary>),
    Favorited(u64, String, bool, Vec<Summary>),
    Grants(u64, Summary, Vec<GrantView>),
    Exported(u64, String, usize),
    Renamed(u64, String, Vec<(String, String)>),
    /// Metadata matches for exactly this query.
    Searched(u64, String, Vec<Summary>),
    Health(u64, Health),
    Activity(u64, Vec<String>),
    RevocationPlan(u64, RevocationPlan),
    AgentRevoked(u64, RevocationReceipt),
    /// Terminal rows of a Wi-Fi QR symbol (block characters only).
    WifiQr(u64, Summary, Vec<String>),
    WifiExported(u64),
    VaultDeleted(u64),
    MfaReady(u64, Summary, PreparedMfa),
    /// Rows after saving; `false` means saved but the link is not verified.
    MfaAdded(u64, Vec<Summary>, bool),
    Failed(u64, Failure),
    Closed(Failure),
}
pub struct Client {
    pub events: Receiver<Event>,
    commands: SyncSender<Action>,
    cancel: Arc<AtomicBool>,
    activity: Arc<AtomicBool>,
    worker: Option<JoinHandle<()>>,
    child: Arc<Mutex<Option<Child>>>,
}
impl Client {
    pub fn start(config: Config) -> Result<Self, Failure> {
        Self::start_for_unlock(config, false)
    }
    pub fn start_for_unlock(config: Config, use_password: bool) -> Result<Self, Failure> {
        config.validate()?;
        let (sender, events) = mpsc::sync_channel(2);
        let (commands, receiver) = mpsc::sync_channel(1);
        let cancel = Arc::new(AtomicBool::new(false));
        let activity = Arc::new(AtomicBool::new(false));
        let stopped = Arc::clone(&cancel);
        let active = Arc::clone(&activity);
        let child = Arc::new(Mutex::new(None));
        let pipe = Pipe::start(&config, Arc::clone(&child), use_password)?;
        let worker = thread::Builder::new()
            .name("chain-owner".into())
            .spawn(move || {
                let result = serve(config, pipe, &sender, &receiver, &stopped, &active);
                if let Err(error) = result {
                    let _ = sender.try_send(Event::Closed(error));
                }
            })
            .map_err(|_| Failure::Unavailable)?;
        Ok(Self {
            events,
            commands,
            cancel,
            activity,
            worker: Some(worker),
            child,
        })
    }
    pub fn submit(&self, action: Action) -> Result<(), Failure> {
        self.commands
            .try_send(action)
            .map_err(|_| Failure::Unavailable)
    }
    pub fn activity(&self) {
        self.activity.store(true, Ordering::Release);
    }
    pub fn cancel(&self) {
        self.cancel.store(true, Ordering::Release);
        // Kill under the same ownership lock used by the worker's reaper; no PID
        // reuse race and no blocking wait on the UI thread.
        if let Ok(mut child) = self.child.lock() {
            if let Some(child) = child.as_mut() {
                let _ = child.kill();
            }
        }
    }
    pub fn finished(&self) -> bool {
        self.worker.as_ref().is_none_or(JoinHandle::is_finished)
    }
}
impl Drop for Client {
    fn drop(&mut self) {
        self.cancel();
        // Never join a live thread on the UI path. It owns and kills its child,
        // observes cancellation between bounded nonblocking I/O operations.
        if self.finished() {
            if let Some(worker) = self.worker.take() {
                let _ = worker.join();
            }
        }
    }
}
struct Pipe {
    child: Arc<Mutex<Option<Child>>>,
    input: ChildStdin,
    output: ChildStdout,
    /// The helper's last few KiB of stderr: read only for its fixed error code.
    errors: Arc<Mutex<Vec<u8>>>,
    next: u64,
}
/// Bound on retained helper stderr; the helper writes one JSON error line.
const STDERR_LIMIT: usize = 8 * 1024;
/// Why a helper stopped before answering `initialize`, from its fixed
/// `--json-errors` code only. Helper text is never shown.
fn startup_failure(stderr: &[u8]) -> Failure {
    let code = String::from_utf8_lossy(stderr)
        .lines()
        .rev()
        .find_map(|line| serde_json::from_str::<Value>(line).ok())
        .and_then(|value| {
            value
                .pointer("/error/code")
                .and_then(Value::as_str)
                .map(str::to_owned)
        });
    match code.as_deref() {
        Some("auditFailure") => Failure::AuditFolder,
        _ => Failure::Unavailable,
    }
}
impl Drop for Pipe {
    fn drop(&mut self) {
        if let Ok(mut slot) = self.child.lock() {
            if let Some(child) = slot.as_mut() {
                let _ = child.kill();
            }
            let child = slot.take();
            drop(slot);
            if let Some(mut child) = child {
                let _ = child.wait();
            }
        }
    }
}
fn owner_command(helper: &std::path::Path) -> Command {
    let mut command = Command::new(helper);
    command.env_clear();
    for key in [
        "HOME",
        "USER",
        "LOGNAME",
        "TMPDIR",
        "PATH",
        "LANG",
        "LC_ALL",
        "CHAIN_HOME",
    ] {
        if let Some(value) = std::env::var_os(key) {
            command.env(key, value);
        }
    }
    command
}

#[cfg(target_os = "macos")]
mod discovery;
#[cfg(target_os = "macos")]
pub use discovery::{document_folder, list_vaults};

impl Pipe {
    fn start(
        config: &Config,
        child_slot: Arc<Mutex<Option<Child>>>,
        use_password: bool,
    ) -> Result<Self, Failure> {
        let mut command = owner_command(&config.helper);
        command
            .args([
                "--vault",
                &config.vault,
                "--json-errors",
                "serve",
                "--stdio",
                "--exit-on-lock",
            ])
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
        if use_password {
            command.arg("--mac-password");
        }
        let mut child = command.spawn().map_err(|_| Failure::Unavailable)?;
        let input = child.stdin.take().ok_or(Failure::Unavailable)?;
        let output = child.stdout.take().ok_or(Failure::Unavailable)?;
        let errors = Arc::new(Mutex::new(Vec::new()));
        if let Some(mut stderr) = child.stderr.take() {
            // Drain continuously so the helper never blocks on a full pipe.
            let sink = Arc::clone(&errors);
            std::thread::spawn(move || {
                use std::io::Read;
                let mut buffer = [0u8; 4096];
                while let Ok(n) = stderr.read(&mut buffer) {
                    if n == 0 {
                        break;
                    }
                    if let Ok(mut kept) = sink.lock() {
                        kept.extend_from_slice(&buffer[..n]);
                        let excess = kept.len().saturating_sub(STDERR_LIMIT);
                        kept.drain(..excess);
                    }
                }
            });
        }
        *child_slot.lock().map_err(|_| Failure::Unavailable)? = Some(child);
        let pipe = Self {
            child: child_slot,
            input,
            output,
            errors,
            next: 0,
        };
        for fd in [pipe.input.as_raw_fd(), pipe.output.as_raw_fd()] {
            let flags = unsafe { libc::fcntl(fd, libc::F_GETFL) };
            if flags < 0 || unsafe { libc::fcntl(fd, libc::F_SETFL, flags | libc::O_NONBLOCK) } < 0
            {
                return Err(Failure::Unavailable);
            }
        }
        Ok(pipe)
    }
    /// The helper stopped before it was ready: wait briefly for it to exit and
    /// finish writing its error, then classify that error by code.
    fn stopped_while_starting(&self) -> Failure {
        let deadline = Instant::now() + Duration::from_millis(1500);
        while Instant::now() < deadline {
            let exited = self
                .child
                .lock()
                .ok()
                .and_then(|mut slot| {
                    slot.as_mut()
                        .map(|child| child.try_wait().ok().flatten().is_some())
                })
                .unwrap_or(true);
            if exited {
                std::thread::sleep(Duration::from_millis(50));
                break;
            }
            std::thread::sleep(Duration::from_millis(20));
        }
        self.errors
            .lock()
            .map(|kept| startup_failure(&kept))
            .unwrap_or(Failure::Unavailable)
    }
    fn request(
        &mut self,
        method: &str,
        params: Value,
        cancel: &AtomicBool,
    ) -> Result<Value, Failure> {
        self.next = self.next.checked_add(1).ok_or(Failure::Protocol)?;
        let mut data = serde_json::to_vec(
            &json!({"jsonrpc":"2.0","id":self.next,"method":method,"params":params}),
        )
        .map_err(|_| Failure::Protocol)?;
        if data.len() > 1024 * 1024 {
            return Err(Failure::Protocol);
        }
        data.push(b'\n');
        let deadline = Instant::now() + REQUEST_TIMEOUT;
        let check = || {
            if cancel.load(Ordering::Acquire) {
                return Err(Failure::Cancelled);
            }
            if Instant::now() >= deadline {
                return Err(Failure::Timeout);
            }
            Ok(())
        };
        let mut offset = 0;
        while offset < data.len() {
            check()?;
            match self.input.write(&data[offset..]) {
                Ok(0) => return Err(Failure::Unavailable),
                Ok(n) => offset += n,
                Err(e) if e.kind() == std::io::ErrorKind::Interrupted => {}
                Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                    wait(self.input.as_raw_fd(), libc::POLLOUT)?
                }
                Err(_) => return Err(Failure::Unavailable),
            }
        }
        let mut frame = Vec::new();
        let mut buffer = [0u8; 16_384];
        loop {
            check()?;
            match self.output.read(&mut buffer) {
                Ok(0) => return Err(Failure::Locked),
                Ok(n) => {
                    if frame.len() + n > MAX_FRAME + 1 {
                        return Err(Failure::Protocol);
                    }
                    frame.extend_from_slice(&buffer[..n]);
                    if let Some(local) = buffer[..n].iter().position(|c| *c == b'\n') {
                        let end = frame.len() - n + local;
                        // One request in flight: extra or unsolicited frames are invalid.
                        if end != frame.len() - 1 || frame[..end].contains(&b'\n') {
                            return Err(Failure::Protocol);
                        }
                        check()?;
                        return parse_response(&frame[..end], self.next, method);
                    }
                }
                Err(e) if e.kind() == std::io::ErrorKind::Interrupted => {}
                Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                    wait(self.output.as_raw_fd(), libc::POLLIN)?
                }
                Err(_) => return Err(Failure::Unavailable),
            }
        }
    }
}
fn wait(fd: i32, events: i16) -> Result<(), Failure> {
    let mut descriptor = libc::pollfd {
        fd,
        events,
        revents: 0,
    };
    if unsafe { libc::poll(&mut descriptor, 1, 25) } < 0
        && std::io::Error::last_os_error().kind() != std::io::ErrorKind::Interrupted
    {
        return Err(Failure::Unavailable);
    }
    Ok(())
}
#[cfg(test)]
fn response(bytes: &[u8], id: u64) -> Result<Value, Failure> {
    parse_response(bytes, id, "")
}
fn parse_response(bytes: &[u8], id: u64, method: &str) -> Result<Value, Failure> {
    let value = wire::json(bytes, MAX_FRAME)?;
    let object = value.as_object().ok_or(Failure::Protocol)?;
    if object.get("jsonrpc") != Some(&json!("2.0"))
        || object.get("id").and_then(Value::as_u64) != Some(id)
        || object.contains_key("result") == object.contains_key("error")
        || object
            .keys()
            .any(|k| !["jsonrpc", "id", "result", "error"].contains(&k.as_str()))
    {
        return Err(Failure::Protocol);
    }
    if let Some(error) = object.get("error") {
        if error
            .pointer("/data/mayHaveCommitted")
            .is_some_and(|value| !value.is_boolean())
        {
            return Err(Failure::Protocol);
        }
        if error
            .pointer("/data/mayHaveCommitted")
            .and_then(Value::as_bool)
            == Some(true)
            && (method == "record.password.edit"
                || error.pointer("/data/code").and_then(Value::as_str) != Some("conflict"))
        {
            return Err(Failure::SaveUncertain);
        }
        // Never display helper-provided messages, arbitrary error strings or data.
        return Err(match error.pointer("/data/code").and_then(Value::as_str) {
            Some("authenticationRequired" | "cancelled") => Failure::Locked,
            Some("conflict" | "notFound" | "expired") => Failure::Conflict,
            Some("invalidInput") => error
                .pointer("/data/field")
                .and_then(Value::as_str)
                .and_then(Field::from_wire)
                .map_or(Failure::InvalidInput, Failure::InvalidField),
            Some("unsupported") => Failure::Unsupported,
            Some("vaultNotInitialized") => Failure::NotInitialized,
            Some("storageFailure" | "auditFailure" | "syncUnavailable") => Failure::Storage,
            _ => Failure::Protocol,
        });
    }
    value.get("result").cloned().ok_or(Failure::Protocol)
}
fn status(value: &Value) -> Result<(Duration, Duration), Failure> {
    if value.get("locked").and_then(Value::as_bool) != Some(false) {
        return Err(Failure::Locked);
    }
    let seconds = |key: &str, max: f64| {
        let n = value
            .get(key)
            .and_then(Value::as_f64)
            .ok_or(Failure::Protocol)?;
        if !n.is_finite() || n <= 0. || n > max {
            return Err(Failure::Protocol);
        }
        Ok(Duration::from_secs_f64(n))
    };
    let idle = seconds("idleTimeoutSeconds", 3600.)?;
    let lifetime = seconds("maximumSessionSeconds", 3600.)?;
    if !chain_engine::authz::session_limits_valid(idle.as_secs_f64(), lifetime.as_secs_f64()) {
        return Err(Failure::Protocol);
    }
    Ok((idle, lifetime))
}
fn list_rows(
    pipe: &mut Pipe,
    methods: &[Value],
    cancel: &AtomicBool,
) -> Result<Vec<Summary>, Failure> {
    let mut rows = if methods.contains(&json!("library.list")) {
        wire::library_rows(pipe.request("library.list", json!({}), cancel)?)?
    } else {
        wire::summaries(pipe.request("record.list", json!({}), cancel)?)?
    };
    if rows.iter().any(|r| !r.is_active()) {
        return Err(Failure::Protocol);
    }
    let mut existing: std::collections::HashSet<_> =
        rows.iter().map(|r| r.id.to_ascii_lowercase()).collect();
    for (method, kind) in [
        ("trash.summaries", chain_engine::policy::Category::Deleted),
        ("archive.summaries", chain_engine::policy::Category::Archived),
    ] {
        if !methods.contains(&json!(method)) { continue; }
        let inactive = wire::summaries(pipe.request(method, json!({}), cancel)?)?;
        if inactive.iter().any(|r| {
            r.category != kind || !existing.insert(r.id.to_ascii_lowercase())
        }) {
            return Err(Failure::Protocol);
        }
        rows.extend(inactive);
    }
    if rows.len() > 10_000 {
        return Err(Failure::Protocol);
    }
    Ok(rows)
}
/// Revision-checked replacement that verifies every preserved property.
// A write returns an ordinary record, without the library.list presentation
// hint. Recalculate the login's membership from the verified saved fields.
fn saved_summary(record: wire::Record) -> Summary {
    use chain_engine::policy::{Category, FieldType};
    let inline = record.summary.category == Category::Login
        && record.fields.contains_key("otp")
        && record.field_type("otp") == FieldType::Mfa;
    let mut summary = record.summary;
    if summary.category == Category::Login {
        summary.library = Some(wire::LibraryInfo {
            collection: inline.then_some(wire::Collection::LoginWithCode),
            favorite: false,
        });
    }
    summary
}

fn save(pipe: &mut Pipe, envelope: &Envelope, cancel: &AtomicBool) -> Result<Summary, Failure> {
    let original = &envelope.item;
    let value=pipe.request("record.replace", json!({"id":original.summary.id,"record":original.replacement(),"expectedRevision":envelope.revision}), cancel)?;
    let updated: Summary = serde_json::from_value(
        value
            .pointer("/item/summary")
            .cloned()
            .ok_or(Failure::Protocol)?,
    )
    .map_err(|_| Failure::Protocol)?;
    let saved = Envelope::parse(value, &updated)?;
    if !updated.id.eq_ignore_ascii_case(&original.summary.id)
        || updated.category != original.summary.category
        || updated.created_at != original.summary.created_at
        || updated.linked_login_id != original.summary.linked_login_id
        || updated.label != original.summary.label
        || saved.item.fields != original.fields
        || saved.item.tags != original.tags
        || saved.item.metadata != original.metadata
        || saved.item.field_types != original.field_types
        || saved.item.summary.storage_policy != original.summary.storage_policy
        || saved.revision == envelope.revision
    {
        return Err(Failure::Protocol);
    }
    Ok(saved_summary(saved.item))
}

/// A bounded QR symbol: equal-width block-character rows plus a PNG.
fn wifi_symbol(value: &Value) -> Result<(Vec<String>, Vec<u8>), Failure> {
    let object = value.as_object().ok_or(Failure::Protocol)?;
    let width = object
        .get("width")
        .and_then(Value::as_u64)
        .filter(|w| (1..=256).contains(w))
        .ok_or(Failure::Protocol)? as usize;
    let lines = object
        .get("lines")
        .and_then(Value::as_array)
        .filter(|l| !l.is_empty() && l.len() <= 128)
        .ok_or(Failure::Protocol)?
        .iter()
        .map(|line| {
            line.as_str()
                .filter(|l| l.chars().count() == width && l.chars().all(|c| " ▀▄█".contains(c)))
                .map(str::to_owned)
                .ok_or(Failure::Protocol)
        })
        .collect::<Result<Vec<_>, _>>()?;
    let png = object
        .get("png")
        .and_then(Value::as_str)
        .filter(|p| p.len() <= 700 * 1024)
        .and_then(chain_engine::record::validate::base64)
        .filter(|p| p.starts_with(b"\x89PNG\r\n\x1a\n"))
        .ok_or(Failure::Protocol)?;
    if object.len() != 3 {
        return Err(Failure::Protocol);
    }
    Ok((lines, png))
}
/// Create a new owner-only file; never overwrite or follow an existing path.
fn write_private_new(path: &std::path::Path, data: &[u8]) -> Result<(), Failure> {
    use std::io::Write;
    use std::os::unix::fs::OpenOptionsExt;
    if !path.is_absolute() {
        return Err(Failure::InvalidInput);
    }
    let mut file = std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .custom_flags(libc_nofollow())
        .open(path)
        .map_err(|_| Failure::InvalidInput)?;
    file.write_all(data)
        .and_then(|_| file.sync_all())
        .map_err(|_| Failure::Storage)
}
/// `O_NOFOLLOW` on Apple platforms.
fn libc_nofollow() -> i32 {
    0x0100
}

// A consume receipt alone is not enough to disclose: verify the saved state and identity.
fn verified_recovery(
    receipt: Value,
    value: Value,
    expected: &Summary,
    revision: &str,
) -> Result<UsedRecovery, Failure> {
    let code = receipt
        .get("code")
        .and_then(Value::as_str)
        .ok_or(Failure::Protocol)?;
    if receipt.as_object().map(|o| o.len()) != Some(2)
        || receipt.get("state") != Some(&json!("used"))
        || code.trim().is_empty()
        || code.len() > 1024
        || code.chars().any(char::is_control)
    {
        return Err(Failure::Protocol);
    }
    let updated: Summary = serde_json::from_value(
        value
            .pointer("/item/summary")
            .cloned()
            .ok_or(Failure::Protocol)?,
    )
    .map_err(|_| Failure::Protocol)?;
    let saved = Envelope::parse(value, &updated)?;
    if expected.category != chain_engine::policy::Category::RecoveryCode
        || updated.category != expected.category
        || !updated.id.eq_ignore_ascii_case(&expected.id)
        || updated.label != expected.label
        || updated.created_at != expected.created_at
        || updated.storage_policy != expected.storage_policy
        || updated.linked_login_id != expected.linked_login_id
        || saved.revision == revision
        || updated.revision.is_none()
        || saved.item.fields.get("state").map(String::as_str) != Some("used")
        || saved.item.fields.get("value").map(String::as_str) != Some(code)
    {
        return Err(Failure::Protocol);
    }
    Ok(UsedRecovery {
        item: updated,
        revision: saved.revision,
        code: code.into(),
    })
}

fn serve(
    config: Config,
    mut pipe: Pipe,
    sender: &SyncSender<Event>,
    commands: &Receiver<Action>,
    cancel: &AtomicBool,
    activity: &AtomicBool,
) -> Result<(), Failure> {
    let started = Instant::now();
    // End of output before any answer means the helper stopped while starting,
    // not that a session locked.
    let capabilities = match pipe.request("initialize", json!({}), cancel) {
        Err(Failure::Locked) => return Err(pipe.stopped_while_starting()),
        other => other?,
    };
    let methods = capabilities
        .get("methods")
        .and_then(Value::as_array)
        .ok_or(Failure::Protocol)?;
    if capabilities.get("protocolVersion") != Some(&json!(1))
        || capabilities.get("ownerSession") != Some(&json!(true))
        || methods.len() > 200
        || methods.iter().any(|v| v.as_str().is_none())
        || [
            "session.unlock",
            "session.status",
            "session.activity",
            "record.list",
            "record.get",
            "totp.get",
            "vault.status",
        ]
        .iter()
        .any(|name| !methods.contains(&json!(name)))
    {
        return Err(Failure::Protocol);
    }
    let (idle, lifetime) = status(&pipe.request("session.unlock", json!({}), cancel)?)?;
    let mut vault = pipe.request("vault.status", json!({}), cancel)?;
    if vault.get("initialized") != Some(&json!(true)) {
        let Some(name) = config
            .create
            .as_ref()
            .filter(|_| methods.contains(&json!("vault.initialize")))
        else {
            return Err(Failure::NotInitialized);
        };
        pipe.request("vault.initialize", json!({"name": name}), cancel)?;
        vault = pipe.request("vault.status", json!({}), cancel)?;
        if vault.get("initialized") != Some(&json!(true))
            || vault.pointer("/descriptor/name") != Some(&json!(name))
        {
            return Err(Failure::Protocol);
        }
    }
    let descriptor = vault.get("descriptor").ok_or(Failure::Protocol)?;
    if !descriptor
        .get("id")
        .and_then(Value::as_str)
        .is_some_and(|id| id.eq_ignore_ascii_case(&config.vault))
    {
        return Err(Failure::Protocol);
    }
    let name = descriptor
        .get("name")
        .and_then(Value::as_str)
        .filter(|s| !s.is_empty() && s.len() <= 128)
        .ok_or(Failure::Protocol)?
        .to_owned();
    let rows = list_rows(&mut pipe, methods, cancel)?;
    let favorites = if methods.contains(&json!("library.list")) {
        rows.iter()
            .filter(|r| r.library.is_some_and(|i| i.favorite))
            .map(|r| r.id.to_ascii_lowercase())
            .collect()
    } else if methods.contains(&json!("favorite.list")) {
        let value = pipe.request("favorite.list", json!({}), cancel)?;
        let list = value.as_array().ok_or(Failure::Protocol)?;
        if list.len() > 1000 {
            return Err(Failure::Protocol);
        }
        list.iter()
            .filter(|r| r.get("favorite") == Some(&json!(true)))
            .map(|r| {
                r.pointer("/item/id")
                    .and_then(Value::as_str)
                    .filter(|i| wire::valid_uuid(i))
                    .map(str::to_ascii_lowercase)
                    .ok_or(Failure::Protocol)
            })
            .collect::<Result<Vec<_>, _>>()?
    } else {
        Vec::new()
    };
    status(&pipe.request("session.status", json!({}), cancel)?)?;
    sender
        .try_send(Event::Opened {
            rows,
            favorites,
            name,
            started,
            idle,
            lifetime,
        })
        .map_err(|_| Failure::Cancelled)?;
    let mut next_status = Instant::now();
    loop {
        if cancel.load(Ordering::Acquire) {
            return Err(Failure::Cancelled);
        }
        if activity.swap(false, Ordering::AcqRel) {
            status(&pipe.request("session.activity", json!({}), cancel)?)?;
        }
        if Instant::now() >= next_status {
            status(&pipe.request("session.status", json!({}), cancel)?)?;
            next_status = Instant::now() + Duration::from_millis(250);
        }
        match commands.recv_timeout(Duration::from_millis(25)) {
            Ok(action) => {
                let token = match &action {
                    Action::PrepareRecoveryUse(t, _)
                    | Action::UseRecovery(t, _, _)
                    | Action::Validate(t, _, _)
                    | Action::Create(t, _)
                    | Action::ParseOtp(t, _)
                    | Action::Generate(t, _, _)
                    | Action::Codes(t, _)
                    | Action::Link(t, _, _)
                    | Action::Refresh(t)
                    | Action::Deleted(t, _)
                    | Action::PrepareDelete(t, _)
                    | Action::Trash(t, _, _, _)
                    | Action::Present(t, _)
                    | Action::Reveal(t, _)
                    | Action::Code(t, _)
                    | Action::Edit(t, _)
                    | Action::EditPassword(t, _, _, _)
                    | Action::Save(t, _)
                    | Action::Inspect(t, _)
                    | Action::Copy(t, _, _, _)
                    | Action::Vaults(t)
                    | Action::Projects(t)
                    | Action::SaveProjects(t, _)
                    | Action::File(t, _, _)
                    | Action::Folders(t, _)
                    | Action::Assign(t, _, _, _)
                    | Action::Favorite(t, _)
                    | Action::Grants(t, _)
                    | Action::RevokeGrant(t, _, _)
                    | Action::CreateGrant(t, _, _)
                    | Action::SetTags(t, _, _)
                    | Action::ExportAttachment(t, _, _, _)
                    | Action::DecodeQr(t, _)
                    | Action::RenameVault(t, _)
                    | Action::Search(t, _)
                    | Action::Health(t)
                    | Action::Activity(t)
                    | Action::RevocationPlan(t, _)
                    | Action::RevokeAgent(t, _)
                    | Action::WifiQr(t, _, _)
                    | Action::DeleteVault(t)
                    | Action::PrepareMfa(t, _, _)
                    | Action::AddMfa(t, _, _, _) => *t,
                };
                let saving = matches!(&action, Action::File(_, job, _) if job.writes())
                    || matches!(
                        &action,
                        Action::UseRecovery(..)
                            | Action::EditPassword(..)
                            | Action::Save(..)
                            | Action::Trash(..)
                            | Action::Create(..)
                            | Action::Link(..)
                            | Action::Assign(..)
                            | Action::SaveProjects(..)
                            | Action::Favorite(..)
                            | Action::RevokeGrant(..)
                            | Action::CreateGrant(..)
                            | Action::SetTags(..)
                            | Action::RenameVault(..)
                            | Action::RevokeAgent(..)
                            | Action::DeleteVault(..)
                            | Action::AddMfa(..)
                    );
                let operation = (|| -> Result<Event, Failure> {
                    Ok(match action {
                        Action::Validate(token, record, creating) => {
                            if !methods.contains(&json!("record.validate")) {
                                return Err(Failure::Unsupported);
                            }
                            let mut params = json!({"record":record.replacement()});
                            if !creating {
                                params["id"] = json!(record.summary.id);
                            }
                            let value = pipe.request("record.validate", params, cancel)?;
                            let id = value
                                .get("id")
                                .and_then(Value::as_str)
                                .filter(|id| wire::valid_uuid(id))
                                .ok_or(Failure::Protocol)?;
                            if value.get("valid") != Some(&json!(true))
                                || (!creating && !id.eq_ignore_ascii_case(&record.summary.id))
                            {
                                return Err(Failure::Protocol);
                            }
                            Event::Validated(token, id.into())
                        }
                        Action::Create(token, record) => {
                            if !methods.contains(&json!("record.create")) {
                                return Err(Failure::Unsupported);
                            }
                            let value = pipe.request(
                                "record.create",
                                json!({"id":record.summary.id,"record":record.replacement()}),
                                cancel,
                            )?;
                            let summary: Summary = serde_json::from_value(
                                value
                                    .pointer("/item/summary")
                                    .cloned()
                                    .ok_or(Failure::Protocol)?,
                            )
                            .map_err(|_| Failure::Protocol)?;
                            let saved = Envelope::parse(value, &summary)?;
                            if !summary.id.eq_ignore_ascii_case(&record.summary.id)
                                || summary.label != record.summary.label
                                || summary.category != record.summary.category
                                || saved.item.fields != record.fields
                                || saved.item.tags != record.tags
                                || saved.item.metadata != record.metadata
                                || saved.item.field_types != record.field_types
                                || summary.storage_policy.as_deref().unwrap_or("iCloud")
                                    != record.summary.storage_policy.as_deref().unwrap_or("iCloud")
                            {
                                return Err(Failure::Protocol);
                            }
                            Event::Saved(token, saved_summary(saved.item))
                        }
                        Action::ParseOtp(token, uri) => {
                            if !methods.contains(&json!("totp.parse")) {
                                return Err(Failure::Unsupported);
                            }
                            let value = pipe.request("totp.parse", json!({"uri":uri}), cancel)?;
                            let summary: Summary = serde_json::from_value(
                                value
                                    .pointer("/item/summary")
                                    .cloned()
                                    .ok_or(Failure::Protocol)?,
                            )
                            .map_err(|_| Failure::Protocol)?;
                            if summary.category != chain_engine::policy::Category::Totp {
                                return Err(Failure::Protocol);
                            }
                            Event::ParsedOtp(token, Envelope::parse(value, &summary)?.item)
                        }
                        Action::Generate(token, kind, size) => {
                            if !methods.contains(&json!("generate")) {
                                return Err(Failure::Unsupported);
                            }
                            let mut params = json!({"kind":kind});
                            params[if kind == "passphrase" {
                                "words"
                            } else {
                                "length"
                            }] = json!(size);
                            let value = pipe.request("generate", params, cancel)?;
                            let generated = value
                                .get("value")
                                .and_then(Value::as_str)
                                .filter(|s| {
                                    !s.is_empty()
                                        && s.len() <= 1024
                                        && !s.chars().any(char::is_control)
                                })
                                .ok_or(Failure::Protocol)?;
                            Event::Generated(token, generated.into())
                        }
                        Action::Codes(token, summaries) => {
                            if summaries.is_empty()
                                || summaries.len() > 16
                                || !methods.contains(&json!("record.inspect"))
                                || !methods.contains(&json!("field.copy"))
                            {
                                return Err(Failure::Unsupported);
                            }
                            let mut codes = Vec::new();
                            for summary in summaries {
                                let inspection = wire::Inspection::parse(
                                    pipe.request(
                                        "record.inspect",
                                        json!({"id":summary.id}),
                                        cancel,
                                    )?,
                                    &summary,
                                )?;
                                for field in &inspection.fields {
                                    if inspection.field_types[field]
                                        != chain_engine::policy::FieldType::Mfa
                                    {
                                        continue;
                                    }
                                    if codes.len() == 16 {
                                        return Err(Failure::Unsupported);
                                    }
                                    let now = SystemTime::now()
                                        .duration_since(UNIX_EPOCH)
                                        .map_err(|_| Failure::Protocol)?
                                        .as_secs_f64();
                                    let (copy,expires)=wire::CopyValue::parse(pipe.request("field.copy",json!({"id":summary.id,"field":field,"expectedRevision":inspection.revision}),cancel)?,field,now)?;
                                    if copy.kind != chain_engine::policy::FieldType::Mfa {
                                        return Err(Failure::Protocol);
                                    }
                                    codes.push(CodeValue {
                                        summary: summary.clone(),
                                        field: field.clone(),
                                        revision: inspection.revision.clone(),
                                        code: copy.value,
                                        expires,
                                    });
                                }
                            }
                            Event::Codes(token, codes)
                        }
                        Action::Link(token, summary, login) => {
                            if summary.category != chain_engine::policy::Category::Totp
                                || !methods.contains(&json!("totp.link"))
                            {
                                return Err(Failure::Unsupported);
                            }
                            let inspection = wire::Inspection::parse(
                                pipe.request("record.inspect", json!({"id":summary.id}), cancel)?,
                                &summary,
                            )?;
                            let value=pipe.request("totp.link",json!({"id":summary.id,"loginID":login,"expectedRevision":inspection.revision}),cancel)?;
                            let updated: Summary = serde_json::from_value(
                                value
                                    .pointer("/item/summary")
                                    .cloned()
                                    .ok_or(Failure::Protocol)?,
                            )
                            .map_err(|_| Failure::Protocol)?;
                            let result = Envelope::parse(value, &updated)?;
                            if !result.item.summary.id.eq_ignore_ascii_case(&summary.id)
                                || updated.category != summary.category
                                || updated
                                    .linked_login_id
                                    .as_deref()
                                    .map(str::to_ascii_lowercase)
                                    != login.as_deref().map(str::to_ascii_lowercase)
                            {
                                return Err(Failure::Protocol);
                            }
                            Event::Linked(
                                token,
                                list_rows(&mut pipe, methods, cancel)
                                    .map_err(|_| Failure::SaveUncertain)?,
                            )
                        }
                        Action::Refresh(token) => {
                            Event::Rows(token, list_rows(&mut pipe, methods, cancel)?)
                        }
                        Action::Search(token, query) => {
                            if !methods.contains(&json!("record.search")) {
                                return Err(Failure::Unsupported);
                            }
                            chain_engine::record::search::validate(&query)
                                .map_err(|_| Failure::InvalidInput)?;
                            let rows = wire::summaries(pipe.request(
                                "record.search",
                                json!({"query":query}),
                                cancel,
                            )?)?;
                            let mut ids = std::collections::HashSet::new();
                            if rows.len() > 1000
                                || rows.iter().any(|r| {
                                    !r.is_active()
                                        || !ids.insert(r.id.to_ascii_lowercase())
                                })
                            {
                                return Err(Failure::Protocol);
                            }
                            Event::Searched(token, query, rows)
                        }
                        Action::RevocationPlan(token, agent) => {
                            if !methods.contains(&json!("grant.revocationPlan")) {
                                return Err(Failure::Unsupported);
                            }
                            if !chain_engine::policy::valid_agent(agent.as_bytes()) {
                                return Err(Failure::InvalidInput);
                            }
                            let plan = pipe.request(
                                "grant.revocationPlan",
                                json!({"agent":agent}),
                                cancel,
                            )?;
                            Event::RevocationPlan(token, RevocationPlan::parse(&plan, &agent)?)
                        }
                        Action::RevokeAgent(token, plan) => {
                            if !methods.contains(&json!("grant.revokeAgent")) {
                                return Err(Failure::Unsupported);
                            }
                            let receipt = pipe.request(
                                "grant.revokeAgent",
                                json!({"agent":plan.agent,"expectedRevision":plan.revision,"includeAnyAgent":plan.shared > 0}),
                                cancel,
                            )?;
                            Event::AgentRevoked(
                                token,
                                RevocationReceipt::parse(&receipt, &plan.agent)?,
                            )
                        }
                        Action::PrepareMfa(token, login, source) => {
                            if login.category != chain_engine::policy::Category::Login {
                                return Err(Failure::InvalidInput);
                            }
                            let (method, params, secret_uri) = match source {
                                MfaSource::Uri(uri) => {
                                    ("totp.parse", json!({"uri":uri}), Some(uri))
                                }
                                MfaSource::Qr(path) => {
                                    let path = path
                                        .to_str()
                                        .filter(|p| p.starts_with('/') && p.len() <= 1024)
                                        .ok_or(Failure::InvalidInput)?
                                        .to_owned();
                                    ("totp.decodeQR", json!({"path":path}), None)
                                }
                            };
                            if !methods.contains(&json!(method)) {
                                return Err(Failure::Unsupported);
                            }
                            let value = pipe.request(method, params, cancel)?;
                            let summary: Summary = serde_json::from_value(
                                value
                                    .pointer("/item/summary")
                                    .cloned()
                                    .ok_or(Failure::Protocol)?,
                            )
                            .map_err(|_| Failure::Protocol)?;
                            if summary.category != chain_engine::policy::Category::Totp {
                                return Err(Failure::Protocol);
                            }
                            let draft = Envelope::parse(value, &summary)?.item;
                            let text =
                                |key: &str| draft.fields.get(key).cloned().unwrap_or_default();
                            Event::MfaReady(
                                token,
                                login,
                                PreparedMfa {
                                    issuer: text("issuer"),
                                    account: text("account"),
                                    secret: match secret_uri {
                                        Some(uri) => PreparedSecret::Uri(uri),
                                        None => PreparedSecret::Draft(Box::new(draft)),
                                    },
                                },
                            )
                        }
                        Action::AddMfa(token, login, prepared, id) => {
                            if !wire::valid_uuid(&id) || !methods.contains(&json!("record.inspect"))
                            {
                                return Err(Failure::InvalidInput);
                            }
                            // The login must still exist unchanged as a login.
                            let current = wire::Inspection::parse(
                                pipe.request("record.inspect", json!({"id":login.id}), cancel)?,
                                &login,
                            )?;
                            if current.item.revision != login.revision
                                || current.item.updated_at != login.updated_at
                            {
                                return Err(Failure::Conflict);
                            }
                            let label = otp_label(&login.label);
                            let parse = |value: Value| -> Result<Envelope, Failure> {
                                let summary: Summary = serde_json::from_value(
                                    value
                                        .pointer("/item/summary")
                                        .cloned()
                                        .ok_or(Failure::Protocol)?,
                                )
                                .map_err(|_| Failure::Protocol)?;
                                if !summary.id.eq_ignore_ascii_case(&id)
                                    || summary.category != chain_engine::policy::Category::Totp
                                    || summary.label != label
                                {
                                    return Err(Failure::Protocol);
                                }
                                Ok(Envelope::parse(value, &summary)?)
                            };
                            let linked_to_login = |envelope: &Envelope| {
                                envelope
                                    .item
                                    .summary
                                    .linked_login_id
                                    .as_deref()
                                    .is_some_and(|l| l.eq_ignore_ascii_case(&login.id))
                            };
                            let linked = match prepared.secret {
                                PreparedSecret::Uri(uri) => {
                                    if !methods.contains(&json!("totp.import")) {
                                        return Err(Failure::Unsupported);
                                    }
                                    // One write: the record is created already linked.
                                    let saved = parse(pipe.request(
                                        "totp.import",
                                        json!({"id":id,"label":label,"uri":uri,"loginID":login.id}),
                                        cancel,
                                    )?)?;
                                    if !linked_to_login(&saved) {
                                        return Err(Failure::SaveUncertain);
                                    }
                                    true
                                }
                                PreparedSecret::Draft(mut draft) => {
                                    if !methods.contains(&json!("record.create"))
                                        || !methods.contains(&json!("totp.link"))
                                    {
                                        return Err(Failure::Unsupported);
                                    }
                                    draft.summary.label = label.clone();
                                    let created = parse(pipe.request(
                                        "record.create",
                                        json!({"id":id,"record":draft.replacement()}),
                                        cancel,
                                    )?)?;
                                    if created.item.fields != draft.fields {
                                        return Err(Failure::SaveUncertain);
                                    }
                                    // Second write; a failure leaves a saved, unlinked
                                    // authenticator that the owner is told about.
                                    pipe.request(
                                        "totp.link",
                                        json!({"id":id,"loginID":login.id,"expectedRevision":created.revision}),
                                        cancel,
                                    )
                                    .ok()
                                    .and_then(|value| parse(value).ok())
                                    .is_some_and(|linked| linked_to_login(&linked))
                                }
                            };
                            Event::MfaAdded(
                                token,
                                list_rows(&mut pipe, methods, cancel)
                                    .map_err(|_| Failure::SaveUncertain)?,
                                linked,
                            )
                        }
                        Action::DeleteVault(token) => {
                            if !methods.contains(&json!("vault.delete")) {
                                return Err(Failure::Unsupported);
                            }
                            if pipe.request("vault.delete", json!({}), cancel)?
                                != json!({"deleted":true})
                            {
                                return Err(Failure::Protocol);
                            }
                            Event::VaultDeleted(token)
                        }
                        Action::WifiQr(token, summary, path) => {
                            if !methods.contains(&json!("wifi.qr"))
                                || !methods.contains(&json!("record.inspect"))
                            {
                                return Err(Failure::Unsupported);
                            }
                            if summary.category != chain_engine::policy::Category::Wifi {
                                return Err(Failure::InvalidInput);
                            }
                            let inspection = wire::Inspection::parse(
                                pipe.request("record.inspect", json!({"id":summary.id}), cancel)?,
                                &summary,
                            )?;
                            let value = pipe.request(
                                "wifi.qr",
                                json!({"id":summary.id,"expectedRevision":inspection.revision}),
                                cancel,
                            )?;
                            let (lines, png) = wifi_symbol(&value)?;
                            match path {
                                Some(path) => {
                                    write_private_new(&path, &png)?;
                                    Event::WifiExported(token)
                                }
                                None => Event::WifiQr(token, summary, lines),
                            }
                        }
                        Action::Activity(token) => {
                            if !methods.contains(&json!("audit.list")) {
                                return Err(Failure::Unsupported);
                            }
                            let response =
                                pipe.request("audit.list", json!({"limit": 100}), cancel)?;
                            let rows = response
                                .as_array()
                                .filter(|r| r.len() <= 100)
                                .ok_or(Failure::Protocol)?;
                            let lines = rows
                                .iter()
                                .map(|row| {
                                    let text = |key| {
                                        row.get(key)
                                            .and_then(Value::as_str)
                                            .filter(|s| s.len() <= 256)
                                            .ok_or(Failure::Protocol)
                                    };
                                    Ok(format!(
                                        "{}  {}  {}  {}",
                                        text("time")?,
                                        text("actor")?,
                                        text("operation")?,
                                        text("outcome")?
                                    ))
                                })
                                .collect::<Result<Vec<_>, Failure>>()?;
                            Event::Activity(token, lines)
                        }
                        Action::Health(token) => {
                            if !methods.contains(&json!("security.check")) {
                                return Err(Failure::Unsupported);
                            }
                            Event::Health(
                                token,
                                Health::parse(&pipe.request(
                                    "security.check",
                                    json!({}),
                                    cancel,
                                )?)?,
                            )
                        }
                        Action::Deleted(token, summary) => {
                            if !methods.contains(&json!("trash.inspect")) {
                                return Err(Failure::Unsupported);
                            }
                            let revision = summary.revision.as_ref().ok_or(Failure::Unsupported)?;
                            let value = pipe.request(
                                "trash.inspect",
                                json!({"id":summary.id,"expectedRevision":revision.to_ascii_lowercase()}),
                                cancel,
                            )?;
                            Event::Deleted(token, wire::Deleted::parse(value, &summary)?)
                        }
                        Action::PrepareRecoveryUse(token, summary) => {
                            if summary.category != chain_engine::policy::Category::RecoveryCode
                                || !["record.inspect", "record.get", "recoveryCode.use"]
                                    .iter()
                                    .all(|m| methods.contains(&json!(m)))
                            {
                                return Err(Failure::Unsupported);
                            }
                            let value =
                                pipe.request("record.inspect", json!({"id": summary.id}), cancel)?;
                            Event::RecoveryReady(token, wire::Inspection::parse(value, &summary)?)
                        }
                        Action::UseRecovery(token, summary, revision) => {
                            if summary.category != chain_engine::policy::Category::RecoveryCode
                                || !methods.contains(&json!("recoveryCode.use"))
                            {
                                return Err(Failure::Unsupported);
                            }
                            let receipt = pipe.request(
                                "recoveryCode.use",
                                json!({"id": summary.id, "expectedRevision": revision}),
                                cancel,
                            )?;
                            let value = pipe
                                .request("record.get", json!({"id": summary.id}), cancel)
                                .map_err(|_| Failure::SaveUncertain)?;
                            let used = verified_recovery(receipt, value, &summary, &revision)
                                .map_err(|_| Failure::SaveUncertain)?;
                            let rows = list_rows(&mut pipe, methods, cancel)
                                .map_err(|_| Failure::SaveUncertain)?;
                            if !rows.iter().any(|row| {
                                row.id.eq_ignore_ascii_case(&used.item.id)
                                    && row.revision == used.item.revision
                                    && row.updated_at == used.item.updated_at
                                    && row.category == used.item.category
                                    && row.label == used.item.label
                                    && row.created_at == used.item.created_at
                                    && row.storage_policy == used.item.storage_policy
                            }) {
                                return Err(Failure::SaveUncertain);
                            }
                            Event::RecoveryUsed(token, used, rows)
                        }
                        Action::PrepareDelete(token, summary) => {
                            if !methods.contains(&json!("record.inspect"))
                                || !methods.contains(&json!("trash.move"))
                            {
                                return Err(Failure::Unsupported);
                            }
                            let value =
                                pipe.request("record.inspect", json!({"id":summary.id}), cancel)?;
                            Event::DeleteReady(token, wire::Inspection::parse(value, &summary)?)
                        }
                        Action::Trash(token, summary, revision, operation) => {
                            let method = match operation {
                                TrashOperation::Archive => "archive.move",
                                TrashOperation::Unarchive => "archive.restore",
                                TrashOperation::Move => "trash.move",
                                TrashOperation::Restore(_) => "trash.restore",
                                TrashOperation::Purge => "trash.purge",
                            };
                            if !methods.contains(&json!(method)) {
                                return Err(Failure::Unsupported);
                            }
                            let value = pipe.request(
                                method,
                                json!({"id":summary.id,"expectedRevision":revision.to_ascii_lowercase()}),
                                cancel,
                            )?;
                            let updated = match operation {
                                TrashOperation::Purge => {
                                    if value
                                        != json!({"permanentlyDeleted":summary.id.to_ascii_lowercase()})
                                    {
                                        return Err(Failure::Protocol);
                                    }
                                    None
                                }
                                TrashOperation::Move | TrashOperation::Restore(_)
                                | TrashOperation::Archive | TrashOperation::Unarchive => {
                                    let updated: Summary = serde_json::from_value(
                                        value.get("item").cloned().ok_or(Failure::Protocol)?,
                                    )
                                    .map_err(|_| Failure::Protocol)?;
                                    updated.validate()?;
                                    use chain_engine::policy::Category;
                                    let correct_category = match operation {
                                        TrashOperation::Restore(category) => updated.category == category,
                                        TrashOperation::Archive => summary.is_active() && updated.category == Category::Archived,
                                        TrashOperation::Unarchive => summary.category == Category::Archived && updated.is_active(),
                                        _ => updated.category == Category::Deleted,
                                    };
                                    if !updated.id.eq_ignore_ascii_case(&summary.id)
                                        || !correct_category
                                        || updated.storage_policy != summary.storage_policy
                                        || updated.created_at != summary.created_at
                                        || updated.label != summary.label
                                        || updated.linked_login_id.is_some()
                                        || updated.revision == summary.revision
                                        || updated.revision.is_none()
                                    {
                                        return Err(Failure::Protocol);
                                    }
                                    if matches!(operation, TrashOperation::Move) {
                                        wire::Deleted::parse(value, &updated)?;
                                    }
                                    Some(updated)
                                }
                            };
                            // A verified receipt plus a fresh list is required before reporting success.
                            let rows = list_rows(&mut pipe, methods, cancel)
                                .map_err(|_| Failure::SaveUncertain)?;
                            let current =
                                rows.iter().find(|r| r.id.eq_ignore_ascii_case(&summary.id));
                            match (updated, current) {
                                (None, None) => {}
                                (Some(expected), Some(current))
                                    if expected.revision == current.revision
                                        && expected.category == current.category => {}
                                _ => return Err(Failure::SaveUncertain),
                            }
                            Event::Trashed(token, rows, operation)
                        }
                        Action::Reveal(token, summary) => {
                            if summary.category == chain_engine::policy::Category::Totp {
                                return Err(Failure::Protocol);
                            }
                            let result =
                                pipe.request("record.get", json!({"id":summary.id}), cancel)?;
                            let envelope = Envelope::parse(result, &summary)?;
                            if summary.category == chain_engine::policy::Category::RecoveryCode
                                && envelope.item.fields.get("state").map(String::as_str)
                                    != Some("used")
                            {
                                return Err(Failure::Unsupported);
                            }
                            Event::Record(token, envelope)
                        }
                        Action::Present(token, summary) => {
                            if !methods.contains(&json!("record.present")) {
                                return Err(Failure::Unsupported);
                            }
                            let value =
                                pipe.request("record.present", json!({"id":summary.id}), cancel)?;
                            Event::Presented(token, wire::Presentation::parse(value, &summary)?)
                        }
                        Action::Edit(token, summary) => {
                            let value =
                                pipe.request("record.get", json!({"id":summary.id}), cancel)?;
                            Event::Editing(token, Envelope::parse(value, &summary)?)
                        }
                        Action::EditPassword(token, previous, expected, password) => {
                            let value = pipe.request("record.password.edit", json!({"id":previous.id,"expectedRevision":expected,"password":password}), cancel)?;
                            let saved: Summary =
                                serde_json::from_value(value).map_err(|_| Failure::Protocol)?;
                            saved.validate()?;
                            if !saved.id.eq_ignore_ascii_case(&previous.id)
                                || saved.category != previous.category
                                || saved.label != previous.label
                                || saved.created_at != previous.created_at
                                || saved.storage_policy != previous.storage_policy
                                || saved.linked_login_id != previous.linked_login_id
                                || wire::timestamp(&saved.updated_at)?
                                    < wire::timestamp(&previous.updated_at)?
                                || saved
                                    .revision
                                    .as_ref()
                                    .is_none_or(|r| r.eq_ignore_ascii_case(&expected))
                            {
                                return Err(Failure::Protocol);
                            }
                            Event::Saved(token, saved)
                        }
                        Action::Save(token, envelope) => {
                            Event::Saved(token, save(&mut pipe, &envelope, cancel)?)
                        }
                        Action::SetTags(token, summary, tags) => {
                            chain_engine::record::edit::validate_tags(&tags)
                                .map_err(|_| Failure::InvalidInput)?;
                            let value =
                                pipe.request("record.get", json!({"id":summary.id}), cancel)?;
                            let mut envelope = Envelope::parse(value, &summary)?;
                            envelope.item.tags = tags;
                            Event::Saved(token, save(&mut pipe, &envelope, cancel)?)
                        }
                        Action::ExportAttachment(token, summary, field, path) => {
                            let value =
                                pipe.request("record.get", json!({"id":summary.id}), cancel)?;
                            let envelope = Envelope::parse(value, &summary)?;
                            if envelope.item.field_type(&field)
                                != chain_engine::policy::FieldType::Attachment
                            {
                                return Err(Failure::InvalidInput);
                            }
                            let raw = envelope
                                .item
                                .fields
                                .get(&field)
                                .ok_or(Failure::InvalidInput)?;
                            let (name, data) = chain_engine::record::validate::attachment(raw)
                                .map_err(|_| Failure::Protocol)?;
                            let name = chain_engine::record::presentation::share_filename(&name)
                                .map_err(|_| Failure::InvalidInput)?;
                            status(&pipe.request("session.status", json!({}), cancel)?)?;
                            write_private_new(&path, &data)?;
                            Event::Exported(token, name, data.len())
                        }
                        Action::DecodeQr(token, path) => {
                            if !methods.contains(&json!("totp.decodeQR")) {
                                return Err(Failure::Unsupported);
                            }
                            let path = path
                                .to_str()
                                .filter(|p| p.starts_with('/') && p.len() <= 1024)
                                .ok_or(Failure::InvalidInput)?;
                            let value =
                                pipe.request("totp.decodeQR", json!({"path":path}), cancel)?;
                            let summary: Summary = serde_json::from_value(
                                value
                                    .pointer("/item/summary")
                                    .cloned()
                                    .ok_or(Failure::Protocol)?,
                            )
                            .map_err(|_| Failure::Protocol)?;
                            if summary.category != chain_engine::policy::Category::Totp {
                                return Err(Failure::Protocol);
                            }
                            Event::ParsedOtp(token, Envelope::parse(value, &summary)?.item)
                        }
                        Action::RenameVault(token, name) => {
                            if !methods.contains(&json!("vault.rename"))
                                || !methods.contains(&json!("vault.list"))
                            {
                                return Err(Failure::Unsupported);
                            }
                            let renamed =
                                pipe.request("vault.rename", json!({"name":name}), cancel)?;
                            if renamed.get("name") != Some(&json!(name))
                                || !renamed
                                    .get("id")
                                    .and_then(Value::as_str)
                                    .is_some_and(|i| i.eq_ignore_ascii_case(&config.vault))
                            {
                                return Err(Failure::Protocol);
                            }
                            Event::Renamed(
                                token,
                                name,
                                named_rows(
                                    &pipe.request("vault.list", json!({}), cancel)?,
                                    64,
                                    128,
                                )?,
                            )
                        }
                        Action::CreateGrant(token, summary, request) => {
                            if !methods.contains(&json!("grant.create"))
                                || !methods.contains(&json!("grant.list"))
                            {
                                return Err(Failure::Unsupported);
                            }
                            let mut params = json!({
                                "audience": if request.agent.is_some() { "exact" } else { "anyAgent" },
                                "lifetime": if request.ttl_seconds.is_some() { "temporary" } else { "untilRevoked" },
                                "approval": if request.on_use { "onUse" } else { "automatic" },
                                "itemIDs": [summary.id.to_ascii_lowercase()],
                                "fields": request.fields,
                            });
                            if let Some(agent) = &request.agent {
                                params["agent"] = json!(agent);
                            }
                            if let Some(ttl) = request.ttl_seconds {
                                params["ttlSeconds"] = json!(ttl);
                            }
                            let created =
                                GrantView::parse(pipe.request("grant.create", params, cancel)?)?;
                            let grants = grant_views(
                                pipe.request("grant.list", json!({}), cancel)?,
                                &summary.id,
                            )?;
                            if !grants.iter().any(|g| g.id == created.id) {
                                return Err(Failure::Protocol);
                            }
                            Event::Grants(token, summary, grants)
                        }
                        Action::Vaults(token) => {
                            if !methods.contains(&json!("vault.list")) {
                                return Err(Failure::Unsupported);
                            }
                            Event::Vaults(
                                token,
                                named_rows(
                                    &pipe.request("vault.list", json!({}), cancel)?,
                                    64,
                                    128,
                                )?,
                            )
                        }
                        Action::Projects(token) => {
                            let value = pipe.request("folder.list", json!({}), cancel)?;
                            Event::Projects(token, ProjectCatalog::parse(value)?)
                        }
                        Action::File(token, job, password) => {
                            job.run(token, password, &mut pipe, cancel)?
                        }
                        Action::SaveProjects(token, catalog) => {
                            let value = pipe.request("folder.replace", json!({"folders": catalog.folders, "expectedRevision":catalog.revision}), cancel)?;
                            let saved = ProjectCatalog::parse(value)?;
                            if saved.folders != catalog.folders {
                                return Err(Failure::Protocol);
                            }
                            Event::Projects(token, saved)
                        }
                        Action::Folders(token, summary) => {
                            if !methods.contains(&json!("folder.list"))
                                || !methods.contains(&json!("record.inspect"))
                            {
                                return Err(Failure::Unsupported);
                            }
                            let catalog = pipe.request("folder.list", json!({}), cancel)?;
                            let folders = named_rows(
                                catalog.get("folders").ok_or(Failure::Protocol)?,
                                64,
                                128,
                            )?;
                            let inspection = wire::Inspection::parse(
                                pipe.request("record.inspect", json!({"id":summary.id}), cancel)?,
                                &summary,
                            )?;
                            Event::Folders(token, summary, folders, inspection.revision)
                        }
                        Action::Assign(token, summary, folder, revision) => {
                            if !methods.contains(&json!("folder.assign")) {
                                return Err(Failure::Unsupported);
                            }
                            let receipt = pipe.request(
                                "folder.assign",
                                json!({"id":summary.id,"folderID":folder,"expectedRevision":revision.to_ascii_lowercase()}),
                                cancel,
                            )?;
                            let saved = receipt
                                .pointer("/item/summary/id")
                                .and_then(Value::as_str)
                                .ok_or(Failure::Protocol)?;
                            if !saved.eq_ignore_ascii_case(&summary.id) {
                                return Err(Failure::Protocol);
                            }
                            Event::Assigned(token, list_rows(&mut pipe, methods, cancel)?)
                        }
                        Action::Favorite(token, summary) => {
                            if !methods.contains(&json!("favorite.get"))
                                || !methods.contains(&json!("favorite.set"))
                            {
                                return Err(Failure::Unsupported);
                            }
                            let current =
                                pipe.request("favorite.get", json!({"id":summary.id}), cancel)?;
                            let favorite = current
                                .get("favorite")
                                .and_then(Value::as_bool)
                                .ok_or(Failure::Protocol)?;
                            let revision = current
                                .get("revision")
                                .and_then(Value::as_str)
                                .ok_or(Failure::Protocol)?;
                            let saved = pipe.request(
                                "favorite.set",
                                json!({"id":summary.id,"favorite":!favorite,"expectedRevision":revision}),
                                cancel,
                            )?;
                            let id = saved
                                .pointer("/item/id")
                                .and_then(Value::as_str)
                                .ok_or(Failure::Protocol)?;
                            if !id.eq_ignore_ascii_case(&summary.id)
                                || saved.get("favorite") != Some(&json!(!favorite))
                            {
                                return Err(Failure::Protocol);
                            }
                            Event::Favorited(
                                token,
                                summary.id.to_ascii_lowercase(),
                                !favorite,
                                list_rows(&mut pipe, methods, cancel)?,
                            )
                        }
                        Action::Grants(token, summary) => {
                            if !methods.contains(&json!("grant.list")) {
                                return Err(Failure::Unsupported);
                            }
                            let grants = grant_views(
                                pipe.request("grant.list", json!({}), cancel)?,
                                &summary.id,
                            )?;
                            Event::Grants(token, summary, grants)
                        }
                        Action::RevokeGrant(token, summary, grant) => {
                            if !methods.contains(&json!("grant.revokeReviewed"))
                                || !methods.contains(&json!("grant.list"))
                            {
                                return Err(Failure::Unsupported);
                            }
                            let receipt = pipe.request(
                                "grant.revokeReviewed",
                                json!({"expected":grant.raw}),
                                cancel,
                            )?;
                            if receipt.get("revoked") != Some(&json!(true)) {
                                return Err(Failure::Protocol);
                            }
                            let grants = grant_views(
                                pipe.request("grant.list", json!({}), cancel)?,
                                &summary.id,
                            )?;
                            if grants.iter().any(|g| g.id == grant.id) {
                                return Err(Failure::Conflict);
                            }
                            Event::Grants(token, summary, grants)
                        }
                        Action::Inspect(token, summary) => {
                            if !methods.contains(&json!("record.inspect")) {
                                return Err(Failure::Unsupported);
                            }
                            let value =
                                pipe.request("record.inspect", json!({"id":summary.id}), cancel)?;
                            Event::Inspected(token, wire::Inspection::parse(value, &summary)?)
                        }
                        Action::Copy(token, summary, field, revision) => {
                            if !methods.contains(&json!("field.copy")) {
                                return Err(Failure::Unsupported);
                            }
                            let value = pipe.request(
                                "field.copy",
                                json!({"id":summary.id,"field":field,"expectedRevision":revision.to_ascii_lowercase()}),
                                cancel,
                            )?;
                            let now = SystemTime::now()
                                .duration_since(UNIX_EPOCH)
                                .map_err(|_| Failure::Protocol)?
                                .as_secs_f64();
                            let (copied, expires) = wire::CopyValue::parse(value, &field, now)?;
                            status(&pipe.request("session.status", json!({}), cancel)?)?;
                            Event::Copied(
                                token,
                                Lease::start(&config, copied.value, expires, cancel)?,
                                expires,
                            )
                        }
                        Action::Code(token, summary) => {
                            let mut params = json!({"id":summary.id});
                            if let Some(revision) = summary.revision {
                                params["expectedRevision"] = json!(revision.to_ascii_lowercase());
                            }
                            let value = pipe.request("totp.get", params, cancel)?;
                            status(&pipe.request("session.status", json!({}), cancel)?)?;
                            let now = SystemTime::now()
                                .duration_since(UNIX_EPOCH)
                                .map_err(|_| Failure::Protocol)?
                                .as_secs_f64();
                            let (code, expires) = Otp::parse(value, now)?;
                            Event::Code(token, code, expires)
                        }
                    })
                })();
                let event = match operation {
                    Ok(event) => event,
                    Err(
                        error @ (Failure::Conflict
                        | Failure::InvalidInput
                        | Failure::InvalidField(_)
                        | Failure::Unsupported),
                    ) => Event::Failed(token, error),
                    Err(error) => {
                        return Err(if saving {
                            Failure::SaveUncertain
                        } else {
                            error
                        })
                    }
                };
                let verified = pipe
                    .request("session.status", json!({}), cancel)
                    .and_then(|v| status(&v));
                verified.map_err(|e| if saving { Failure::SaveUncertain } else { e })?;
                if cancel.load(Ordering::Acquire) {
                    return Err(Failure::Cancelled);
                }
                sender.try_send(event).map_err(|_| Failure::Cancelled)?;
            }
            Err(mpsc::RecvTimeoutError::Timeout) => {}
            Err(mpsc::RecvTimeoutError::Disconnected) => return Err(Failure::Cancelled),
        }
    }
}

#[cfg(test)]
mod tests {
    #[test]
    fn a_helper_that_stops_while_starting_is_named_by_its_code_only() {
        let audit =
            br#"{"error":{"code":"auditFailure","message":"synthetic","mayHaveCommitted":false}}"#;
        assert_eq!(startup_failure(audit), Failure::AuditFolder);
        assert!(Failure::AuditFolder.message().contains("chmod 700"));
        for other in [
            &br#"{"error":{"code":"storageFailure"}}"#[..],
            b"",
            b"chain: auditFailure; not json",
            b"\x1b]52;c;synthetic\x07",
        ] {
            assert_eq!(startup_failure(other), Failure::Unavailable);
        }
    }

    use super::*;
    #[test]
    fn uncertain_write_receipts_never_become_retryable_validation_errors() {
        for (value, expected) in [
            (json!(true), Failure::SaveUncertain),
            (json!("true"), Failure::Protocol),
        ] {
            let frame = json!({"jsonrpc":"2.0","id":1,"error":{"data":{"code":"invalidInput","mayHaveCommitted":value}}});
            assert_eq!(
                response(&serde_json::to_vec(&frame).unwrap(), 1),
                Err(expected)
            );
        }
    }
    #[test]
    fn validation_errors_name_only_known_fields_and_never_helper_text() {
        let failure = |field: Value| {
            let frame = json!({"jsonrpc":"2.0","id":1,"error":{"data":{"code":"invalidInput","mayHaveCommitted":false,"field":field}}});
            response(&serde_json::to_vec(&frame).unwrap(), 1).unwrap_err()
        };
        assert_eq!(
            failure(json!("expiry")),
            Failure::InvalidField(Field::Expiry)
        );
        assert_eq!(
            failure(json!("expiry")).message(),
            "Check the expiry (MM/YYYY). Nothing was retried."
        );
        for field in [
            json!("synthetic-secret-value"),
            json!("password\u{1b}]52;c;"),
            json!("Password"),
            json!(7),
            json!(null),
            json!({"name":"password"}),
        ] {
            assert_eq!(failure(field), Failure::InvalidInput);
        }
        let frame = json!({"jsonrpc":"2.0","id":1,"error":{"data":{"code":"conflict","mayHaveCommitted":false,"field":"password"}}});
        assert_eq!(
            response(&serde_json::to_vec(&frame).unwrap(), 1),
            Err(Failure::Conflict)
        );
        for name in ["label", "password", "url", "ssid", "securityCode", "period"] {
            assert_eq!(Field::from_wire(name).map(Field::wire), Some(name));
        }
    }
    #[test]
    fn rpc_ids_envelopes_and_duplicate_keys_fail_closed() {
        assert_eq!(
            response(br#"{"jsonrpc":"2.0","id":1,"result":{}}"#, 1).unwrap(),
            json!({})
        );
        for bytes in [
            br#"{"jsonrpc":"2.0","id":2,"result":{}}"#.as_slice(),
            br#"{"jsonrpc":"2.0","id":1,"result":{},"error":{}}"#,
            br#"{"jsonrpc":"2.0","id":1,"result":{},"result":{}}"#,
            br#"{"jsonrpc":"2.0","id":1,"result":{},"unknown":true}"#,
            br#"{"jsonrpc":"2.0","id":1}"#,
        ] {
            assert!(response(bytes, 1).is_err());
        }
    }
    #[test]
    fn recovery_receipt_requires_matching_code_identity_and_used_readback() {
        let previous = json!({"id":"00000000-0000-0000-0000-000000000100","label":"Synthetic recovery","category":"recovery-code","createdAt":"2026-01-01T00:00:00Z","updatedAt":"2026-01-01T00:00:00Z","revision":"00000000-0000-0000-0000-000000000200"});
        let expected: Summary = serde_json::from_value(previous.clone()).unwrap();
        let mut updated = previous;
        updated["revision"] = json!("00000000-0000-0000-0000-000000000201");
        let code = "synthetic-cafe\u{301}";
        let receipt = json!({"code":code,"state":"used"});
        let saved = json!({"revision":updated["revision"],"item":{"schemaVersion":1,"summary":updated,"fields":{"value":code,"state":"used"},"tags":[]}});
        let revision = expected.revision.as_deref().unwrap();
        assert_eq!(
            verified_recovery(receipt.clone(), saved.clone(), &expected, revision)
                .unwrap()
                .code,
            code
        );
        for pointer in ["/code", "/state"] {
            let mut bad = receipt.clone();
            *bad.pointer_mut(pointer).unwrap() = json!("synthetic-wrong");
            assert!(verified_recovery(bad, saved.clone(), &expected, revision).is_err());
        }
        let mut extra = receipt.clone();
        extra["unrecognized"] = json!(true);
        assert!(verified_recovery(extra, saved.clone(), &expected, revision).is_err());
        for (pointer, value) in [
            ("/item/fields/value", json!("synthetic-café")),
            ("/item/fields/state", json!("available")),
            (
                "/item/summary/id",
                json!("00000000-0000-0000-0000-000000000102"),
            ),
            ("/item/summary/category", json!("login")),
            ("/item/summary/label", json!("Different")),
            ("/revision", json!(revision)),
        ] {
            let mut bad = saved.clone();
            *bad.pointer_mut(pointer).unwrap() = value;
            assert!(verified_recovery(receipt.clone(), bad, &expected, revision).is_err());
        }
        for bad_code in [
            "".into(),
            " ".into(),
            "synthetic-\ncode".into(),
            "x".repeat(1025),
        ] {
            let mut bad = saved.clone();
            bad["item"]["fields"]["value"] = json!(bad_code);
            assert!(verified_recovery(
                json!({"code":bad_code,"state":"used"}),
                bad,
                &expected,
                revision
            )
            .is_err());
        }
    }
    #[test]
    fn errors_never_return_untrusted_helper_messages() {
        assert_eq!(response(br#"{"jsonrpc":"2.0","id":1,"error":{"data":{"code":"conflict","message":"synthetic-secret"}}}"#,1),Err(Failure::Conflict));
        let error = response(
            br#"{"jsonrpc":"2.0","id":1,"error":{"data":{"code":"synthetic-secret"}}}"#,
            1,
        )
        .unwrap_err();
        assert!(!error.message().contains("synthetic-secret"));
    }
    #[test]
    fn session_limits_cannot_extend_native_policy() {
        for idle in [60, 120, 300, 600, 900, 1800, 3600] {
            assert!(status(
                &json!({"locked":false,"idleTimeoutSeconds":idle,"maximumSessionSeconds":3600})
            )
            .is_ok());
        }
        for value in [
            json!({"locked":true}),
            json!({"locked":false}),
            json!({"locked":false,"idleTimeoutSeconds":301,"maximumSessionSeconds":3600}),
            json!({"locked":false,"idleTimeoutSeconds":1801,"maximumSessionSeconds":3600}),
            json!({"locked":false,"idleTimeoutSeconds":3600,"maximumSessionSeconds":3601}),
            json!({"locked":false,"idleTimeoutSeconds":0,"maximumSessionSeconds":3600}),
        ] {
            assert!(status(&value).is_err());
        }
    }
}
