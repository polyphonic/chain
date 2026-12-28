//! Encrypted, device-local Chain receipts. The trusted host supplies a private
//! local directory and a per-vault device key from its protected key store.
#[cfg(target_vendor = "apple")]
mod apple;
#[cfg(target_vendor = "apple")]
pub use apple::check_file_acl;
#[cfg(target_vendor = "apple")]
mod enrollment;
mod ffi;
#[cfg(target_vendor = "apple")]
mod key_catalog;
#[cfg(target_vendor = "apple")]
pub use key_catalog::open_document_history;
pub mod owner;
mod replication;
mod store;

use chain_engine::authz::{AuditEvent, AUDIT_OPERATIONS};
use chain_engine::policy::valid_agent;
use std::{error, fmt};
pub use store::{AuditStore, Cursor, Page, Row};
use uuid::Uuid;

#[cfg(windows)]
mod edits;
#[cfg(windows)]
pub use edits::Edit;

/// Classified errors only. Never return database contents, SQL parameters or keys.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Error {
    Invalid,
    Missing,
    Exists,
    UnsafeLocation,
    Unavailable,
    WrongStore,
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "audit store: {self:?}")
    }
}
impl error::Error for Error {}

impl From<rusqlite::Error> for Error {
    fn from(_: rusqlite::Error) -> Self {
        Self::Unavailable
    }
}

/// Metadata for an observed Chain action. Only names/identifiers enter the store.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq, serde::Serialize, serde::Deserialize)]
pub enum Action {
    #[default]
    Operation,
    LiveCode,
    PreviewAttachment,
    ShareAttachment,
    AgentList,
    AgentRead,
    AgentAudit,
    #[cfg(windows)]
    Edit(Edit),
}

impl Action {
    pub fn name(self) -> &'static str {
        match self {
            Self::Operation => "operation",
            Self::LiveCode => "liveCode",
            Self::PreviewAttachment => "attachmentPreview",
            Self::ShareAttachment => "attachmentShare",
            Self::AgentList => "chain_list",
            Self::AgentRead => "chain_read",
            Self::AgentAudit => "chain_audit",
            #[cfg(windows)]
            Self::Edit(edit) => edit.name(),
        }
    }

    fn decode(name: &str) -> Result<Self, Error> {
        #[cfg(windows)]
        if let Some(edit) = Edit::parse(name) {
            return Ok(Self::Edit(edit));
        }
        [
            Self::Operation,
            Self::LiveCode,
            Self::PreviewAttachment,
            Self::ShareAttachment,
            Self::AgentList,
            Self::AgentRead,
            Self::AgentAudit,
        ]
        .into_iter()
        .find(|action| action.name() == name)
        .ok_or(Error::WrongStore)
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, serde::Serialize, serde::Deserialize)]
pub enum Approval {
    Automatic,
    OnUse,
}
#[derive(Clone, Debug, Default, Eq, PartialEq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Details {
    pub action: Action,
    pub fields: Vec<String>,
    pub grant: Option<Uuid>,
    pub approval: Option<Approval>,
}

impl Details {
    pub fn for_event(event: &AuditEvent) -> Self {
        let action = match (event.actor.starts_with("agent:"), event.operation.as_str()) {
            (true, "read") => Action::AgentRead,
            (true, "list") => Action::AgentList,
            (true, "audit") => Action::AgentAudit,
            _ => Action::Operation,
        };
        Self {
            action,
            ..Self::default()
        }
    }
}

fn valid_actor(actor: &str) -> bool {
    actor == "human"
        || actor
            .strip_prefix("agent:")
            .is_some_and(|a| valid_agent(a.as_bytes()))
}

fn valid_outcome(outcome: &str) -> bool {
    matches!(
        outcome,
        "started" | "succeeded" | "denied" | "cancelled" | "failed"
    )
}

fn valid_field(key: &str) -> bool {
    !key.is_empty() && key.len() <= 64 && !key.chars().any(char::is_control)
}

fn parse_id(id: &str) -> Result<Uuid, Error> {
    chain_engine::record::uuid(id).map_err(|_| Error::Invalid)?;
    Uuid::parse_str(id).map_err(|_| Error::Invalid)
}

// These names are existing on-device identities. Changing the separator,
// spelling or UUID case would strand previously enrolled receipt stores.
fn apple_name(first: &str, second: &str) -> String {
    use sha2::{Digest, Sha256};
    let digest = Sha256::new()
        .chain_update(first)
        .chain_update([0])
        .chain_update(second);
    chain_engine::hex_lower(&digest.finalize())
}

pub fn apple_receipt_scope(access_group: &str, namespace: &str) -> String {
    apple_name(access_group, namespace)
}

pub fn apple_key_account(location: &str, vault: Uuid) -> String {
    apple_name(
        location,
        &vault.hyphenated().to_string().to_ascii_uppercase(),
    )
}

fn validate(event: &AuditEvent, details: &Details) -> Result<(), Error> {
    if !(-62_135_596_800.0..253_402_300_800.0).contains(&event.time)
        || !valid_actor(&event.actor)
        || !valid_outcome(&event.outcome)
        || !AUDIT_OPERATIONS.contains(&event.operation.as_str())
        || details.fields.len() > 32
        || !details.fields.iter().all(|s| valid_field(s))
        || details.grant.is_some() != details.approval.is_some()
    {
        return Err(Error::Invalid);
    }
    let consistent = match details.action {
        Action::Operation => true,
        Action::LiveCode | Action::PreviewAttachment | Action::ShareAttachment => {
            event.actor == "human"
                && event.operation == "read"
                && event.item_id.is_some()
                && details.fields.len() == 1
                && details.grant.is_none()
        }
        Action::AgentList => event.actor != "human" && event.operation == "list",
        Action::AgentAudit => event.actor != "human" && event.operation == "audit",
        Action::AgentRead => event.actor != "human" && event.operation == "read",
        #[cfg(windows)]
        Action::Edit(edit) => {
            event.actor == "human"
                && event.operation == edit.operation()
                && event.item_id.is_some()
                && details.grant.is_none()
                && details.fields.is_empty()
        }
    };
    if !consistent {
        return Err(Error::Invalid);
    }
    Ok(())
}

#[cfg(test)]
mod tests;
