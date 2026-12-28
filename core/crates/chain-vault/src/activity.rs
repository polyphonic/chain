//! Windows device history. Every enrolled vault requires both its SQLCipher
//! database and its DPAPI-protected key, including after a catalog restart.
mod legacy;

use crate::{dpapi, files};
pub use chain_audit::Cursor;
use chain_audit::{Action, Approval, AuditStore, Details};
use chain_engine::authz::{AuditEvent, AuditQuery};
use serde::Serialize;
use std::{
    fs, io,
    path::{Path, PathBuf},
};
use uuid::Uuid;
use zeroize::Zeroizing;

#[derive(Serialize)]
pub struct Snapshot {
    pub rows: Vec<Row>,
    pub capacity_percent: u8,
    #[serde(skip)]
    pub next: Option<Cursor>,
}

#[derive(Serialize)]
pub struct Row {
    pub id: String,
    #[serde(rename = "requestID")]
    pub request_id: String,
    pub time: f64,
    pub actor: String,
    pub operation: String,
    pub outcome: String,
    #[serde(rename = "itemID")]
    pub item_id: Option<String>,
    pub field: Option<String>,
    #[serde(rename = "grantID")]
    pub grant_id: Option<String>,
    pub approval: Option<String>,
    pub action: Option<String>,
}

impl From<chain_audit::Row> for Row {
    fn from(chain_audit::Row { event, details }: chain_audit::Row) -> Self {
        Self {
            id: event.id,
            request_id: event.request_id,
            time: event.time,
            actor: event.actor,
            operation: event.operation,
            outcome: event.outcome,
            item_id: event.item_id,
            field: details.fields.into_iter().next(),
            grant_id: details.grant.map(|g| g.to_string().to_ascii_uppercase()),
            approval: details.approval.map(|a| match a {
                Approval::Automatic => "automatic".into(),
                Approval::OnUse => "onUse".into(),
            }),
            action: (details.action != Action::Operation).then(|| details.action.name().into()),
        }
    }
}

impl Row {
    pub fn event(&self) -> AuditEvent {
        AuditEvent {
            id: self.id.clone(),
            request_id: self.request_id.clone(),
            time: self.time,
            actor: self.actor.clone(),
            operation: self.operation.clone(),
            outcome: self.outcome.clone(),
            item_id: self.item_id.clone(),
        }
    }
}

pub(crate) fn unavailable() -> io::Error {
    io::Error::other(
        "Vault access history unavailable. Check this device's history and key before retrying.",
    )
}

pub(crate) struct History {
    store: AuditStore,
    key: PathBuf,
    marker: PathBuf,
    binding: String,
}

fn exists(path: &Path) -> io::Result<bool> {
    match fs::symlink_metadata(path) {
        Ok(_) => Ok(true),
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(false),
        Err(error) => Err(error),
    }
}

fn publish(path: &Path, bytes: &[u8]) -> io::Result<()> {
    files::stage(path, bytes)?
        .persist_noclobber(path)
        .map_err(|e| e.error)?;
    Ok(())
}

impl History {
    pub(crate) fn keepass(
        catalog: &Path,
        dir: &Path,
        registration: Uuid,
        source: &Path,
        root: Uuid,
    ) -> io::Result<Self> {
        let vault = crate::backups::identity(source, root)?;
        let home = catalog.parent().ok_or_else(unavailable)?;
        // Forgetting and re-registering a file changes its grants directory.
        // Keep the enrollment witness with the catalog across registrations.
        let permissions = dir.parent().ok_or_else(unavailable)?;
        Self::enroll(home, permissions, "KeePass", vault, || {
            legacy::keepass(home, dir, registration, vault)
        })
        .map_err(|_| unavailable())
    }

    fn enroll(
        home: &Path,
        registration: &Path,
        kind: &str,
        vault: Uuid,
        old: impl FnOnce() -> io::Result<Vec<chain_audit::Row>>,
    ) -> io::Result<Self> {
        let folder = home.join("Access History");
        let keys = home.join("History Keys");
        files::private_dir(&folder)?;
        files::private_dir(&keys)?;
        let root = folder.join(kind);
        files::private_dir(&root)?;
        let scope = format!("Chain/v1/history/{kind}/{vault}");
        let key = keys.join(format!("{kind}-{vault}.key"));
        let database = root.join(format!("audit-{vault}.db"));
        let marker = registration.join(format!("history-{vault}.enrolled"));
        let _lock = if exists(&marker)? {
            None
        } else {
            Some(files::lock(&key.with_extension("lock"))?)
        };
        let enrolled = exists(&marker)?;
        let rows = old()?;
        let mut secret = Zeroizing::new([0u8; 32]);
        let (store, binding) = if exists(&key)? {
            let wrapped = files::read_private(&key, 4096)?;
            let bytes = dpapi::open(&wrapped, scope.as_bytes())?;
            if bytes.len() != secret.len() {
                return Err(unavailable());
            }
            secret.copy_from_slice(&bytes);
            let store = AuditStore::open(&root, vault, &secret).map_err(|_| unavailable())?;
            (store, files::digest(&wrapped))
        } else {
            if enrolled || exists(&database)? {
                return Err(unavailable());
            }
            for suffix in ["-wal", "-journal", "-shm"] {
                if exists(&root.join(format!("audit-{vault}.db{suffix}")))? {
                    return Err(unavailable());
                }
            }
            getrandom::fill(&mut secret[..]).map_err(|_| unavailable())?;
            let wrapped = dpapi::seal(&secret[..], scope.as_bytes())?;
            publish(&key, &wrapped)?;
            // A crash between publication and creation leaves an orphan key.
            // Never interpret that state as permission to reset the database.
            let store = AuditStore::create(&root, vault, &secret).map_err(|_| unavailable())?;
            (store, files::digest(&wrapped))
        };
        drop(secret);
        if files::digest(&files::read_private(&key, 4096)?) != binding
            || (enrolled && files::read_private(&marker, 64)? != binding.as_bytes())
        {
            return Err(unavailable());
        }
        if !rows.is_empty() {
            store.import_legacy(&rows).map_err(|_| unavailable())?;
        }
        if !enrolled {
            publish(&marker, binding.as_bytes())?;
        }
        Ok(Self {
            store,
            key,
            marker,
            binding,
        })
    }

    fn checked(&self) -> io::Result<&AuditStore> {
        if files::digest(&files::read_private(&self.key, 4096).map_err(|_| unavailable())?)
            != self.binding
            || files::read_private(&self.marker, 64).map_err(|_| unavailable())?
                != self.binding.as_bytes()
        {
            return Err(unavailable());
        }
        Ok(&self.store)
    }

    pub(crate) fn check_binding(&self) -> io::Result<()> {
        self.capacity_percent().map(drop)
    }

    pub(crate) fn append(&self, event: &AuditEvent, details: &Details) -> io::Result<()> {
        self.checked()?
            .append(event, details)
            .map_err(|_| unavailable())
    }

    pub(crate) fn capacity_percent(&self) -> io::Result<u8> {
        self.checked()?
            .capacity_percent()
            .map_err(|_| unavailable())
    }

    pub(crate) fn snapshot(
        &self,
        query: &AuditQuery,
        before: Option<Cursor>,
    ) -> io::Result<Snapshot> {
        let page = self
            .checked()?
            .query(query, before)
            .map_err(|_| unavailable())?;
        Ok(Snapshot {
            rows: page.rows.into_iter().map(Row::from).collect(),
            capacity_percent: self.capacity_percent()?,
            next: page.next,
        })
    }

    pub(crate) fn events(&self, actor: Option<&str>) -> io::Result<Vec<AuditEvent>> {
        let db = self.checked()?;
        let page = match actor {
            Some(actor) => db.agent_page(
                actor.strip_prefix("agent:").ok_or_else(unavailable)?,
                100,
                None,
            ),
            None => db.query(
                &AuditQuery {
                    limit: 100,
                    ..Default::default()
                },
                None,
            ),
        }
        .map_err(|_| unavailable())?;
        Ok(page.rows.into_iter().map(|r| r.event).collect())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn pages_remain_stable_across_new_events_and_key_loss_blocks_active_readers() {
        let home = tempfile::tempdir().unwrap();
        let id = Uuid::new_v4();
        let log = History::enroll(home.path(), home.path(), "KeePass", id, || Ok(vec![])).unwrap();
        let append = || {
            let event = AuditEvent {
                id: Uuid::new_v4().to_string(),
                request_id: Uuid::new_v4().to_string(),
                operation: "list".into(),
                time: 1.,
                item_id: None,
                actor: "human".into(),
                outcome: "succeeded".into(),
            };
            log.append(&event, &Details::for_event(&event)).unwrap();
        };
        for _ in 0..105 {
            append();
        }
        let page = |before| {
            log.snapshot(
                &AuditQuery {
                    limit: 100,
                    ..Default::default()
                },
                before,
            )
        };
        let first = page(None).unwrap();
        assert_eq!(first.rows.len(), 100);
        assert!(first.next.is_some());
        append();
        let second = page(first.next).unwrap();
        assert_eq!(second.rows.len(), 5);
        assert!(second.next.is_none());
        assert!(second
            .rows
            .iter()
            .all(|r| !first.rows.iter().any(|p| p.id == r.id)));
        let key = home
            .path()
            .join("History Keys")
            .join(format!("KeePass-{id}.key"));
        fs::remove_file(&key).unwrap();
        assert!(page(None).is_err());
        assert!(!key.exists());
    }

    #[test]
    fn protected_key_cannot_be_moved_to_a_different_scope() {
        let bytes = dpapi::seal(b"test-only", b"synthetic-scope-a").unwrap();
        assert!(dpapi::open(&bytes, b"synthetic-scope-b").is_err());
        assert_eq!(
            &dpapi::open(&bytes, b"synthetic-scope-a").unwrap()[..],
            b"test-only"
        );
    }
}
