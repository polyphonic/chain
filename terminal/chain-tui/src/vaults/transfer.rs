use super::{factors, prompt};
use chain_engine::{
    policy::Category,
    record::{Interchange, StoragePolicy},
};
use chain_vault::{
    catalog::{Entry, Location, Store},
    display,
    kdbx::Session,
};
use std::{io, path::Path};
use uuid::Uuid;

enum Open {
    File(Box<Session>),
    #[cfg(target_os = "macos")]
    Apple(chain_owner_client::transfer::PasswordTransfer),
}
#[cfg(target_os = "macos")]
fn native(error: chain_owner_client::Failure) -> io::Error {
    io::Error::other(error.message())
}
impl Open {
    fn unlock(e: &Entry, helper: Option<&Path>) -> io::Result<Self> {
        match &e.location {
            Location::Kdbx {
                path,
                writable_digest,
            } => {
                chain_vault::kdbx::check_location(path)?;
                Ok(Self::File(Box::new(Session::open(
                    path,
                    factors(false)?,
                    writable_digest.as_deref(),
                )?)))
            }
            #[cfg(target_os = "macos")]
            Location::AppleKeychain { vault, .. } => {
                let trusted = helper.ok_or_else(|| {
                    io::Error::other("The signed Chain CLI is required for Apple Keychain")
                })?;
                if !e.location.same_vault(&Location::apple(*vault, trusted)?) {
                    return Err(io::Error::other(
                        "This vault registration does not match the signed Chain CLI",
                    ));
                }
                let config = chain_owner_client::Config {
                    vault: vault.to_string(),
                    helper: trusted.to_owned(),
                    create: None,
                };
                Ok(Self::Apple(
                    chain_owner_client::transfer::PasswordTransfer::unlock(&config)
                        .map_err(native)?,
                ))
            }
            #[cfg(not(target_os = "macos"))]
            _ => {
                let _ = helper;
                Err(io::Error::other(
                    "Open the selector with the original signed Apple helper",
                ))
            }
        }
    }
    fn passwords(&mut self, _store: &Store, _source: Uuid) -> io::Result<Vec<(Uuid, String)>> {
        match self {
            Self::File(s) => {
                let list = || {
                    Ok(s.entries()
                        .into_iter()
                        .filter(|(id, _)| {
                            s.record(*id).is_ok_and(|item| {
                                item.summary.category == Category::Password
                                    && item.storage_policy() != StoragePolicy::LocalOnly
                                    && chain_engine::record::require_user_record(&item).is_ok()
                            })
                        })
                        .collect())
                };
                #[cfg(windows)]
                return _store.access(_source, s)?.owner_metadata(s, None, list);
                #[cfg(not(windows))]
                list()
            }
            #[cfg(target_os = "macos")]
            Self::Apple(conn) => conn
                .passwords()
                .map_err(native)?
                .into_iter()
                .map(|(id, label)| Ok((super::parse_id(&id)?, label)))
                .collect(),
        }
    }
    fn export(
        &mut self,
        _store: &Store,
        _source: Uuid,
        id: Uuid,
    ) -> io::Result<(String, Interchange)> {
        match self {
            #[cfg(windows)]
            Self::File(s) => _store.access(_source, s)?.transfer_password(s, id),
            #[cfg(not(windows))]
            Self::File(s) => Ok((s.password_revision(id)?, s.export_password(id)?)),
            #[cfg(target_os = "macos")]
            Self::Apple(conn) => conn.export(&id.to_string()).map_err(native),
        }
    }
    fn insert(
        self,
        store: &mut Store,
        target: Uuid,
        id: Uuid,
        record: &Interchange,
    ) -> io::Result<()> {
        match self {
            Self::File(s) => store.update_record(target, *s, id, "credentialImport", |s| {
                s.insert_record(id, record).map(drop)
            }),
            #[cfg(target_os = "macos")]
            Self::Apple(mut conn) => conn.insert(&id.to_string(), record).map_err(native),
        }
    }
}

pub(super) fn run(store: &mut Store, helper: Option<&Path>) -> io::Result<()> {
    let entry = |label| -> io::Result<Entry> {
        let id = super::choose_vault(store, label)?;
        store
            .catalog
            .entries
            .iter()
            .find(|v| v.id == id)
            .cloned()
            .ok_or_else(|| io::Error::other("Choose a catalog vault"))
    };
    let source = entry("Source vault")?;
    let target = entry("Destination vault")?;
    if source.id == target.id || source.location == target.location {
        return Err(io::Error::other("Choose two different vaults"));
    }
    notice!("Unlock {} at {}.", source.label(), source.location_label());
    let mut source_session = Open::unlock(&source, helper)?;
    let rows = source_session.passwords(store, source.id)?;
    if rows.is_empty() {
        notice!("This vault has no portable password records.");
        return Ok(());
    }
    let choices = rows
        .iter()
        .map(|(id, label)| (label.clone(), id.to_string()))
        .collect::<Vec<_>>();
    let Some(i) = crate::workspace::menu("Password to copy", &choices, 0)? else {
        return Ok(());
    };
    let id = rows[i].0;
    let (revision, reviewed) = source_session.export(store, source.id, id)?;
    notice!(
        "Copy {} ({id}) from {} to {} at {}.",
        display(&reviewed.label),
        source.label(),
        target.label(),
        target.location_label()
    );
    notice!("Current fields: {}. Includes tags and inline attachments up to 16 KiB each. History, folder membership, separate linked records and device permissions stay at the source.",
        reviewed.fields.0.iter().map(|(name,_)|display(name)).collect::<Vec<_>>().join(", "));
    if prompt("Type COPY to confirm: ")? != "COPY" {
        return Ok(());
    }
    notice!("Unlock the destination vault.");
    let destination = Open::unlock(&target, helper)?;
    let (current_revision, current) = source_session.export(store, source.id, id)?;
    if current_revision != revision || current != reviewed {
        return Err(io::Error::other(
            "The source changed. Review the record again",
        ));
    }
    drop(source_session);
    if destination.insert(store, target.id, id, &reviewed).is_err() {
        return Err(io::Error::other(format!("Could not confirm the copy of {id}. Inspect this UUID in the destination before retrying.")));
    }
    notice!("Copied and verified {id} in the local destination vault.");
    Ok(())
}
