//! WinCred sorts generic credentials by target. Resolve one protected catalog
//! marker at a time; never enumerate the user's other Credential Manager items.
use super::{bad, files, uncertain, wincred, Login, Row, Vault};
use crate::dpapi;
use serde::{Deserialize, Serialize};
use std::{fs, io};
use uuid::Uuid;

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Marker {
    // None is the previous UUID-only target.
    title: Option<String>,
    pending: Option<Rename>,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Rename {
    title: String,
    before: String,
    after: String,
}

fn display_title(label: &str) -> String {
    let clean = crate::display(label).replace('•', " ");
    let title: String = clean
        .split_whitespace()
        .collect::<Vec<_>>()
        .join(" ")
        .chars()
        .take(80)
        .collect();
    if title.is_empty() {
        "Untitled".into()
    } else {
        title.trim_end().into()
    }
}

fn scope(vault: Uuid, item: Uuid) -> String {
    format!("Chain/Logins/v2/{vault}/{item}")
}

fn target(vault: Uuid, item: Uuid, title: Option<&str>) -> Vec<u16> {
    let name = if let Some(title) = title {
        // Include the exact case in the discriminator because WinCred compares
        // names case-insensitively. The vault and item UUIDs distinguish twins.
        let tag = files::digest(format!("{}\0{title}", scope(vault, item)).as_bytes());
        let group = &vault.to_string()[..8];
        format!("Chain • Windows {group} • Login • {title} • {}", &tag[..16])
    } else {
        format!("Chain/Logins/v1/{vault}/{item}")
    };
    name.encode_utf16().chain([0]).collect()
}

impl Vault {
    fn write_marker(&self, id: Uuid, marker: &Marker, new: bool) -> io::Result<()> {
        let path = self.marker(id);
        let bytes = dpapi::seal(&serde_json::to_vec(marker)?, scope(self.id, id).as_bytes())?;
        let stage = files::stage(&path, &bytes)?;
        if new {
            stage.persist_noclobber(&path).map_err(|e| e.error)?;
        } else {
            stage.persist(&path).map_err(|e| e.error)?;
        }
        Ok(())
    }

    // All callers hold vault.lock. A crash between the two WinCred writes
    // leaves the intended byte digests in the protected marker. Retire the
    // previous target only when both images match that reviewed handoff.
    pub(super) fn resolve(&self, id: Uuid) -> io::Result<Vec<u16>> {
        let raw = files::read_private(&self.marker(id), 8192)?;
        if raw == self.id.as_bytes() {
            return Ok(target(self.id, id, None));
        }
        let bytes = dpapi::open(&raw, scope(self.id, id).as_bytes())?;
        let mut marker: Marker = serde_json::from_slice(&bytes).map_err(|_| bad())?;
        if marker
            .title
            .as_ref()
            .is_some_and(|t| display_title(t) != *t)
            || marker
                .pending
                .as_ref()
                .is_some_and(|p| display_title(&p.title) != p.title)
        {
            return Err(bad());
        }
        let old = target(self.id, id, marker.title.as_deref());
        let Some(change) = marker.pending.take() else {
            return Ok(old);
        };
        let new = target(self.id, id, Some(&change.title));
        if old == new {
            return Err(uncertain());
        }
        let before = wincred::read(&old)?;
        let after = wincred::read(&new)?;
        if before
            .as_ref()
            .is_some_and(|b| files::digest(b) != change.before)
            || after
                .as_ref()
                .is_some_and(|b| files::digest(b) != change.after)
            || (before.is_none() && after.is_none())
        {
            return Err(uncertain());
        }
        if after.is_some() {
            if before.is_some() {
                wincred::delete(&old)?;
                if wincred::read(&old)?.is_some() {
                    return Err(uncertain());
                }
            }
            marker.title = Some(change.title);
        }
        self.write_marker(id, &marker, false)?;
        Ok(if after.is_some() { new } else { old })
    }

    pub(super) fn save(&self, login: Login, previous: Option<&Login>) -> io::Result<Row> {
        let row = login.row()?;
        let mut bytes = login.encode(self.id)?;
        let title = display_title(&row.label);
        let mut name = target(self.id, row.id, Some(&title));
        let mut renamed = false;
        if let Some(old) = previous {
            let source = self.resolve(row.id)?;
            let before = old.encode(self.id)?;
            if wincred::read(&source)?.as_deref() != Some(&before) {
                return Err(uncertain());
            }
            if name != source {
                let old_title = display_title(&old.0.summary.label);
                let title_before = (source != target(self.id, row.id, None)).then_some(old_title);
                if target(self.id, row.id, title_before.as_deref()) != source
                    || wincred::read(&name)?.is_some()
                {
                    return Err(uncertain());
                }
                self.write_marker(
                    row.id,
                    &Marker {
                        title: title_before,
                        pending: Some(Rename {
                            title,
                            before: files::digest(&before),
                            after: files::digest(&bytes),
                        }),
                    },
                    false,
                )?;
                renamed = true;
            }
        } else {
            if wincred::read(&name)?.is_some()
                || wincred::read(&target(self.id, row.id, None))?.is_some()
            {
                return Err(uncertain());
            }
            self.write_marker(
                row.id,
                &Marker {
                    title: Some(title),
                    pending: None,
                },
                true,
            )?;
        }
        if let Err(error) = wincred::write(&mut name, &mut bytes) {
            if previous.is_none() && matches!(wincred::read(&name), Ok(None)) {
                fs::remove_file(self.marker(row.id))?;
                return Err(error);
            }
            return Err(uncertain());
        }
        if wincred::read(&name)?.as_deref() != Some(&bytes)
            || (renamed && self.resolve(row.id)? != name)
        {
            return Err(uncertain());
        }
        Ok(row)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::credential_manager::Change;

    #[test]
    fn grouped_targets_sort_by_title_and_distinguish_duplicates_and_case() {
        let vault = Uuid::from_u128(1);
        let name = |n, title: &str| {
            let name = target(vault, Uuid::from_u128(n), Some(&display_title(title)));
            String::from_utf16(&name[..name.len() - 1]).unwrap()
        };
        assert!(name(1, "  Example • \u{202e} \t Mail  ")
            .starts_with("Chain • Windows 00000000 • Login • Example Mail • "));
        assert!(name(3, "Alpha") < name(1, "Beta"));
        assert_ne!(name(1, "Mail"), name(2, "Mail"));
        assert_ne!(
            name(1, "Mail").to_lowercase(),
            name(1, "mail").to_lowercase()
        );
        assert_eq!(display_title(&"é".repeat(200)).chars().count(), 80);
    }

    #[test]
    #[ignore = "Uses only newly generated synthetic Windows Credential Manager targets"]
    fn rename_legacy_and_resume_after_interruption() {
        struct Cleanup(Vec<Vec<u16>>);
        impl Drop for Cleanup {
            fn drop(&mut self) {
                for name in &self.0 {
                    let _ = wincred::delete(name);
                }
            }
        }
        let dir = tempfile::tempdir().unwrap();
        let v = Vault::create(dir.path()).unwrap();
        let row = v
            .add("Synthetic login", "test-user", "test-only-password")
            .unwrap();
        let new = |label: &str| target(v.id, row.id, Some(label));
        let name = new("Synthetic login");
        let mut legacy = target(v.id, row.id, None);
        let renamed = new("Synthetic revised");
        let case = new("SYNTHETIC REVISED");
        let _cleanup = Cleanup(vec![
            name.clone(),
            legacy.clone(),
            renamed.clone(),
            case.clone(),
        ]);
        let mut before = wincred::read(&name).unwrap().unwrap();
        wincred::write(&mut legacy, &mut before).unwrap();
        wincred::delete(&name).unwrap();
        fs::write(v.marker(row.id), v.id.as_bytes()).unwrap();
        assert_eq!(v.library().unwrap()[0].label, row.label);
        assert!(wincred::read(&legacy).unwrap().is_some());
        let edited = v
            .change(row.id, &row.revision, Change::Label("Synthetic revised"))
            .unwrap();
        assert!(wincred::read(&legacy).unwrap().is_none());
        let after = wincred::read(&renamed).unwrap().unwrap();
        // Simulate interruption after writing and verifying the new target.
        wincred::write(&mut legacy, &mut before).unwrap();
        v.write_marker(
            row.id,
            &Marker {
                title: None,
                pending: Some(Rename {
                    title: "Synthetic revised".into(),
                    before: files::digest(&before),
                    after: files::digest(&after),
                }),
            },
            false,
        )
        .unwrap();
        let reopened = Vault::open(dir.path(), v.id).unwrap();
        assert_eq!(reopened.library().unwrap()[0].revision, edited.revision);
        assert!(wincred::read(&legacy).unwrap().is_none());
        let (_, pending) = reopened
            .shared_field(row.id, &edited.revision, "username", "test-agent")
            .unwrap();
        reopened.reject(&pending).unwrap();
        let events = reopened.recent_activity().unwrap();
        let read = events
            .iter()
            .filter(|e| e.actor == "agent:test-agent")
            .collect::<Vec<_>>();
        assert_eq!(read.len(), 3);
        assert!(read.iter().all(|r| r.request_id == read[0].request_id));
        assert_eq!(read[0].outcome, "denied");
        let last = reopened
            .change(row.id, &edited.revision, Change::Label("SYNTHETIC REVISED"))
            .unwrap();
        assert!(wincred::read(&renamed).unwrap().is_none());
        assert!(wincred::read(&case).unwrap().is_some());
        let removed = reopened
            .change(row.id, &last.revision, Change::Trash)
            .unwrap();
        reopened.purge(row.id, &removed.revision).unwrap();
        assert!(wincred::read(&case).unwrap().is_none());
    }
}
