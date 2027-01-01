use super::{digits, invalid, native_code, profile, Access, Category, Codes, Session, Uuid};
use crate::access::OwnerField;
use std::{collections::HashMap, io};
use zeroize::Zeroizing;

struct Row {
    id: Uuid,
    title: String,
    period: i64,
    account: Option<Zeroizing<String>>,
}

/// An owner-only reader for the Windows notification area. Drop the full
/// document and key after authentication. Account text stays in native memory
/// and is used only for matching; no API exposes an OTP setup value.
pub struct CodeReader {
    codes: Codes,
    rows: Vec<Row>,
}

impl CodeReader {
    pub fn new(access: Access, session: &Session) -> io::Result<Self> {
        let (profiles, rows) = access.owner_read(session, "list", None, || {
            let mut profiles = HashMap::new();
            let mut rows = Vec::new();
            for (id, title) in session.entries() {
                let searchable = session.entry_searchable(id);
                let (code, account) = match session.library_record(id) {
                    Ok(Some(item)) => {
                        let Some(code) = profile(&item) else { continue };
                        let field = if item.summary.category == Category::Login {
                            "username"
                        } else {
                            "account"
                        };
                        let account = searchable.then(|| {
                            if item.field_type(field) == super::FieldType::Plaintext {
                                Zeroizing::new(item.field(field).unwrap_or_default().to_lowercase())
                            } else {
                                Zeroizing::default()
                            }
                        });
                        (code, account)
                    }
                    Ok(None) => continue,
                    Err(_) => {
                        let Some(code) = native_code(session, id) else {
                            continue;
                        };
                        (code, searchable.then(Zeroizing::default))
                    }
                };
                rows.push(Row {
                    id,
                    title: crate::display(&title),
                    period: code.0.period,
                    account,
                });
                if profiles.insert(id, code).is_some() {
                    return Err(invalid("Duplicate code identifier"));
                }
            }
            Ok((profiles, rows))
        })?;
        Ok(Self {
            codes: Codes { access, profiles },
            rows,
        })
    }

    pub fn check(&self) -> io::Result<()> {
        self.codes.access.check_code_image()
    }

    pub fn search(&self, text: &str) -> io::Result<impl Iterator<Item = (Uuid, &str, i64)>> {
        self.check()?;
        let query = Zeroizing::new(text.trim().to_lowercase());
        Ok(self.rows.iter().filter_map(move |row| {
            (query.is_empty()
                || row.account.as_ref().is_some_and(|account| {
                    row.title.to_lowercase().contains(query.as_str())
                        || account.contains(query.as_str())
                }))
            .then_some((row.id, row.title.as_str(), row.period))
        }))
    }

    pub fn current(&self, id: Uuid) -> io::Result<OwnerField> {
        self.codes.access.owner_code(id, |time| {
            let code = self
                .codes
                .profiles
                .get(&id)
                .ok_or_else(|| invalid("Unknown code"))?;
            let (value, until) = digits(&code.0, time)?;
            Ok(OwnerField {
                value,
                expires_at: Some(until),
            })
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{catalog::Store, kdbx::key};
    use chain_engine::record::Interchange;
    use std::fs;

    #[test]
    fn codes_outlive_the_document_but_not_the_registered_image() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("Codes.kdbx");
        let password = Uuid::new_v4().to_string();
        let factors = || key(&password, None).unwrap();
        let mut store = Store::open(dir.path()).unwrap();
        let vault = store
            .create_kdbx("Fixture".into(), path.clone(), factors())
            .unwrap();
        let mut db = Session::open(
            &path,
            factors(),
            Some(&crate::digest(&fs::read(&path).unwrap())),
        )
        .unwrap();
        let plain = db.add_login("No code", "synthetic", &password).unwrap();
        let code = Uuid::new_v4();
        let item = Interchange::decode(br#"{"version":1,"category":"totp","label":"Office","fields":{"value":"JBSWY3DPEHPK3PXP","account":"Example:Owner"}}"#).unwrap();
        db.insert_record(code, &item).unwrap();
        store.save_kdbx(vault, &mut db, None).unwrap();
        let original = fs::read(&path).unwrap();
        let reader = CodeReader::new(store.access(vault, &db).unwrap(), &db).unwrap();
        drop(db);
        for text in ["", "offICE", " owner "] {
            assert_eq!(
                reader.search(text).unwrap().collect::<Vec<_>>(),
                [(code, "Office", 30)]
            );
        }
        assert_eq!(reader.search("JBSWY").unwrap().count(), 0);
        assert!(reader.current(plain).is_err());
        let value = reader.current(code).unwrap();
        assert!(value.value.len() == 6 && value.value.bytes().all(|v| v.is_ascii_digit()));
        assert!(value.expires_at.is_some());
        assert_eq!(fs::read(&path).unwrap(), original);
        fs::write(&path, b"changed").unwrap();
        assert!(reader.search("").is_err());
        assert!(reader.current(code).is_err());
    }
}
