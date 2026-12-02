//! Owner-only disclosure at the custody boundary. A host binds one adapter to
//! an authenticated session. Call once per displayed OTP period or file action.
use crate::{valid_field, Action, AuditStore, Details, Error};
use chain_engine::{
    authz::AuditEvent,
    policy::FieldType,
    record::{self, Code, Item},
};
use std::time::{SystemTime, UNIX_EPOCH};
use uuid::Uuid;
use zeroize::Zeroizing;

/// Methods must observe the selected vault and the same live owner session.
/// A revision must change whenever any source data used for a result changes.
pub trait OwnerSource {
    fn vault(&self) -> Uuid;
    fn check_session(&mut self) -> Result<(), Code>;
    fn read(&mut self, id: Uuid) -> Result<Item, Code>;
    fn revision(&mut self, id: Uuid) -> Result<String, Code>;
    /// Inline Chain records use the existing 8 KiB decoder. An adapter with
    /// native binary storage can resolve a file at this exact item revision.
    fn attachment(&mut self, item: &Item, field: &str) -> Result<(String, Vec<u8>), Code> {
        record::validate::attachment(item.field(field).ok_or(Code::NotFound)?)
    }
}

#[derive(Clone, Copy)]
pub enum Purpose {
    LiveCode,
    PreviewAttachment,
    ShareAttachment,
}
impl Purpose {
    fn action(self) -> Action {
        match self {
            Self::LiveCode => Action::LiveCode,
            Self::PreviewAttachment => Action::PreviewAttachment,
            Self::ShareAttachment => Action::ShareAttachment,
        }
    }
}

pub enum Disclosure {
    LiveCode {
        code: Zeroizing<String>,
        expires_at: f64,
    },
    Attachment {
        filename: String,
        bytes: Zeroizing<Vec<u8>>,
    },
}
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ReadError {
    Audit(Error),
    Record(Code),
}

fn now() -> Result<f64, Code> {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|t| t.as_secs_f64())
        .map_err(|_| Code::InvalidInput)
}

impl AuditStore {
    pub fn disclose(
        &self,
        source: &mut impl OwnerSource,
        id: Uuid,
        revision: &str,
        field: &str,
        purpose: Purpose,
    ) -> Result<Disclosure, ReadError> {
        self.disclose_at(source, id, revision, field, purpose, now)
    }

    pub(super) fn disclose_at(
        &self,
        source: &mut impl OwnerSource,
        id: Uuid,
        revision: &str,
        field: &str,
        purpose: Purpose,
        mut clock: impl FnMut() -> Result<f64, Code>,
    ) -> Result<Disclosure, ReadError> {
        if !valid_field(field) {
            return Err(ReadError::Record(Code::InvalidInput));
        }
        let details = Details {
            action: purpose.action(),
            fields: vec![field.to_owned()],
            ..Default::default()
        };
        let request = Uuid::new_v4().to_string();
        let receipt = |outcome: &str, time| {
            self.append(
                &AuditEvent {
                    id: Uuid::new_v4().to_string(),
                    time,
                    actor: "human".into(),
                    operation: "read".into(),
                    item_id: Some(id.to_string()),
                    outcome: outcome.into(),
                    request_id: request.clone(),
                },
                &details,
            )
            .map_err(ReadError::Audit)
        };
        let check = |source: &mut _| {
            if OwnerSource::vault(source) != self.vault() {
                return Err(Code::Denied);
            }
            OwnerSource::check_session(source)
        };
        let start = clock().map_err(ReadError::Record)?;
        receipt("started", start)?;
        let prepared = (|| {
            check(source)?;
            let item = source.read(id)?;
            record::require_user_record(&item)?;
            if Uuid::parse_str(&item.summary.id).ok() != Some(id)
                || item.summary.revision_token() != revision
            {
                return Err(Code::Conflict);
            }
            let value = match purpose {
                Purpose::LiveCode => {
                    if item.field_type(field) != FieldType::Mfa {
                        return Err(Code::Unsupported);
                    }
                    let display = record::presentation::copyable(&item, field, start)?;
                    Disclosure::LiveCode {
                        code: Zeroizing::new(display.value.ok_or(Code::InvalidInput)?),
                        expires_at: display.expires_at.ok_or(Code::InvalidInput)?,
                    }
                }
                Purpose::PreviewAttachment | Purpose::ShareAttachment => {
                    if item.field_type(field) != FieldType::Attachment {
                        return Err(Code::Unsupported);
                    }
                    let (name, bytes) = source.attachment(&item, field)?;
                    let bytes = Zeroizing::new(bytes);
                    let filename = record::presentation::share_filename(&name)?;
                    Disclosure::Attachment { filename, bytes }
                }
            };
            check(source)?;
            if source.revision(id)? != revision {
                return Err(Code::Conflict);
            }
            Ok(value)
        })();
        let failure = |code, time| {
            receipt(
                if code == Code::Denied {
                    "denied"
                } else {
                    "failed"
                },
                time,
            )?;
            Err(ReadError::Record(code))
        };
        let completed = clock().map_err(ReadError::Record)?;
        let value = match prepared {
            Ok(v) => v,
            Err(e) => return failure(e, completed),
        };
        let current = |t: f64| {
            if !t.is_finite()
                || t < start
                || matches!(&value, Disclosure::LiveCode { expires_at, .. } if t >= *expires_at)
            {
                Err(Code::Expired)
            } else {
                Ok(())
            }
        };
        if let Err(e) = current(completed) {
            return failure(e, completed);
        }
        receipt("succeeded", completed)?;
        // Disk contention can take a session or code past its deadline.
        // Record a subsequent denial/failure under the same request on that race.
        let reviewed = check(source).and_then(|_| {
            if source.revision(id)? != revision {
                Err(Code::Conflict)
            } else {
                Ok(())
            }
        });
        let released = clock().map_err(ReadError::Record)?;
        if let Err(e) = reviewed.and_then(|_| current(released)) {
            return failure(e, released);
        }
        Ok(value)
    }
}
