//! Preserve full receipt metadata and SQLite time precision across stores.
use crate::{parse_id, Action, Approval, AuditStore, Details, Error};
use chain_engine::authz::AuditEvent;
use rusqlite::{types::Value, OptionalExtension, Row};
use serde::{Deserialize, Serialize};
use uuid::Uuid;

/// Local import progress only. The host must verify the registration belongs
/// to this document before importing. A marker never grants access.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum DocumentSource {
    /// The original native catalog, including stores opened by older builds.
    Native,
    /// One terminal registration, independent of the KeePass root UUID.
    Terminal(Uuid),
}

#[derive(Serialize, Deserialize, PartialEq)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
struct Receipt {
    id: Uuid,
    time: f64,
    actor: String,
    operation: String,
    item: Option<Uuid>,
    outcome: String,
    request: Uuid,
    action: String,
    fields: Vec<String>,
    grant: Option<Uuid>,
    approval: Option<String>,
}

const COLUMNS: &str = "id,at,actor,operation,item,outcome,request,action,fields,grant_id,approval";

impl Receipt {
    fn from_document(row: crate::Row) -> Result<Self, Error> {
        let crate::Row { event, details } = row;
        Ok(Self {
            id: parse_id(&event.id)?,
            time: event.time,
            actor: event.actor,
            operation: event.operation,
            item: event.item_id.as_deref().map(parse_id).transpose()?,
            outcome: event.outcome,
            request: parse_id(&event.request_id)?,
            action: details.action.name().into(),
            fields: details.fields,
            grant: details.grant,
            approval: details.approval.map(|a| a.name().into()),
        })
    }

    fn read(row: &Row) -> rusqlite::Result<Self> {
        Ok(Self {
            id: Uuid::from_bytes(row.get(0)?),
            time: row.get(1)?,
            actor: row.get(2)?,
            operation: row.get(3)?,
            item: row.get::<_, Option<[u8; 16]>>(4)?.map(Uuid::from_bytes),
            outcome: row.get(5)?,
            request: Uuid::from_bytes(row.get(6)?),
            action: row.get(7)?,
            fields: row
                .get::<_, String>(8)?
                .lines()
                .map(str::to_owned)
                .collect(),
            grant: row.get::<_, Option<[u8; 16]>>(9)?.map(Uuid::from_bytes),
            approval: row.get(10)?,
        })
    }

    fn merge(&self, db: &AuditStore) -> Result<(), Error> {
        let event = AuditEvent {
            id: self.id.to_string(),
            time: self.time,
            actor: self.actor.clone(),
            operation: self.operation.clone(),
            item_id: self.item.map(|id| id.to_string()),
            outcome: self.outcome.clone(),
            request_id: self.request.to_string(),
        };
        let details = Details {
            action: Action::decode(&self.action)?,
            fields: self.fields.clone(),
            grant: self.grant,
            approval: match self.approval.as_deref() {
                None => None,
                Some("automatic") => Some(Approval::Automatic),
                Some("onUse") => Some(Approval::OnUse),
                _ => return Err(Error::Invalid),
            },
        };
        let sql = format!("SELECT {COLUMNS} FROM receipts WHERE id=?");
        let existing = db
            .db
            .query_row(&sql, [self.id.as_bytes()], Self::read)
            .optional()?;
        match existing {
            None => db.insert(&event, &details),
            Some(old) if old == *self => Ok(()),
            Some(_) => Err(Error::WrongStore),
        }
    }
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Batch {
    version: u8,
    vault: Uuid,
    epoch: Uuid,
    after: i64,
    through: i64,
    rows: Vec<Receipt>,
}

impl AuditStore {
    /// This owner decision applies only to this database on this device.
    /// The receipt replicates; the local authorization marker does not.
    pub fn legacy_gap(&self, source: &str, authorize: bool) -> Result<(), Error> {
        if source.len() != 64 || !source.bytes().all(|b| b.is_ascii_hexdigit()) {
            return Err(Error::Invalid);
        }
        self.check_live_file()?;
        let tx = self.db.unchecked_transaction()?;
        tx.execute_batch(
            "CREATE TABLE IF NOT EXISTS legacy_gaps(source TEXT PRIMARY KEY) STRICT, WITHOUT ROWID",
        )?;
        let already: bool = tx.query_row(
            "SELECT EXISTS(SELECT 1 FROM legacy_gaps WHERE source=?)",
            [source],
            |r| r.get(0),
        )?;
        if !already {
            if !authorize {
                return Err(Error::Missing);
            }
            let event = AuditEvent {
                id: Uuid::new_v4().to_string(),
                request_id: Uuid::new_v4().to_string(),
                time: std::time::SystemTime::now()
                    .duration_since(std::time::UNIX_EPOCH)
                    .map_err(|_| Error::Invalid)?
                    .as_secs_f64(),
                actor: "human".into(),
                operation: "historyRepair".into(),
                outcome: "succeeded".into(),
                item_id: None,
            };
            self.insert(&event, &Details::default())?;
            tx.execute("INSERT INTO legacy_gaps VALUES(?)", [source])?;
        }
        tx.commit()?;
        Ok(())
    }
    /// Merge one frozen source without modifying its evidence. The marker and
    /// all receipts commit together. A retry never reopens a completed source.
    pub fn import_document_events<I>(
        &self,
        source: DocumentSource,
        load: impl FnOnce() -> Result<I, Error>,
    ) -> Result<(), Error>
    where
        I: IntoIterator<Item = Result<crate::Row, Error>>,
    {
        self.check_live_file()?;
        // Keep the original marker readable on rollback. A terminal import
        // must neither consume it nor make older clients skip native evidence.
        let (schema, completed, claim, key) = match source {
            DocumentSource::Native => (
                "CREATE TABLE IF NOT EXISTS kdbx_import(done INTEGER PRIMARY KEY CHECK(done=1)) STRICT",
                "SELECT EXISTS(SELECT 1 FROM kdbx_import WHERE done=?)",
                "INSERT INTO kdbx_import(done) VALUES(?) ON CONFLICT(done) DO NOTHING",
                Value::Integer(1),
            ),
            DocumentSource::Terminal(id) if !id.is_nil() => (
                "CREATE TABLE IF NOT EXISTS kdbx_terminal_import(
                    registration BLOB PRIMARY KEY CHECK(length(registration)=16)
                 ) STRICT, WITHOUT ROWID",
                "SELECT EXISTS(SELECT 1 FROM kdbx_terminal_import WHERE registration=?)",
                "INSERT INTO kdbx_terminal_import(registration) VALUES(?) ON CONFLICT(registration) DO NOTHING",
                Value::Blob(id.as_bytes().to_vec()),
            ),
            DocumentSource::Terminal(_) => return Err(Error::Invalid),
        };
        self.db.execute_batch(schema)?;
        // Ordinary opens should not wait for a writer. If two first opens
        // race, make the conditional insert the first statement in the transaction.
        if self
            .db
            .query_row(completed, [&key], |r| r.get::<_, bool>(0))?
        {
            return Ok(());
        }
        let tx = self.db.unchecked_transaction()?;
        if tx.execute(claim, [&key])? == 1 {
            for row in load()? {
                Receipt::from_document(row?)?.merge(self)?;
            }
        }
        self.check_live_file()?;
        tx.commit()?;
        Ok(())
    }
    pub fn export_batch(&self, after: i64, end: i64) -> Result<(i64, Vec<u8>), Error> {
        self.check_live_file()?;
        if after < 0 || end < after {
            return Err(Error::Invalid);
        }
        self.db.execute_batch("CREATE TABLE IF NOT EXISTS replication_epoch(singleton INTEGER PRIMARY KEY CHECK(singleton=1), id BLOB NOT NULL CHECK(length(id)=16)) STRICT")?;
        self.db.execute(
            "INSERT OR IGNORE INTO replication_epoch VALUES(1,?)",
            [Uuid::new_v4().as_bytes()],
        )?;
        let epoch = self.db.query_row(
            "SELECT id FROM replication_epoch WHERE singleton=1",
            [],
            |row| row.get(0),
        )?;
        let mut batch = Batch {
            version: 1,
            vault: self.vault(),
            epoch: Uuid::from_bytes(epoch),
            after,
            through: after,
            rows: vec![],
        };
        let sql = format!(
            "SELECT {COLUMNS},seq FROM receipts WHERE seq>? AND seq<=? ORDER BY seq LIMIT 100"
        );
        let mut statement = self.db.prepare(&sql)?;
        let mut rows = statement.query([after, end])?;
        while let Some(row) = rows.next()? {
            batch.through = row.get(11)?;
            batch.rows.push(Receipt::read(row)?);
        }
        Ok((
            batch.through,
            serde_json::to_vec(&batch).map_err(|_| Error::Invalid)?,
        ))
    }

    pub fn merge_batch(&self, bytes: &[u8]) -> Result<(), Error> {
        self.check_live_file()?;
        if bytes.len() > 2 * 1024 * 1024 {
            return Err(Error::Invalid);
        }
        let batch: Batch = serde_json::from_slice(bytes).map_err(|_| Error::Invalid)?;
        if batch.version != 1
            || batch.vault != self.vault()
            || batch.rows.len() > 100
            || batch.after < 0
            || batch.through.checked_sub(batch.after) != Some(batch.rows.len() as i64)
        {
            return Err(Error::WrongStore);
        }
        let tx = self.db.unchecked_transaction()?;
        for row in batch.rows {
            row.merge(self)?;
        }
        tx.commit()?;
        Ok(())
    }
}
