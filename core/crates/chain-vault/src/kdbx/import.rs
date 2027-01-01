//! Preview a bounded CSV against one unlocked image. Keep every new entry,
//! including linked authenticator entries, in one encrypted save.
use super::*;
use chain_engine::record::csv;
use std::collections::{HashMap, HashSet};

const DOCUMENT_LIMIT: &str =
    "The combined entries exceed KeePass document limits. Import fewer items or use another vault.";

pub struct ImportPlan<'a> {
    data: ImportData,
    session: &'a mut Session,
}
struct ImportData {
    revision: String,
    rows: Vec<(usize, &'static str)>,
    pending: Vec<Item>,
    document: Option<document::Portable>,
    document_limit: bool,
}

impl ImportPlan<'_> {
    pub fn revision(&self) -> &str {
        &self.data.revision
    }
    pub fn rows(&self) -> &[(usize, &'static str)] {
        &self.data.rows
    }

    pub fn can_apply(&self) -> bool {
        self.data.document.is_some()
    }
}

struct Matches {
    items: HashMap<(String, u32), Vec<Item>>,
    unavailable: HashSet<String>,
}

impl Matches {
    fn new(session: &Session, labels: &HashSet<String>) -> io::Result<Self> {
        let mut matches = Self {
            items: HashMap::new(),
            unavailable: HashSet::new(),
        };
        let mut bytes = 0;
        for (id, label) in session.entries() {
            let key = csv::title_key(&label);
            if !labels.contains(&key) {
                continue;
            }
            match session.record(id) {
                Ok(item)
                    if matches!(item.summary.category, Category::Login | Category::Totp) =>
                {
                    bytes += item.encode().len();
                    if bytes > 16 * 1024 * 1024 {
                        return Err(invalid("Matching records exceed the import limit"));
                    }
                    matches.stage(item);
                }
                Ok(_) => {}
                Err(_) => {
                    matches.unavailable.insert(key);
                }
            }
        }
        Ok(matches)
    }

    fn stage(&mut self, item: Item) {
        self.items
            .entry((
                csv::title_key(&item.summary.label),
                item.summary.category as u32,
            ))
            .or_default()
            .push(item);
    }

    fn classify(&self, item: &Item) -> (&'static str, Option<&Item>) {
        let label = csv::title_key(&item.summary.label);
        if self.unavailable.contains(&label) {
            return ("conflict", None);
        }
        match self
            .items
            .get(&(label, item.summary.category as u32))
            .map(Vec::as_slice)
        {
            None => ("insert", None),
            Some([prior]) if csv::same_import(prior, item) => ("unchanged", Some(prior)),
            Some([prior]) => ("conflict", Some(prior)),
            _ => ("conflict", None),
        }
    }
}

impl Session {
    pub fn preview_csv(&mut self, file: &Path, format: csv::Format) -> io::Result<ImportPlan<'_>> {
        Ok(ImportPlan {
            data: self.plan_csv(file, format)?,
            session: self,
        })
    }
    pub fn csv_review(&self, file: &Path, format: csv::Format) -> io::Result<CsvReview> {
        let data = self.plan_csv(file, format)?;
        Ok(CsvReview {
            can_apply: data.document.is_some(),
            document_limit: data.document_limit,
            rows: data.rows,
            revision: data.revision,
        })
    }

    /// Rebuild the reviewed batch against the current file and vault image.
    /// The caller owns the audited update and the final encrypted save.
    pub fn apply_csv(
        &mut self,
        file: &Path,
        format: csv::Format,
        expected: &str,
    ) -> io::Result<usize> {
        let plan = self.preview_csv(file, format)?;
        if plan.revision() != expected {
            return Err(invalid("CSV or vault changed. Preview the import again."));
        }
        plan.apply()
    }

    fn plan_csv(&self, file: &Path, format: csv::Format) -> io::Result<ImportData> {
        self.unchanged()?;
        let data = zeroize::Zeroizing::new(files::read(file, 16 * 1024 * 1024)?);
        let revision = files::digest(
            format!(
                "csv-v1:{format:?}:{}:{}",
                self.fingerprint(),
                files::digest(&data)
            )
            .as_bytes(),
        );
        let input = csv::import(&data, format)
            .map_err(|_| invalid("Check the selected CSV format and column headings"))?;
        drop(data);
        if input.records.len() > 10_000 {
            return Err(invalid("Too many records in this import"));
        }
        let mut labels = HashSet::new();
        for (_, row) in &input.records {
            labels.insert(csv::title_key(&row.label));
            if row.category == Category::Login {
                if let Some(user) = row.fields.get("username").filter(|s| !s.is_empty()) {
                    let next = format!("{} ({user})", row.label);
                    if next.len() <= 256 {
                        labels.insert(csv::title_key(&next));
                        labels.insert(csv::title_key(&format!("{next} TOTP")));
                    }
                }
            }
        }
        let mut matches = Matches::new(self, &labels)?;
        let mut rows: Vec<_> = input.invalid.iter().map(|&n| (n, "invalid")).collect();
        let mut pending = Vec::new();
        let mut logins = HashMap::<usize, (String, String)>::new();
        let time = Times::now().and_utc().timestamp() as f64;
        let mut budget = 0;
        for (n, mut row) in input.records {
            let linked = if row.category == Category::Totp {
                let Some((id, label)) = logins.get(&n) else {
                    rows.push((n, "conflict"));
                    continue;
                };
                row.label = format!("{label} TOTP");
                Some(id.clone())
            } else {
                None
            };
            let mut item = row
                .item(
                    &Uuid::new_v4().to_string(),
                    &Uuid::new_v4().to_string(),
                    time,
                )
                .map_err(edit_error)?;
            item.summary.linked_login_id = linked;
            budget += item.encode().len();
            if budget > 16 * 1024 * 1024 {
                return Err(invalid("Import exceeds 16 MiB of records"));
            }
            let (mut status, mut prior) = matches.classify(&item);
            if status == "conflict" {
                if let Some(title) = prior.and_then(|p| csv::account_title(&item, p)) {
                    item.summary.label = title;
                    (status, prior) = matches.classify(&item);
                }
            }
            if item.summary.category == Category::Login && status != "conflict" {
                let id = prior.unwrap_or(&item).summary.id.clone();
                logins.insert(n, (id, item.summary.label.clone()));
            }
            if status == "insert" {
                item.validate_mutation().map_err(edit_error)?;
                matches.stage(item.clone());
                pending.push(item);
            }
            rows.push((n, status));
        }
        drop(matches);
        rows.sort_by_key(|r| r.0);
        let ready = !pending.is_empty()
            && rows
                .iter()
                .all(|(_, s)| matches!(*s, "insert" | "unchanged"));
        let document = if ready {
            self.import_document(&pending)?
        } else {
            None
        };
        self.unchanged()?;
        Ok(ImportData {
            revision,
            rows,
            pending,
            document_limit: ready && document.is_none(),
            document,
        })
    }

    // A row count can't predict the cost of fields, linked codes, groups or
    // existing history. Check both the projected entries and the full XML
    // with the same parser and limits as a save. Never change the session
    // during preview or treat a capacity failure as a format mismatch.
    fn import_document(&self, pending: &[Item]) -> io::Result<Option<document::Portable>> {
        if self.database.num_entries() + pending.len() > 10_000 {
            return Ok(None);
        }
        let mut candidate = self.portable.clone();
        let result = candidate
            .insert_many(pending)
            .and_then(|()| candidate.check_structure());
        match result {
            Ok(()) => Ok(Some(candidate)),
            Err(e) if e.kind() == io::ErrorKind::FileTooLarge => Ok(None),
            Err(e) => Err(e),
        }
    }

    // Manager exports have their own column mapping and conflict review.
    // Use the normal item checks and the same bounded projection as CSV.
    fn prepare_records(
        &self,
        records: &[Interchange],
        mut check: impl FnMut() -> io::Result<()>,
    ) -> io::Result<Option<(document::Portable, Vec<Item>)>> {
        self.unchanged()?;
        let remaining = 10_000usize.saturating_sub(self.database.num_entries());
        if records.is_empty() || records.len() > remaining {
            return Ok(None);
        }
        let mut pending = Vec::with_capacity(records.len());
        let mut budget = 0;
        for draft in records {
            check()?;
            if !matches!(draft.category, Category::Login | Category::SecureNote) {
                return Err(invalid("Unsupported password manager record"));
            }
            let item = self.new_record(Uuid::new_v4(), draft)?;
            budget += item.encode().len();
            if budget > 16 * 1024 * 1024 {
                return Ok(None);
            }
            pending.push(item);
        }
        let document = self.import_document(&pending)?;
        self.unchanged()?;
        Ok(document.map(|doc| (doc, pending)))
    }

    pub fn import_records_fit(&self, records: &[Interchange]) -> io::Result<bool> {
        Ok(self.prepare_records(records, || Ok(()))?.is_some())
    }

    /// The owner must recheck the source and review before this call. This
    /// changes only the in-memory session inside the audited store update.
    pub fn import_records(
        &mut self,
        records: &[Interchange],
        mut check: impl FnMut() -> io::Result<()>,
    ) -> io::Result<()> {
        let (document, pending) = self
            .prepare_records(records, &mut check)?
            .ok_or_else(|| invalid(DOCUMENT_LIMIT))?;
        check()?;
        self.install_import(document, &pending)
    }

    fn install_import(&mut self, document: document::Portable, pending: &[Item]) -> io::Result<()> {
        self.install_document(document, pending.iter())?;
        for item in pending {
            self.invalidate_grants.insert(
                Uuid::parse_str(&item.summary.id).map_err(|_| invalid("Invalid import ID"))?,
            );
        }
        Ok(())
    }
}
pub struct CsvReview {
    pub rows: Vec<(usize, &'static str)>,
    pub revision: String,
    pub can_apply: bool,
    pub document_limit: bool,
}

impl ImportPlan<'_> {
    pub fn apply(self) -> io::Result<usize> {
        self.session.unchanged()?;
        let Self { data, session } = self;
        let document = data.document.ok_or_else(|| {
            invalid(if data.document_limit {
                DOCUMENT_LIMIT
            } else {
                "Resolve conflicting or invalid rows before importing"
            })
        })?;
        session.install_import(document, &data.pending)?;
        Ok(data.pending.len())
    }
}
