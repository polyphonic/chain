//! Preview a bounded CSV against one unlocked image. Keep every new entry,
//! including linked authenticator entries, in one encrypted save.
use super::*;
use chain_engine::record::csv;
use std::collections::{HashMap, HashSet};

pub struct ImportPlan<'a> {
    data: ImportData,
    session: &'a mut Session,
}
struct ImportData {
    revision: String,
    rows: Vec<(usize, &'static str)>,
    pending: Vec<Item>,
}

impl ImportPlan<'_> {
    pub fn revision(&self) -> &str {
        &self.data.revision
    }
    pub fn rows(&self) -> &[(usize, &'static str)] {
        &self.data.rows
    }

    pub fn can_apply(&self) -> bool {
        self.data.can_apply()
    }
}
impl ImportData {
    fn can_apply(&self) -> bool {
        !self.pending.is_empty()
            && self
                .rows
                .iter()
                .all(|(_, s)| matches!(*s, "insert" | "unchanged"))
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
                    if matches!(item.summary.category, Category::Password | Category::Totp) =>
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
            can_apply: data.can_apply(),
            rows: data.rows,
            revision: data.revision,
        })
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
            if row.category == Category::Password {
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
            if item.summary.category == Category::Password && status != "conflict" {
                let id = prior.unwrap_or(&item).summary.id.clone();
                logins.insert(n, (id, item.summary.label.clone()));
            }
            if status == "insert" {
                if self.database.num_entries() + pending.len() >= 10_000 {
                    return Err(invalid("Vault entry limit reached"));
                }
                item.validate_mutation().map_err(edit_error)?;
                matches.stage(item.clone());
                pending.push(item);
            }
            rows.push((n, status));
        }
        rows.sort_by_key(|r| r.0);
        self.unchanged()?;
        Ok(ImportData {
            revision,
            rows,
            pending,
        })
    }
}
pub struct CsvReview {
    pub rows: Vec<(usize, &'static str)>,
    pub revision: String,
    pub can_apply: bool,
}

impl ImportPlan<'_> {
    pub fn apply(self) -> io::Result<usize> {
        self.session.unchanged()?;
        if !self.can_apply() {
            return Err(invalid(
                "Resolve conflicting or invalid rows before importing",
            ));
        }
        let Self {
            data: ImportData { pending, .. },
            session,
        } = self;
        let mut document = session.portable.clone();
        document.insert_many(&pending)?;
        session.install_document(document, pending.iter())?;
        for item in &pending {
            session.invalidate_grants.insert(
                Uuid::parse_str(&item.summary.id).map_err(|_| invalid("Invalid import ID"))?,
            );
        }
        Ok(pending.len())
    }
}
