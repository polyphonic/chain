use super::{json, Event, Failure, Pipe, Value};
use std::sync::atomic::AtomicBool;

#[derive(Clone)]
pub struct FileJob {
    pub format: &'static str,
    pub path: String,
    pub label: Option<String>,
    pub receipt: Option<String>,
}

pub struct FileReview {
    pub job: FileJob,
    pub lines: Vec<String>,
    pub insert: usize,
    pub allowed: bool,
}

impl FileJob {
    pub fn attachment_policy(&self) -> Option<&'static str> {
        match self.format {
            "attachment" => Some("iCloud"),
            "attachment-local" => Some("localOnly"),
            _ => None,
        }
    }

    pub fn writes(&self) -> bool {
        self.format == "backup" || self.receipt.is_some()
    }

    pub(super) fn run(
        mut self,
        token: u64,
        password: Option<String>,
        pipe: &mut Pipe,
        cancel: &AtomicBool,
    ) -> Result<Event, Failure> {
        let mut params = json!({"path": self.path});
        if let Some(label) = &self.label {
            params["label"] = json!(label);
        }
        if let Some(secret) = password {
            params["password"] = Value::String(secret);
        }
        if self.format == "backup" {
            let saved = pipe.request("file.backup", params, cancel)?;
            if saved["verified"] != true || saved["records"].as_u64().is_none() {
                return Err(Failure::Protocol);
            }
            return Ok(Event::FileSaved(token, true));
        }
        params["format"] = json!(self.format);
        let method = if let Some(receipt) = &self.receipt {
            params["receipt"] = json!(receipt);
            "file.apply"
        } else {
            "file.preview"
        };
        let reply = pipe.request(method, params, cancel)?;
        let receipt = reply["receipt"]
            .as_str()
            .filter(|s| s.len() == 44)
            .ok_or(Failure::Protocol)?;
        if let Some(expected) = self.receipt.as_deref() {
            if receipt != expected {
                return Err(Failure::Protocol);
            }
            return Ok(Event::FileSaved(token, false));
        }
        self.receipt = Some(receipt.to_owned());
        let mut allowed = true;
        let mut lines = Vec::new();
        let mut insert = 0;
        let plan = &reply["plan"];
        if let Some(policy) = self.attachment_policy() {
            let label = self.label.as_deref().ok_or(Failure::Protocol)?;
            let bytes = plan["bytes"]
                .as_u64()
                .filter(|n| *n <= 8192)
                .ok_or(Failure::Protocol)?;
            if plan["label"] != label || plan["storagePolicy"] != policy {
                return Err(Failure::Protocol);
            }
            insert = 1;
            lines.push(format!("{label} · {bytes} bytes"));
            lines.push(if policy == "localOnly" {
                "This Mac only. Manual backups include this file.".into()
            } else {
                "Eligible for iCloud Keychain sync.".into()
            });
        } else if self.format == "chain-archive" {
            for kind in ["insert", "unchanged", "conflicts"] {
                let ids = plan[kind]
                    .as_array()
                    .filter(|r| r.len() <= 10_000)
                    .ok_or(Failure::Protocol)?;
                if kind == "insert" {
                    insert = ids.len();
                }
                if kind == "conflicts" && !ids.is_empty() {
                    allowed = false;
                }
                for id in ids {
                    let id = id
                        .as_str()
                        .filter(|s| chain_engine::wire::valid_uuid(s))
                        .ok_or(Failure::Protocol)?;
                    lines.push(format!("{kind}  {id}"));
                }
            }
            if plan["activeOrStoredGrants"]
                .as_u64()
                .ok_or(Failure::Protocol)?
                > 0
            {
                allowed = false;
                lines.push("Existing agent grants prevent restoration.".into());
            }
        } else {
            for row in plan
                .as_array()
                .filter(|r| r.len() <= 20_000)
                .ok_or(Failure::Protocol)?
            {
                let n = row["row"].as_u64().ok_or(Failure::Protocol)?;
                let status = row["status"].as_str().ok_or(Failure::Protocol)?;
                match status {
                    "insert" => insert += 1,
                    "unchanged" => (),
                    "conflict" | "invalidInput" => allowed = false,
                    _ => return Err(Failure::Protocol),
                }
                lines.push(format!(
                    "Row {n}  {status}  {}",
                    row["label"].as_str().unwrap_or("")
                ));
            }
        }
        Ok(Event::FileReview(
            token,
            FileReview {
                job: self,
                lines,
                insert,
                allowed: allowed && insert != 0,
            },
        ))
    }
}
