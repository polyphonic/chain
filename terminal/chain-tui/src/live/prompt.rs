//! Single-line owner prompts: tags, attachment export, QR enrollment, vault
//! create/rename and the grant-creation steps with their typed review.
//!
//! Prompts hold no credential values (an exported attachment is written by the
//! client straight to a new private file). Resize, focus loss, Esc and lock
//! close them. Paste may fill data fields but never the GRANT confirmation.
use super::panel;
use super::App;
use crate::confirmation::wrap;
use crate::surface::{Erase, Frame, Line, Pane, Rect, TextRows};
use crate::ui::display_safe;
use chain_engine::policy::Category;
use chain_engine::wire::Summary;
use chain_owner_client::FileJob;
use chain_owner_client::{Action, GrantRequest, MfaSource, PreparedMfa, RevocationPlan};
use crossterm::event::{KeyCode, KeyEvent, KeyModifiers};
use opentui::style::Attributes;
use std::path::PathBuf;
use unicode_segmentation::UnicodeSegmentation;

#[derive(Clone)]
pub enum Purpose {
    Tags(Summary),
    AttachmentField(Summary, Vec<String>),
    AttachmentPath(Summary, String),
    QrPath,
    VaultCreate,
    VaultRename,
    Project(chain_owner_client::ProjectCatalog, Option<usize>, bool),
    FilePath(&'static str),
    FileLabel(FileJob),
    FilePassword(FileJob, Option<zeroize::Zeroizing<String>>),
    FileConfirm(FileJob, usize),
    GrantAgent(Summary, Vec<String>),
    GrantFields(Summary, Option<String>, Vec<String>),
    GrantDuration(Summary, Option<String>, Vec<String>),
    GrantApproval(Summary, Option<String>, Vec<String>, Option<u32>),
    GrantConfirm(Summary, GrantRequest),
    /// Client label whose grants in this vault should be reviewed for removal.
    RevokeClient,
    RevokeClientConfirm(RevocationPlan),
    WifiQrPath(Summary),
    /// Delete the current (empty) vault, named for review.
    VaultDelete(String),
    /// A concealed otpauth URI for this login (never echoed).
    MfaUri(Summary),
    MfaPath(Summary),
    MfaConfirm(Summary, PreparedMfa),
    WifiQrConfirm(Summary, PathBuf),
}
impl Purpose {
    /// Typed confirmations: letters (and a space) only, never pasted.
    fn typed_word(&self) -> Option<&'static str> {
        match self {
            Self::GrantConfirm(..) => Some("GRANT"),
            Self::RevokeClientConfirm(plan) if plan.shared > 0 => Some("REVOKE SHARED"),
            Self::RevokeClientConfirm(_) => Some("REVOKE"),
            Self::WifiQrConfirm(..) => Some("EXPORT"),
            Self::VaultDelete(_) => Some("DELETE"),
            Self::Project(_, _, true) => Some("DELETE"),
            Self::FileConfirm(job, _) => Some(if job.format == "chain-archive" {
                "RESTORE"
            } else {
                "IMPORT"
            }),
            _ => None,
        }
    }
}
pub struct Prompt {
    pub purpose: Purpose,
    pub value: String,
}
impl Prompt {
    pub fn new(purpose: Purpose, value: impl Into<String>) -> Self {
        Self {
            purpose,
            value: value.into(),
        }
    }
    fn limit(&self) -> usize {
        if let Some(word) = self.purpose.typed_word() {
            return word.len();
        }
        match self.purpose {
            Purpose::Tags(_) => 32 * 129,
            Purpose::AttachmentPath(..)
            | Purpose::QrPath
            | Purpose::WifiQrPath(_)
            | Purpose::MfaPath(_) => 1024,
            Purpose::MfaUri(_) => 8192,
            Purpose::FilePath(_) => 4096,
            Purpose::FilePassword(..) => 512,
            _ => 256,
        }
    }
    fn heading(&self) -> String {
        match &self.purpose {
            Purpose::Tags(s) => format!("Tags for {} (comma separated)", display_safe(&s.label)),
            Purpose::AttachmentField(_, fields) => {
                format!("Attachment field to export ({})", fields.join(", "))
            }
            Purpose::AttachmentPath(_, field) => format!(
                "Save {} to a new absolute path (never overwrites):",
                display_safe(field)
            ),
            Purpose::QrPath => {
                "Private QR image path (absolute PNG/JPEG); creates an unsaved OTP draft:".into()
            }
            Purpose::VaultCreate => "Name for the new vault:".into(),
            Purpose::VaultRename => "New name for this vault:".into(),
            Purpose::Project(catalog, Some(i), delete) => {
                let name = display_safe(catalog.folders[*i]["name"].as_str().unwrap_or_default());
                if *delete {format!("Remove folder {name}? Items stay in the vault as Unfiled. Type DELETE:")}
                else {format!("New name for folder {name}:")}
            }
            Purpose::Project(_, None, _) => "Name for the new folder:".into(),
            Purpose::FilePath("backup") => "New absolute path for the encrypted backup (never overwrites):".into(),
            Purpose::FilePath("chain-archive") => "Absolute path of the encrypted recovery archive:".into(),
            Purpose::FilePath("attachment") => "File path · Keychain up to 16 KiB. For larger files, use KeePass:".into(),
            Purpose::FileLabel(_) => "Title for this file in the vault:".into(),
            Purpose::FilePath(_) => "Absolute path of your private CSV export:".into(),
            Purpose::FilePassword(job, confirmation) => format!("{} for {} (hidden, 16–512 bytes):",
                if confirmation.is_some() { "Confirm new recovery password" } else { "Recovery password" }, display_safe(&job.path)),
            Purpose::FileConfirm(job, _) if job.attachment_policy().is_some() => {
                let location = "iCloud Keychain";
                format!("Save {} as {} ({location})? Type IMPORT:", display_safe(&job.path),
                    display_safe(job.label.as_deref().unwrap_or_default()))
            }
            Purpose::FileConfirm(job, count) => format!("Add {count} records from {} to this vault? Type {}:",
                display_safe(&job.path), self.purpose.typed_word().unwrap_or_default()),
            Purpose::GrantAgent(..) => {
                "Client label (as passed to chain mcp --agent), or * for any agent:".into()
            }
            Purpose::GrantFields(_, _, fields) => format!(
                "Fields to share (comma separated; readable: {}):",
                fields.join(", ")
            ),
            Purpose::GrantDuration(..) => {
                "Minutes of access (1–1440), or standing for access until revoked:".into()
            }
            Purpose::GrantApproval(..) => "Require your approval on every read? (y/n):".into(),
            Purpose::GrantConfirm(..) => "Grant agent access?".into(),
            Purpose::RevokeClient => {
                "Revoke a client's access in this vault on this device. Client label (as passed to chain mcp --agent):".into()
            }
            Purpose::RevokeClientConfirm(_) => "Revoke client access?".into(),
            Purpose::WifiQrPath(s) => format!(
                "Enter a new absolute PNG path for the Wi-Fi QR (never overwrites): {}",
                display_safe(&s.label)
            ),
            Purpose::WifiQrConfirm(..) => "Export the Wi-Fi QR?".into(),
            Purpose::MfaUri(s) => format!(
                "Paste the otpauth://totp URI for {} (hidden as you type):",
                display_safe(&s.label)
            ),
            Purpose::MfaPath(s) => format!(
                "Private QR image path (absolute PNG/JPEG) for {}:",
                display_safe(&s.label)
            ),
            Purpose::MfaConfirm(s, _) => {
                format!("Add an authenticator to {}?", display_safe(&s.label))
            }
            Purpose::VaultDelete(name) => {
                format!("Delete the vault {} from synced devices?", display_safe(name))
            }
        }
    }
    pub fn lines(&self, width: u16) -> Vec<String> {
        let mut lines = wrap(&self.heading(), width);
        if let Purpose::GrantConfirm(summary, request) = &self.purpose {
            lines.push(String::new());
            lines.extend(wrap(
                &format!("Entry: {}", display_safe(&summary.label)),
                width,
            ));
            lines.push(match &request.agent {
                Some(agent) => format!("Client label: {}", display_safe(agent)),
                None => "Client: ANY launcher-selected agent".into(),
            });
            lines.push("Launcher labels are not verified identities.".into());
            lines.extend(wrap(
                &format!(
                    "Fields: {}",
                    request
                        .fields
                        .iter()
                        .map(|f| display_safe(f))
                        .collect::<Vec<_>>()
                        .join(", ")
                ),
                width,
            ));
            lines.push(match request.ttl_seconds {
                Some(seconds) => format!("Lifetime: {} minute(s)", seconds / 60),
                None => "WARNING: standing access until revoked".into(),
            });
            lines.push(
                if request.on_use {
                    "Approval: fresh owner approval on every use"
                } else {
                    "Approval: automatic reads while authorized"
                }
                .into(),
            );
            lines.extend(wrap("Granted values are returned to the MCP host and may enter logs or model context. Revocation cannot recall values already disclosed.", width));
            lines.push(String::new());
            lines.push(format!("Type GRANT: {}", self.value));
        } else if let Purpose::MfaConfirm(login, mfa) = &self.purpose {
            lines.push(String::new());
            let shown = |v: &str| {
                if v.is_empty() {
                    "(none)".to_owned()
                } else {
                    display_safe(v)
                }
            };
            lines.extend(wrap(&format!("Issuer: {}", shown(&mfa.issuer)), width));
            lines.extend(wrap(&format!("Account: {}", shown(&mfa.account)), width));
            let label: String = login.label.chars().take(60).collect();
            lines.extend(wrap(
                &format!(
                    "Saved as: {} MFA, linked to this login",
                    display_safe(&label)
                ),
                width,
            ));
            lines.push("The seed stays hidden and is never shown here.".into());
            lines.push(String::new());
            lines.push("Enter saves and links · Esc cancels".into());
            return lines;
        } else if matches!(
            &self.purpose,
            Purpose::MfaUri(_) | Purpose::FilePassword(..)
        ) {
            let count = self.value.chars().count();
            lines.push(if count == 0 {
                "> ".into()
            } else {
                format!(
                    "> {} ({count} characters, hidden)",
                    "•".repeat(count.min(24))
                )
            });
        } else if let Purpose::VaultDelete(_) = &self.purpose {
            lines.push(String::new());
            lines.extend(wrap(
                "Only an empty vault can be deleted: no entries, Trash items or agent grants. This cannot be undone.",
                width,
            ));
            lines.push("The session locks; the default vault opens next.".into());
            lines.push(String::new());
            lines.push(format!("Type DELETE: {}", self.value));
        } else if let Purpose::WifiQrConfirm(_, path) = &self.purpose {
            lines.push(String::new());
            lines.extend(wrap(
                &format!("Destination: {}", display_safe(&path.to_string_lossy())),
                width,
            ));
            lines.extend(wrap(
                "The PNG contains the network password. This creates an unencrypted image readable by your account.",
                width,
            ));
            lines.push(String::new());
            lines.push(format!("Type EXPORT: {}", self.value));
        } else if let Purpose::RevokeClientConfirm(plan) = &self.purpose {
            lines.push(String::new());
            lines.push(format!("Client label: {}", display_safe(&plan.agent)));
            lines.push("Launcher labels are not verified identities.".into());
            lines.extend(wrap(
                &format!(
                    "Remove {} grant(s) in this vault on this device.",
                    plan.grants
                ),
                width,
            ));
            lines.extend(wrap(
                &if plan.shared > 0 {
                    format!(
                        "Includes {} shared grant(s): OTHER clients lose access too.",
                        plan.shared
                    )
                } else {
                    "Other client-specific grants stay in place.".into()
                },
                width,
            ));
            lines.extend(wrap(
                "All items and fields in these grants lose permission. Previously disclosed values cannot be recalled.",
                width,
            ));
            lines.push(String::new());
            lines.push(format!(
                "Type {}: {}",
                self.purpose.typed_word().unwrap_or_default(),
                self.value
            ));
        } else {
            lines.push(format!("> {}", display_safe(&self.value)));
        }
        lines.push("Enter continues · Esc cancels".into());
        lines
    }
    pub fn fits(&self, area: Rect) -> bool {
        area.width >= 50
            && self.lines(area.width.saturating_sub(4)).len() + 2 <= usize::from(area.height)
    }
    fn push(&mut self, text: &str) {
        for g in text.graphemes(true) {
            if g.chars().any(char::is_control) || self.value.len() + g.len() > self.limit() {
                continue;
            }
            self.value.push_str(g);
        }
    }
}

fn parse_tags(value: &str) -> Option<Vec<String>> {
    let mut tags: Vec<String> = Vec::new();
    for tag in value.split(',').map(str::trim).filter(|t| !t.is_empty()) {
        if tag.len() > 128 || tags.iter().any(|t| t == tag) {
            return None;
        }
        tags.push(tag.to_owned());
    }
    (tags.len() <= 32).then_some(tags)
}
fn valid_agent(value: &str) -> bool {
    chain_engine::policy::valid_agent(value.as_bytes())
}

fn next_prompt(prompt: Prompt) -> Next {
    Next::Prompt(Box::new(prompt))
}
pub enum Next {
    Stay,
    Close(&'static str),
    Prompt(Box<Prompt>),
    Submit(Box<Action>),
    CreateVault(String),
}

impl App {
    pub(super) fn open_prompt(&mut self, purpose: Purpose, value: &str) {
        self.hide();
        self.prompt = Some(Prompt::new(purpose, value));
        self.status = "Type a value · Enter continues · Esc cancels.";
    }
    pub(super) fn prompt_paste(&mut self, text: &str) {
        if let Some(prompt) = self.prompt.as_mut() {
            if prompt.purpose.typed_word().is_none() {
                prompt.push(&text.replace(['\n', '\r'], ""));
            }
        }
    }
    pub(super) fn prompt_key(&mut self, key: KeyEvent) -> Next {
        let area = self.detail_area;
        let serial = self.serial;
        let Some(prompt) = self.prompt.as_mut() else {
            return Next::Stay;
        };
        if key
            .modifiers
            .intersects(KeyModifiers::CONTROL | KeyModifiers::ALT | KeyModifiers::SUPER)
        {
            return Next::Stay;
        }
        match key.code {
            KeyCode::Esc => return Next::Close("Cancelled. Nothing changed."),
            KeyCode::Backspace => {
                if let Some((i, _)) = prompt.value.grapheme_indices(true).next_back() {
                    prompt.value.truncate(i);
                }
            }
            KeyCode::Char(c) => {
                if prompt.purpose.typed_word().is_none() || c.is_ascii_alphabetic() || c == ' ' {
                    prompt.push(&c.to_string());
                }
            }
            KeyCode::Enter if prompt.fits(area) => {
                let value = prompt.value.trim().to_owned();
                if let Some(word) = prompt.purpose.typed_word() {
                    if prompt.value != word {
                        return Next::Stay;
                    }
                }
                return match prompt.purpose.clone() {
                    Purpose::Tags(summary) => match parse_tags(&prompt.value) {
                        Some(tags) => {
                            Next::Submit(Box::new(Action::SetTags(serial, summary, tags)))
                        }
                        None => {
                            Next::Close("Tags not accepted: at most 32 unique tags of 128 bytes.")
                        }
                    },
                    Purpose::AttachmentField(summary, fields) => {
                        if fields.contains(&value) {
                            next_prompt(Prompt::new(Purpose::AttachmentPath(summary, value), ""))
                        } else {
                            Next::Close("No attachment field with that name.")
                        }
                    }
                    Purpose::AttachmentPath(summary, field) => {
                        if value.starts_with('/') {
                            Next::Submit(Box::new(Action::ExportAttachment(
                                serial,
                                summary,
                                field,
                                PathBuf::from(value),
                            )))
                        } else {
                            Next::Close("Choose an absolute path for the new file.")
                        }
                    }
                    Purpose::QrPath => {
                        if value.starts_with('/') {
                            Next::Submit(Box::new(Action::DecodeQr(serial, PathBuf::from(value))))
                        } else {
                            Next::Close("Choose an absolute image path.")
                        }
                    }
                    Purpose::VaultCreate => {
                        if value.is_empty() || value.len() > 128 {
                            Next::Close("Vault names are 1–128 bytes.")
                        } else {
                            Next::CreateVault(value)
                        }
                    }
                    Purpose::FilePath(format) => {
                        if !value.starts_with('/') {
                            return Next::Close("Choose an absolute file path.");
                        }
                        let job = FileJob {
                            format,
                            path: value,
                            label: None,
                            receipt: None,
                        };
                        if job.attachment_policy().is_some() {
                            if std::fs::symlink_metadata(&job.path).is_ok_and(|info| info.is_file()
                                && info.len() > chain_engine::record::validate::INLINE_BYTES as u64) {
                                return Next::Close("Keychain files can be up to 16 KiB. Use KeePass for files up to 16 MiB.");
                            }
                            next_prompt(Prompt::new(Purpose::FileLabel(job), ""))
                        } else if matches!(format, "backup" | "chain-archive") {
                            next_prompt(Prompt::new(Purpose::FilePassword(job, None), ""))
                        } else {
                            Next::Submit(Box::new(Action::File(serial, job, None)))
                        }
                    }
                    Purpose::FileLabel(mut job) => {
                        if value.is_empty() {
                            return Next::Close("Choose a title for the file.");
                        }
                        job.label = Some(value);
                        Next::Submit(Box::new(Action::File(serial, job, None)))
                    }
                    Purpose::FilePassword(job, first) => {
                        let password = std::mem::take(&mut prompt.value);
                        if !(16..=512).contains(&password.len()) {
                            return Next::Close("Recovery passwords are 16–512 bytes.");
                        }
                        if job.format == "backup" && first.is_none() {
                            next_prompt(Prompt::new(
                                Purpose::FilePassword(job, Some(zeroize::Zeroizing::new(password))),
                                "",
                            ))
                        } else if first
                            .as_ref()
                            .is_some_and(|p| p.as_bytes() != password.as_bytes())
                        {
                            Next::Close("Passwords differ. No backup written.")
                        } else {
                            Next::Submit(Box::new(Action::File(serial, job, Some(password))))
                        }
                    }
                    Purpose::FileConfirm(job, _) if job.format == "chain-archive" => {
                        next_prompt(Prompt::new(Purpose::FilePassword(job, None), ""))
                    }
                    Purpose::FileConfirm(job, _) => {
                        Next::Submit(Box::new(Action::File(serial, job, None)))
                    }
                    Purpose::VaultRename => {
                        if value.is_empty() || value.len() > 128 {
                            Next::Close("Vault names are 1–128 bytes.")
                        } else {
                            Next::Submit(Box::new(Action::RenameVault(serial, value)))
                        }
                    }
                    Purpose::Project(mut catalog, index, delete) => {
                        if delete {
                            let Some(i) = index else {
                                return Next::Close("Choose a folder.");
                            };
                            catalog.folders.remove(i);
                        } else {
                            if value.is_empty()
                                || value.len() > 128
                                || catalog.folders.iter().enumerate().any(|(i, f)| {
                                    Some(i) != index
                                        && f["name"].as_str().is_some_and(|n| {
                                            n.to_lowercase() == value.to_lowercase()
                                        })
                                })
                            {
                                return Next::Close("Choose a unique folder name of 1–128 bytes.");
                            }
                            if let Some(i) = index {
                                catalog.folders[i]["name"] = serde_json::json!(value);
                            } else {
                                let id = uuid::Uuid::new_v4().to_string().to_uppercase();
                                catalog.folders.push(serde_json::json!({"id":id,"name":value,"symbol":"folder.fill","color":"graphite"}));
                            }
                        }
                        Next::Submit(Box::new(Action::SaveProjects(serial, catalog)))
                    }
                    Purpose::GrantAgent(summary, fields) => {
                        if value == "*" {
                            next_prompt(Prompt::new(
                                Purpose::GrantFields(summary, None, fields),
                                "",
                            ))
                        } else if valid_agent(&value) {
                            next_prompt(Prompt::new(
                                Purpose::GrantFields(summary, Some(value), fields),
                                "",
                            ))
                        } else {
                            Next::Close("Client labels are 1–64 ASCII letters, digits, . _ or -.")
                        }
                    }
                    Purpose::GrantFields(summary, agent, readable) => {
                        let mut chosen: Vec<String> = Vec::new();
                        for field in value.split(',').map(str::trim).filter(|f| !f.is_empty()) {
                            if !readable.iter().any(|r| r == field) {
                                return Next::Close(
                                    "Only agent-readable fields of this entry can be shared.",
                                );
                            }
                            if !chosen.iter().any(|c| c == field) {
                                chosen.push(field.to_owned());
                            }
                        }
                        if chosen.is_empty() {
                            Next::Close("Choose at least one field.")
                        } else {
                            next_prompt(Prompt::new(
                                Purpose::GrantDuration(summary, agent, chosen),
                                "15",
                            ))
                        }
                    }
                    Purpose::GrantDuration(summary, agent, fields) => {
                        let ttl = if value.eq_ignore_ascii_case("standing") {
                            None
                        } else {
                            match value.parse::<u32>() {
                                Ok(minutes) if (1..=1440).contains(&minutes) => Some(minutes * 60),
                                _ => return Next::Close("Enter 1–1440 minutes, or standing."),
                            }
                        };
                        next_prompt(Prompt::new(
                            Purpose::GrantApproval(summary, agent, fields, ttl),
                            "y",
                        ))
                    }
                    Purpose::GrantApproval(summary, agent, fields, ttl) => {
                        let on_use = match value.to_ascii_lowercase().as_str() {
                            "y" | "yes" => true,
                            "n" | "no" => false,
                            _ => return Next::Close("Answer y or n."),
                        };
                        next_prompt(Prompt::new(
                            Purpose::GrantConfirm(
                                summary,
                                GrantRequest {
                                    agent,
                                    fields,
                                    ttl_seconds: ttl,
                                    on_use,
                                },
                            ),
                            "",
                        ))
                    }
                    Purpose::GrantConfirm(summary, request) => {
                        Next::Submit(Box::new(Action::CreateGrant(serial, summary, request)))
                    }
                    Purpose::RevokeClient => {
                        if valid_agent(&value) {
                            Next::Submit(Box::new(Action::RevocationPlan(serial, value)))
                        } else {
                            Next::Close("Client labels are 1–64 ASCII letters, digits, . _ or -.")
                        }
                    }
                    Purpose::VaultDelete(_) => Next::Submit(Box::new(Action::DeleteVault(serial))),
                    Purpose::MfaUri(login) => {
                        // The raw value: never trimmed or rewritten.
                        let uri = prompt.value.clone();
                        if uri.is_empty() {
                            Next::Close("No URI entered. Nothing changed.")
                        } else {
                            Next::Submit(Box::new(Action::PrepareMfa(
                                serial,
                                login,
                                MfaSource::Uri(uri),
                            )))
                        }
                    }
                    Purpose::MfaPath(login) => {
                        if value.starts_with('/') {
                            Next::Submit(Box::new(Action::PrepareMfa(
                                serial,
                                login,
                                MfaSource::Qr(PathBuf::from(value)),
                            )))
                        } else {
                            Next::Close("Choose an absolute image path.")
                        }
                    }
                    Purpose::MfaConfirm(login, mfa) => match super::new_vault_id() {
                        Some(id) => Next::Submit(Box::new(Action::AddMfa(serial, login, mfa, id))),
                        None => Next::Close("Could not create an identifier. Nothing changed."),
                    },
                    Purpose::WifiQrPath(summary) => {
                        if value.starts_with('/') {
                            next_prompt(Prompt::new(
                                Purpose::WifiQrConfirm(summary, PathBuf::from(value)),
                                "",
                            ))
                        } else {
                            Next::Close("Choose an absolute path for the new PNG.")
                        }
                    }
                    Purpose::WifiQrConfirm(summary, path) => {
                        Next::Submit(Box::new(Action::WifiQr(serial, summary, Some(path))))
                    }
                    Purpose::RevokeClientConfirm(plan) => {
                        Next::Submit(Box::new(Action::RevokeAgent(serial, plan)))
                    }
                };
            }
            _ => {}
        }
        Next::Stay
    }
    /// Agent-readable fields of the presented entry (never values).
    pub(super) fn readable_fields(&self, summary: &Summary) -> Vec<String> {
        if !summary.category.agent_readable() {
            return Vec::new();
        }
        self.presentation
            .as_ref()
            .filter(|p| p.item.id.eq_ignore_ascii_case(&summary.id))
            .map(|p| {
                p.fields
                    .iter()
                    .filter(|f| f.kind.agent_readable())
                    .map(|f| f.key.clone())
                    .collect()
            })
            .unwrap_or_default()
    }
    pub(super) fn attachment_fields(&self, summary: &Summary) -> Vec<String> {
        self.presentation
            .as_ref()
            .filter(|p| p.item.id.eq_ignore_ascii_case(&summary.id))
            .map(|p| {
                p.fields
                    .iter()
                    .filter(|f| f.kind == chain_engine::policy::FieldType::Attachment)
                    .map(|f| f.key.clone())
                    .collect()
            })
            .unwrap_or_default()
    }
    pub(super) fn start_grant(&mut self) {
        let Some(panel::Panel {
            kind: panel::Kind::Grants { summary, .. },
            ..
        }) = &self.panel
        else {
            return;
        };
        let summary = summary.clone();
        let fields = self.readable_fields(&summary);
        if summary.category == Category::Deleted || fields.is_empty() {
            self.status = "This entry has no agent-readable fields; agent access stays denied.";
            return;
        }
        self.open_prompt(Purpose::GrantAgent(summary, fields), "");
    }
    pub(super) fn draw_prompt(&self, frame: &mut Frame, area: Rect, theme: crate::theme::Theme) {
        let Some(prompt) = &self.prompt else { return };
        frame.paint(Erase, area);
        let text = if prompt.fits(area) {
            prompt
                .lines(area.width.saturating_sub(4))
                .into_iter()
                .map(Line::from)
                .collect::<Vec<_>>()
        } else {
            vec![Line::from(
                "Resize to review the complete prompt. Esc cancels.",
            )]
        };
        let title = match prompt.purpose {
            Purpose::GrantConfirm(..) => " CONFIRM AGENT ACCESS ",
            Purpose::RevokeClientConfirm(_) => " CONFIRM CLIENT REVOCATION ",
            Purpose::WifiQrConfirm(..) => " CONFIRM WI-FI QR EXPORT ",
            Purpose::VaultDelete(_) => " CONFIRM VAULT DELETION ",
            Purpose::MfaConfirm(..) => " CONFIRM AUTHENTICATOR ",
            _ => " INPUT ",
        };
        frame.paint(
            TextRows::new(text).wrapped().style(theme.panel()).block(
                Pane::default()
                    .borders(opentui::style::Sides::ALL)
                    .title(title)
                    .border_style(theme.accent())
                    .style(theme.panel())
                    .title_style(theme.accent().add(Attributes::BOLD)),
            ),
            area,
        );
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn tags_and_grant_review() {
        assert_eq!(parse_tags(" a, b ,a"), None, "duplicates refused");
        assert_eq!(parse_tags("a, ,b"), Some(vec!["a".into(), "b".into()]));
        assert_eq!(parse_tags(""), Some(vec![]));
        let summary: Summary = serde_json::from_value(json!({"id":"00000000-0000-0000-0000-000000000100","label":"Synthetic Login","category":"password","createdAt":"2026-01-01T00:00:00Z","updatedAt":"2026-01-01T00:00:00Z"})).unwrap();
        let mut prompt = Prompt::new(
            Purpose::GrantConfirm(
                summary,
                GrantRequest {
                    agent: None,
                    fields: vec!["username".into()],
                    ttl_seconds: None,
                    on_use: true,
                },
            ),
            "",
        );
        let text = prompt.lines(60).join("\n");
        assert!(
            text.contains("ANY launcher-selected agent")
                && text.contains("WARNING: standing access until revoked")
        );
        assert!(text.contains("Revocation cannot recall"));
        prompt.push("GRANTX");
        assert_eq!(prompt.value, "GRANT", "the confirmation word is bounded");
        assert!(!prompt.fits(Rect::new(0, 0, 60, 10)));
    }

    #[test]
    fn client_revocation_review_names_shared_impact() {
        let plan = |shared| RevocationPlan {
            agent: "synthetic-agent".into(),
            grants: 2,
            shared,
            revision: "r".into(),
        };
        let exact = Prompt::new(Purpose::RevokeClientConfirm(plan(0)), "");
        let text = exact.lines(60).join("\n");
        assert!(text.contains("Remove 2 grant(s)") && text.contains("Type REVOKE: "));
        assert!(text.contains("Other client-specific grants stay in place."));
        let mut shared = Prompt::new(Purpose::RevokeClientConfirm(plan(1)), "");
        let text = shared.lines(60).join("\n");
        assert!(
            text.contains("OTHER clients lose access too") && text.contains("Type REVOKE SHARED: ")
        );
        shared.push("REVOKE SHARED!");
        assert_eq!(
            shared.value, "REVOKE SHARED",
            "bounded to the confirmation word"
        );
        assert!(
            !exact.fits(Rect::new(0, 0, 60, 8)),
            "the full review must be visible"
        );
    }
}
