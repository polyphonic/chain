//! Vault, folder and agent-access panels for the owner view.
//!
//! Panels never hold credential values. Resize, focus loss, Esc and lock close
//! them; revoking a grant needs a fully visible review and the typed word
//! REVOKE (paste cannot type it). Native validation, revision checks and audit
//! remain authoritative in the helper.
use super::App;
use crate::confirmation::wrap;
use crate::surface::{Erase, Frame, Line, Pane, Rect, TextRows};
use crate::ui::display_safe;
use chain_engine::wire::Summary;
use chain_owner_client::{Action, GrantView};
use crossterm::event::{KeyCode, KeyEvent, KeyModifiers};
use opentui::style::Attributes;

const FILES: [(&str, &str); 8] = [
    ("Import Apple Passwords CSV", "apple-csv"),
    ("Import Chrome CSV", "chrome-csv"),
    ("Import Firefox CSV", "firefox-csv"),
    ("Import generic CSV", "generic-csv"),
    ("Back up to an encrypted archive", "backup"),
    ("Restore an encrypted archive", "chain-archive"),
    ("Import a small file · iCloud Keychain", "attachment"),
    ("Import a small file · this Mac only", "attachment-local"),
];

pub enum Kind {
    New(Vec<chain_engine::policy::Category>),
    Files,
    FileReview(chain_owner_client::FileReview),
    Vaults(Vec<(String, String)>),
    Activity(Vec<String>),
    Projects(chain_owner_client::ProjectCatalog),
    Folders {
        summary: Summary,
        revision: String,
        folders: Vec<(String, String)>,
    },
    Grants {
        summary: Summary,
        grants: Vec<GrantView>,
    },
    /// Actions valid for the current selection: (key, title, explanation).
    /// Running one replays its shortcut, so every review still applies.
    Menu(Vec<(char, &'static str, &'static str)>),
    /// Local password check findings by label. Read-only; never values.
    Health {
        checked: usize,
        breach_checked: bool,
        findings: Vec<(String, Vec<&'static str>)>,
    },
}
pub struct Panel {
    pub kind: Kind,
    pub selection: usize,
    /// Typed confirmation for revoking the selected grant.
    pub revoking: Option<String>,
}
impl Panel {
    pub fn new(kind: Kind) -> Self {
        Self {
            kind,
            selection: 0,
            revoking: None,
        }
    }
    fn count(&self) -> usize {
        match &self.kind {
            Kind::Vaults(rows) => rows.len(),
            Kind::Projects(catalog) => catalog.folders.len(),
            Kind::Files => FILES.len(),
            Kind::FileReview(review) => review.lines.len(),
            Kind::Folders { folders, .. } => folders.len() + 1,
            Kind::Grants { grants, .. } => grants.len(),
            Kind::Health { .. } | Kind::Activity(_) => 0,
            Kind::Menu(actions) => actions.len(),
            Kind::New(kinds) => kinds.len(),
        }
    }
    pub fn title(&self) -> &'static str {
        match self.kind {
            Kind::Vaults(_) => {
                " VAULTS · Enter switches · n new · r rename · D delete · Esc closes "
            }
            Kind::Folders { .. } => " FOLDER · Enter assigns · Esc closes ",
            Kind::Projects(_) => " FOLDERS · n new · r rename · D delete · Esc closes ",
            Kind::Files => " IMPORT AND RECOVERY · Enter chooses · Esc closes ",
            Kind::FileReview(_) => " FILE PREVIEW · ↑↓ scroll · Enter reviews · Esc closes ",
            Kind::Grants { .. } => {
                " AGENT ACCESS · n grant · Enter reviews revoke · c revoke a client · Esc closes "
            }
            Kind::Health { .. } => " LOCAL PASSWORD CHECK · ↑↓ scroll · Esc closes ",
            Kind::Activity(_) => " ACCESS ACTIVITY · ↑↓ scroll · Esc closes ",
            Kind::Menu(_) => " ACTIONS · ↑↓ choose · Enter runs · Esc closes ",
            Kind::New(_) => " New item · ↑↓ choose · Enter create · Esc back ",
        }
    }
    /// Complete panel text for `width` columns.
    pub fn lines(&self, current_vault: &str, width: u16) -> Vec<String> {
        let mark = |i: usize| if i == self.selection { "›" } else { " " };
        let mut lines = Vec::new();
        match &self.kind {
            Kind::Files => lines.extend(
                FILES
                    .iter()
                    .enumerate()
                    .map(|(i, (label, _))| format!("{} {label}", mark(i))),
            ),
            Kind::FileReview(review) => {
                lines.push(if review.allowed && review.insert == 1 {
                    "1 record to insert. Enter to review.".into()
                } else if review.allowed {
                    format!("{} records to insert. Enter to review.", review.insert)
                } else {
                    "Nothing can be applied.".into()
                });
            }
            Kind::Projects(catalog) => {
                if catalog.folders.is_empty() {
                    lines.push("Press n to create the first folder.".into());
                }
                for (i, folder) in catalog.folders.iter().enumerate() {
                    lines.push(format!(
                        "{} {}",
                        mark(i),
                        display_safe(folder["name"].as_str().unwrap_or_default())
                    ));
                }
            }
            Kind::Activity(rows) => {
                if rows.is_empty() {
                    lines.push("No activity in this vault yet.".into());
                }
                for row in rows {
                    lines.extend(wrap(&display_safe(row), width));
                }
            }
            Kind::Vaults(rows) => {
                for (i, (id, name)) in rows.iter().enumerate() {
                    let current = if id.eq_ignore_ascii_case(current_vault) {
                        " · current"
                    } else {
                        ""
                    };
                    lines.push(format!("{} {}{current}", mark(i), display_safe(name)));
                }
                lines.push(String::new());
                lines.push("Switching locks this session and unlocks the chosen vault.".into());
            }
            Kind::Folders {
                summary, folders, ..
            } => {
                lines.extend(wrap(
                    &format!("Folder for {}", display_safe(&summary.label)),
                    width,
                ));
                lines.push(format!("{} Unfiled (clear folder)", mark(0)));
                for (i, (_, name)) in folders.iter().enumerate() {
                    lines.push(format!("{} {}", mark(i + 1), display_safe(name)));
                }
                lines.push(String::new());
                lines.push("Credentials stay unchanged; only the folder reference moves.".into());
            }
            Kind::Grants { summary, grants } => {
                lines.extend(wrap(
                    &format!("Agent access for {}", display_safe(&summary.label)),
                    width,
                ));
                if grants.is_empty() {
                    lines.push("No agent grants for this item.".into());
                    lines.push("Agent access is denied by default.".into());
                    lines.push("Press n to grant selected fields to one client.".into());
                    return lines;
                }
                for (i, grant) in grants.iter().enumerate() {
                    let client = if grant.any_agent {
                        "ANY agent".to_owned()
                    } else {
                        display_safe(&grant.agent)
                    };
                    lines.push(format!(
                        "{} {client} · {}",
                        mark(i),
                        grant
                            .fields
                            .iter()
                            .map(|f| display_safe(f))
                            .collect::<Vec<_>>()
                            .join(", ")
                    ));
                }
                if let Some(grant) = grants.get(self.selection) {
                    lines.push(String::new());
                    lines.push(
                        if grant.on_use {
                            "Approval: fresh owner approval on every use"
                        } else {
                            "Approval: automatic reads while authorized"
                        }
                        .into(),
                    );
                    lines.push(match &grant.expires {
                        Some(when) => format!("Expires: {}", display_safe(when)),
                        None if grant.standing => "WARNING: standing access until revoked".into(),
                        None => "Inactive: requires reauthorization".into(),
                    });
                    lines.extend(wrap(
                        &format!(
                            "Scope: {} item(s); revoking removes the whole grant.",
                            grant.items
                        ),
                        width,
                    ));
                    lines.push("Launcher labels are not verified identities.".into());
                    lines.push("Revocation cannot recall values already disclosed.".into());
                    if let Some(typed) = &self.revoking {
                        lines.push(String::new());
                        lines.push(format!("Type REVOKE: {typed}"));
                        lines.push("Enter confirms · Esc cancels".into());
                    }
                }
            }
            Kind::Menu(actions) => {
                for (i, (key, title, _)) in actions.iter().enumerate() {
                    lines.push(format!("{} {key}  {title}", mark(i)));
                }
            }
            Kind::New(kinds) => {
                lines.extend(kinds.iter().enumerate().map(|(i, kind)| {
                    format!("{} {}", mark(i), crate::browser::category_title(*kind))
                }));
            }
            Kind::Health {
                checked,
                breach_checked,
                findings,
            } => {
                lines.push(format!(
                    "{checked} logins checked · {} need review",
                    findings.len()
                ));
                lines.push(
                    if *breach_checked {
                        "Breach ranges were checked with your consent."
                    } else {
                        "No network request. Breaches not checked."
                    }
                    .into(),
                );
                lines.push("No finding is a guarantee of strength.".into());
                lines.push(String::new());
                for (label, concerns) in findings {
                    lines.extend(wrap(&display_safe(label), width));
                    lines.extend(concerns.iter().map(|c| format!("  {c}")));
                }
                if !findings.is_empty() {
                    lines.push(String::new());
                }
                lines.extend(wrap(
                    "Change flagged passwords at their providers, then save unique replacements.",
                    width,
                ));
            }
        }
        lines
    }
    /// The whole panel, including any review, must be visible before it acts.
    /// The read-only password check scrolls instead.
    pub fn fits(&self, current_vault: &str, area: Rect) -> bool {
        if matches!(
            self.kind,
            Kind::Health { .. }
                | Kind::Activity(_)
                | Kind::Menu(_)
                | Kind::New(_)
                | Kind::Projects(_)
                | Kind::FileReview(_)
        ) {
            return area.width >= 50 && area.height >= 6;
        }
        area.width >= 50
            && self
                .lines(current_vault, area.width.saturating_sub(4))
                .len()
                + 2
                <= usize::from(area.height)
    }
}

pub enum Outcome {
    New(chain_engine::policy::Category),
    None,
    Close,
    Prompt(Box<super::prompt::Purpose>),
    StartGrant,
    Submit(Box<Action>),
    Switch(String),
    DeleteVault,
    /// Replay this shortcut (the menu never bypasses a shortcut's checks).
    Run(char),
}

impl App {
    pub(super) fn open_panel(&mut self, action: fn(u64, Summary) -> Action) {
        let Some(row) = self.selected().cloned() else {
            return;
        };
        self.hide();
        self.submit(action(self.serial, row));
    }
    pub(super) fn panel_key(&mut self, key: KeyEvent) -> Outcome {
        let area = self.detail_area;
        let vault = self.config.vault.clone();
        let Some(panel) = self.panel.as_mut() else {
            return Outcome::None;
        };
        if key
            .modifiers
            .intersects(KeyModifiers::CONTROL | KeyModifiers::ALT | KeyModifiers::SUPER)
        {
            return Outcome::None;
        }
        if let Some(typed) = panel.revoking.as_mut() {
            match key.code {
                KeyCode::Esc => panel.revoking = None,
                KeyCode::Backspace => {
                    typed.pop();
                }
                KeyCode::Char(c) if c.is_ascii_alphabetic() && typed.len() < 8 => typed.push(c),
                KeyCode::Enter if typed == "REVOKE" && panel.fits(&vault, area) => {
                    if let Kind::Grants { summary, grants } = &panel.kind {
                        if let Some(grant) = grants.get(panel.selection) {
                            return Outcome::Submit(Box::new(Action::RevokeGrant(
                                self.serial,
                                summary.clone(),
                                grant.clone(),
                            )));
                        }
                    }
                }
                _ => {}
            }
            return Outcome::None;
        }
        match key.code {
            KeyCode::Esc => return Outcome::Close,
            KeyCode::Char(c @ ('n' | 'r' | 'D'))
                if matches!(panel.kind, Kind::Projects(_)) && panel.fits(&vault, area) =>
            {
                let Kind::Projects(catalog) = &panel.kind else {
                    unreachable!()
                };
                let index = (c != 'n').then_some(panel.selection);
                if index.is_some_and(|i| i >= catalog.folders.len()) {
                    return Outcome::None;
                }
                return Outcome::Prompt(Box::new(super::prompt::Purpose::Project(
                    catalog.clone(),
                    index,
                    c == 'D',
                )));
            }
            KeyCode::Char('n') if matches!(panel.kind, Kind::Vaults(_)) => {
                return Outcome::Prompt(Box::new(super::prompt::Purpose::VaultCreate))
            }
            KeyCode::Char('r') if matches!(panel.kind, Kind::Vaults(_)) => {
                return Outcome::Prompt(Box::new(super::prompt::Purpose::VaultRename))
            }
            KeyCode::Char('D') if matches!(panel.kind, Kind::Vaults(_)) => {
                return Outcome::DeleteVault
            }
            KeyCode::Char('n') if matches!(panel.kind, Kind::Grants { .. }) => {
                return Outcome::StartGrant
            }
            KeyCode::Char('c') if matches!(panel.kind, Kind::Grants { .. }) => {
                return Outcome::Prompt(Box::new(super::prompt::Purpose::RevokeClient))
            }
            KeyCode::Down | KeyCode::Char('j')
                if matches!(panel.kind, Kind::Health { .. } | Kind::Activity(_)) =>
            {
                let total = panel.lines(&vault, area.width.saturating_sub(4)).len();
                let page = usize::from(area.height.saturating_sub(2));
                panel.selection = (panel.selection + 1).min(total.saturating_sub(page))
            }
            KeyCode::Down | KeyCode::Char('j') => {
                panel.selection = (panel.selection + 1).min(panel.count().saturating_sub(1))
            }
            KeyCode::Up | KeyCode::Char('k') => panel.selection = panel.selection.saturating_sub(1),
            KeyCode::Enter if panel.fits(&vault, area) => match &panel.kind {
                Kind::New(kinds) => {
                    if let Some(kind) = kinds.get(panel.selection) {
                        return Outcome::New(*kind);
                    }
                }
                Kind::Files => {
                    return Outcome::Prompt(Box::new(super::prompt::Purpose::FilePath(
                        FILES[panel.selection].1,
                    )))
                }
                Kind::FileReview(review) => {
                    if review.allowed {
                        return Outcome::Prompt(Box::new(super::prompt::Purpose::FileConfirm(
                            review.job.clone(),
                            review.insert,
                        )));
                    }
                }
                Kind::Vaults(rows) => {
                    if let Some((id, _)) = rows.get(panel.selection) {
                        if !id.eq_ignore_ascii_case(&vault) {
                            return Outcome::Switch(id.clone());
                        }
                        return Outcome::Close;
                    }
                }
                Kind::Folders {
                    summary,
                    revision,
                    folders,
                } => {
                    let folder = if panel.selection == 0 {
                        None
                    } else {
                        folders.get(panel.selection - 1).map(|(id, _)| id.clone())
                    };
                    if panel.selection == 0 || folder.is_some() {
                        return Outcome::Submit(Box::new(Action::Assign(
                            self.serial,
                            summary.clone(),
                            folder,
                            revision.clone(),
                        )));
                    }
                }
                Kind::Grants { grants, .. } => {
                    if !grants.is_empty() {
                        panel.revoking = Some(String::new());
                    }
                }
                Kind::Health { .. } | Kind::Activity(_) | Kind::Projects(_) => {}
                Kind::Menu(actions) => {
                    if let Some((key, _, _)) = actions.get(panel.selection) {
                        return Outcome::Run(*key);
                    }
                }
            },
            _ => {}
        }
        Outcome::None
    }
    pub(super) fn draw_panel(&self, frame: &mut Frame, area: Rect, theme: crate::theme::Theme) {
        let Some(panel) = &self.panel else { return };
        frame.paint(Erase, area);
        let text = if let (true, Kind::Menu(actions)) =
            (panel.fits(&self.config.vault, area), &panel.kind)
        {
            // A window of actions around the selection, with the selected
            // action's explanation pinned underneath.
            let width = area.width.saturating_sub(4);
            let explanation = actions
                .get(panel.selection)
                .map(|(_, _, e)| wrap(e, width))
                .unwrap_or_default();
            let room = usize::from(area.height.saturating_sub(5)).max(1);
            let start = (panel.selection + 1).saturating_sub(room);
            let mut text: Vec<Line> = panel
                .lines(&self.config.vault, width)
                .into_iter()
                .skip(start)
                .take(room)
                .map(Line::from)
                .collect();
            text.resize_with(room + 1, || Line::from(""));
            text.extend(explanation.into_iter().map(Line::from));
            text
        } else if panel.fits(&self.config.vault, area) {
            // Only the read-only check scrolls; `selection` is its line offset.
            let skip = match &panel.kind {
                Kind::Health { .. } | Kind::Activity(_) => panel.selection,
                Kind::Projects(_) => {
                    (panel.selection + 1).saturating_sub(usize::from(area.height.saturating_sub(2)))
                }
                _ => 0,
            };
            let mut lines = panel
                .lines(&self.config.vault, area.width.saturating_sub(4))
                .into_iter()
                .skip(skip)
                .map(Line::from)
                .collect::<Vec<_>>();
            if let Kind::FileReview(review) = &panel.kind {
                lines.extend(
                    review
                        .lines
                        .iter()
                        .skip(panel.selection)
                        .take(usize::from(area.height.saturating_sub(3)))
                        .map(|s| Line::from(display_safe(s))),
                );
            }
            lines
        } else {
            vec![Line::from(
                "Resize to review the complete panel. Esc closes.",
            )]
        };
        frame.paint(
            TextRows::new(text).wrapped().style(theme.panel()).block(
                Pane::default()
                    .borders(opentui::style::Sides::ALL)
                    .title(panel.title())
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
    fn grant_review_shows_scope_and_needs_room() {
        let summary: Summary = serde_json::from_value(json!({"id":"00000000-0000-0000-0000-000000000100","label":"Synthetic Login","category":"password","createdAt":"2026-01-01T00:00:00Z","updatedAt":"2026-01-01T00:00:00Z"})).unwrap();
        let grant = GrantView {
            raw: json!({}),
            id: "a".into(),
            agent: "synthetic-agent".into(),
            any_agent: false,
            on_use: true,
            standing: true,
            expires: None,
            items: 2,
            fields: vec!["username".into()],
        };
        let mut panel = Panel::new(Kind::Grants {
            summary,
            grants: vec![grant],
        });
        let text = panel.lines("", 60).join("\n");
        assert!(text.contains("WARNING: standing access until revoked"));
        assert!(text.contains("Scope: 2 item(s)"));
        assert!(text.contains("fresh owner approval"));
        panel.revoking = Some(String::new());
        assert!(panel.lines("", 60).join("\n").contains("Type REVOKE:"));
        assert!(!panel.fits("", Rect::new(0, 0, 60, 8)));
        assert!(panel.fits("", Rect::new(0, 0, 60, 30)));
        assert!(
            !panel.fits("", Rect::new(0, 0, 40, 30)),
            "narrow panels never act"
        );
    }
}
