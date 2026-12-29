//! Real owner-session view. Storage and authentication stay in the selected helper.
mod panel;
mod prompt;
mod view;
use crate::browser::{self, Focus, Section, SECTIONS};
use crate::confirmation::{Operation, Review};
use crate::editor::{Draft, Intent};
use crate::surface::{Choices, Erase, Frame, Line, Pane, Rect, Selection, TextRows};
use crate::theme::{Theme, PRESETS};
use crate::ui::display_safe;
use chain_engine::{
    policy::{Category, FieldType},
    wire::Summary,
};
use chain_owner_client::{Action, Client, Config, Event as OwnerEvent, Failure, TrashOperation};
use crossterm::event::{
    Event, KeyCode, KeyEvent, KeyEventKind, KeyModifiers, MouseButton, MouseEventKind,
};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};
use unicode_segmentation::UnicodeSegmentation;

/// The helper's default vault (`VaultDefaults.defaultID`).
const DEFAULT_VAULT: &str = "00000000-0000-0000-0000-000000000002";
/// (lowercase id, revision, updated) of a metadata match; never values.
type MatchKey = (String, Option<String>, String);

const LIBRARY_HINT: &str =
    "← Library   ↑↓ Select   → Item details   Enter Open   Y Activity   A Agents";
// All eight clickable actions, including Lock, fit the 78-column toolbar.
const ACTION_BAR: &[crate::workspace::session::Shortcut] = &[
    ("/ Find", KeyCode::Char('/')),
    ("N New", KeyCode::Char('n')),
    ("E Edit", KeyCode::Char('e')),
    ("C Copy", KeyCode::Char('c')),
    ("* Fav", KeyCode::Char('*')),
    ("F2 Actions", KeyCode::F(2)),
    ("V Vaults", KeyCode::Char('V')),
    ("Ctrl-L Lock", KeyCode::Char('l')),
];

impl crate::workspace::session::Model for App {
    fn check_deadlines(&mut self, now: Instant) {
        self.tick(now);
    }
    fn update(&mut self, now: Instant) -> bool {
        let timed = self.reveal_until.is_some()
            || self.code_expires.is_some()
            || self
                .draft
                .as_mut()
                .is_some_and(|draft| draft.expire_reveal(now));
        self.tick(now);
        self.poll(now) || !self.unlocked || timed
    }
    fn unlocked(&self) -> bool {
        self.unlocked
    }
    fn draw_session(&mut self, frame: &mut Frame) {
        self.draw(frame);
    }
    fn menu(&self) -> Option<crate::workspace::session::Menu> {
        let panel = self.panel.as_ref()?;
        if !self.usable() || !panel.fits(&self.config.vault, self.detail_area) {
            return None;
        }
        let mut area = self.detail_area.inset();
        let labels = match &panel.kind {
            panel::Kind::Menu(actions) => {
                area.height = area.height.saturating_sub(3);
                actions
                    .iter()
                    .map(|(key, title, _)| format!("{key}  {title}"))
                    .collect()
            }
            panel::Kind::New(kinds) => kinds
                .iter()
                .map(|kind| browser::category_title(*kind).into())
                .collect(),
            _ => return None,
        };
        Some(crate::workspace::session::Menu {
            area,
            labels,
            selected: panel.selection,
            theme: self.theme,
        })
    }
    fn highlight(&mut self, index: usize) {
        if let Some(panel) = &mut self.panel {
            panel.selection = index;
            self.activity(Instant::now());
        }
    }

    fn navigation(&self) -> Option<crate::workspace::session::Navigation<'_>> {
        if !self.browsing() {
            return None;
        }
        Some(crate::workspace::session::Navigation {
            rail: self.sidebar_area.inset(),
            items: self.list_area.inset(),
            search: self.search_area,
            sections: SECTIONS
                .iter()
                .map(|section| section.title().into())
                .collect(),
            section: self.section.index(),
            rows: self
                .visible
                .iter()
                .map(|&i| {
                    let row = &self.rows[i];
                    let star = if self.favorites.contains(&row.id.to_ascii_lowercase()) {
                        "★ "
                    } else {
                        ""
                    };
                    (
                        format!("{star}{}", display_safe(&row.label)),
                        browser::row_title(row).into(),
                    )
                })
                .collect(),
            selected: self.selection.selected().unwrap_or(0),
            focus: self.focus,
            query: &self.query,
            searching: self.searching,
            theme: self.theme,
            toolbar: self
                .show_actions()
                .then_some((self.size.height - 2, ACTION_BAR)),
        })
    }
    fn select_row(&mut self, pane: Focus, index: usize) {
        if !self.browsing() {
            return;
        }
        self.activity(Instant::now());
        match pane {
            Focus::Categories if index < SECTIONS.len() => self.section(SECTIONS[index]),
            Focus::Items if index < self.visible.len() => {
                self.hide();
                self.selection.select(Some(index));
            }
            _ => return,
        }
        self.focus = pane;
        self.searching = false;
        self.status = LIBRARY_HINT;
    }
    fn search(&mut self, query: &str) {
        if !self.browsing() {
            return;
        }
        self.activity(Instant::now());
        self.searching = true;
        self.query.clear();
        self.search_text(query);
    }
    fn handle(&mut self, event: Event) -> bool {
        let now = Instant::now();
        self.tick(now);
        if !self.unlocked {
            return false;
        }
        if matches!(event, Event::FocusLost) && self.browsing() && self.clipboard.is_none() {
            self.lock("Vault locked. Enter to unlock.");
            return false;
        }
        self.event(event, now)
    }
}

pub struct App {
    library_requested: bool,
    pub(super) manager_requested: bool,
    config: Config,
    client: Option<Client>,
    active: bool,
    unlocked: bool,
    rows: Vec<Summary>,
    visible: Vec<usize>,
    selection: Selection,
    query: String,
    searching: bool,
    name: String,
    status: &'static str,
    size: Rect,
    list_area: Rect,
    serial: u64,
    pending: Option<u64>,
    lines: Vec<String>,
    reveal_until: Option<Instant>,
    code_expires: Option<f64>,
    scroll: u16,
    began: Option<Instant>,
    last_activity: Instant,
    idle: Duration,
    lifetime: Duration,
    previous_wall: SystemTime,
    previous_tick: Instant,
    draft: Option<Draft>,
    copy_menu: Option<chain_engine::wire::Inspection>,
    copy_selection: usize,
    copy_area: Rect,
    copy_offset: usize,
    clipboard: Option<(chain_owner_client::Lease, f64)>,
    saving: bool,
    section: Section,
    kind_filter: Option<String>,
    focus: Focus,
    sidebar_area: Rect,
    detail_area: Rect,
    search_area: Rect,
    help: bool,
    /// Help scroll position and the limits measured at the last draw.
    help_offset: usize,
    help_max: usize,
    help_page: usize,
    theme: Theme,
    appearance: Option<Theme>,
    presentation: Option<chain_engine::wire::Presentation>,
    presentation_for: Option<(String, Option<String>, String)>,
    presentation_request: Option<u64>,
    field_hits: Vec<(Rect, String, String)>,
    codes: Vec<chain_owner_client::CodeValue>,
    used_recovery: Option<chain_owner_client::UsedRecovery>,
    code_hits: Vec<(Rect, Summary, String, String)>,
    linking: Option<(Summary, usize)>,
    link_confirming: bool,
    deleted: Option<chain_engine::wire::Deleted>,
    change_review: Option<Review>,
    panel: Option<panel::Panel>,
    prompt: Option<prompt::Prompt>,
    favorites: std::collections::HashSet<String>,
    /// Metadata matches for `query`: identity and revision only.
    matches: Option<(String, Vec<MatchKey>)>,
    /// A revealed Wi-Fi QR (label, rows). It encodes the network password.
    wifi_qr: Option<(String, Vec<String>)>,
    /// The whole content area, for reviews too large for the details pane.
    content_area: Rect,
    /// The vault came from the saved preference, not `--vault`.
    remembered: bool,
    /// The selected vault is not initialized: `n` may name and create it.
    setup_offer: bool,
}
impl App {
    pub fn new(config: Config) -> Self {
        Self {
            library_requested: false,
            manager_requested: false,
            config,
            client: None,
            active: false,
            unlocked: false,
            rows: Vec::new(),
            visible: Vec::new(),
            selection: Selection::default(),
            query: String::new(),
            searching: false,
            name: String::new(),
            status: "Enter to unlock using macOS authentication.",
            size: Rect::default(),
            list_area: Rect::default(),
            serial: 0,
            pending: None,
            lines: Vec::new(),
            reveal_until: None,
            code_expires: None,
            scroll: 0,
            began: None,
            last_activity: Instant::now(),
            idle: Duration::from_secs(300),
            lifetime: Duration::from_secs(3600),
            previous_wall: SystemTime::now(),
            previous_tick: Instant::now(),
            draft: None,
            copy_menu: None,
            copy_selection: 0,
            copy_area: Rect::default(),
            copy_offset: 0,
            clipboard: None,
            saving: false,
            section: Section::Search,
            kind_filter: None,
            focus: Focus::Items,
            sidebar_area: Rect::default(),
            detail_area: Rect::default(),
            search_area: Rect::default(),
            help: false,
            help_offset: 0,
            help_max: 0,
            help_page: 1,
            theme: Theme::load(),
            appearance: None,
            presentation: None,
            presentation_for: None,
            presentation_request: None,
            field_hits: Vec::new(),
            codes: Vec::new(),
            used_recovery: None,
            code_hits: Vec::new(),
            linking: None,
            link_confirming: false,
            deleted: None,
            change_review: None,
            panel: None,
            prompt: None,
            favorites: std::collections::HashSet::new(),
            matches: None,
            wifi_qr: None,
            content_area: Rect::default(),
            remembered: false,
            setup_offer: false,
        }
    }
    fn usable(&self) -> bool {
        self.size.width >= 50 && self.size.height >= 12
    }
    fn hide(&mut self) {
        self.serial = self.serial.wrapping_add(1);
        self.lines.clear();
        self.codes.clear();
        self.used_recovery = None;
        self.code_hits.clear();
        self.linking = None;
        self.link_confirming = false;
        self.reveal_until = None;
        self.code_expires = None;
        self.scroll = 0;
        self.change_review = None;
        self.copy_menu = None;
        self.panel = None;
        self.prompt = None;
        self.wifi_qr = None;
    }
    pub fn lock(&mut self, status: &'static str) {
        self.kind_filter = None;
        self.library_requested = false;
        self.hide();
        self.draft = None;
        self.clipboard = None;
        let status = if self.saving {
            Failure::SaveUncertain.message()
        } else {
            status
        };
        self.saving = false;
        self.active = false;
        self.unlocked = false;
        self.pending = None;
        self.presentation = None;
        self.deleted = None;
        self.presentation_for = None;
        self.presentation_request = None;
        self.field_hits.clear();
        self.help = false;
        if let Some(previous) = self.appearance.take() {
            self.theme = previous;
        }
        self.rows.clear();
        self.favorites.clear();
        self.visible.clear();
        self.name.clear();
        self.query.clear();
        self.matches = None;
        self.searching = false;
        self.selection = Selection::default();
        self.began = None;
        self.status = status;
        if let Some(client) = &self.client {
            client.cancel();
        }
    }
    fn set_rows(&mut self, mut rows: Vec<Summary>) {
        let previous = self.selected().map(|row| row.id.clone());
        rows.sort_by_cached_key(|row| (row.label.to_lowercase(), row.id.to_ascii_lowercase()));
        self.rows = rows;
        self.filter_selecting(previous.as_deref());
    }
    fn linked_logins(&self) -> std::collections::HashSet<String> {
        self.rows
            .iter()
            .filter_map(|r| r.linked_login_id.as_ref().map(|s| s.to_ascii_lowercase()))
            .collect()
    }
    fn filter_label(
        &self,
        row: &Summary,
        linked: &std::collections::HashSet<String>,
    ) -> &'static str {
        if self.section == Section::Otp && row.category == Category::Login {
            return "Authenticator";
        }
        if self.section == Section::Files && row.category == Category::RecoveryCode {
            return "Text";
        }
        browser::filter_label(
            row.category,
            row.library.and_then(|info| info.collection),
            linked.contains(&row.id.to_ascii_lowercase()),
        )
    }
    fn filter(&mut self) {
        let selected = self.selected().map(|row| row.id.clone());
        self.filter_selecting(selected.as_deref());
    }
    fn filter_selecting(&mut self, id: Option<&str>) {
        let linked = self.linked_logins();
        let mut scored: Vec<_> = self
            .rows
            .iter()
            .enumerate()
            .filter(|(_, r)| self.section.matches(r, &linked))
            .filter(|(_, r)| {
                self.kind_filter
                    .as_deref()
                    .is_none_or(|k| k == self.filter_label(r, &linked))
            })
            .filter(|(_, r)| {
                self.section != Section::Favorites
                    || self.favorites.contains(&r.id.to_ascii_lowercase())
            })
            .filter_map(|(i, r)| {
                browser::score(&self.query, &r.label)
                    .or_else(|| self.metadata_match(r).then_some(0))
                    .map(|score| (i, score))
            })
            .collect();
        scored.sort_by_cached_key(|(i, score)| {
            (
                -score,
                self.rows[*i].label.to_lowercase(),
                self.rows[*i].id.to_ascii_lowercase(),
            )
        });
        self.visible = scored.into_iter().map(|(i, _)| i).collect();
        let selected = id.and_then(|id| {
            self.visible
                .iter()
                .position(|&i| self.rows[i].id.eq_ignore_ascii_case(id))
        });
        self.selection
            .select(selected.or_else(|| (!self.visible.is_empty()).then_some(0)));
    }
    /// A metadata match counts only for the exact query and unchanged revision.
    fn metadata_match(&self, row: &Summary) -> bool {
        self.matches.as_ref().is_some_and(|(query, rows)| {
            *query == self.query
                && rows.iter().any(|(id, revision, updated)| {
                    row.id.eq_ignore_ascii_case(id)
                        && row.revision == *revision
                        && row.updated_at == *updated
                })
        })
    }
    fn section(&mut self, section: Section) {
        self.hide();
        self.section = section;
        self.kind_filter = None;
        self.query.clear();
        self.matches = None;
        self.filter();
        self.searching = section == Section::Search;
        self.focus = if self.searching {
            Focus::Categories
        } else {
            Focus::Items
        };
    }
    fn move_focus(&mut self, reverse: bool) {
        self.hide();
        self.searching = false;
        self.focus = self.focus.next(reverse);
        self.status = LIBRARY_HINT;
    }
    fn browsing(&self) -> bool {
        self.usable()
            && self.unlocked
            && !self.saving
            && self.draft.is_none()
            && self.copy_menu.is_none()
            && self.used_recovery.is_none()
            && !self.help
            && self.linking.is_none()
            && self.change_review.is_none()
            && self.appearance.is_none()
            && self.panel.is_none()
            && self.prompt.is_none()
            && self.reveal_until.is_none()
            && self.wifi_qr.is_none()
            && self.lines.is_empty()
            && self.codes.is_empty()
    }
    fn show_actions(&self) -> bool {
        self.browsing()
            && self.size.width >= 78
            && self.size.height >= 18
            && !self.searching
            && self.focus != Focus::Details
            && self.selected().is_some_and(|row| {
                row.is_active() && row.category != Category::RecoveryCode
            })
    }
    fn selected(&self) -> Option<&Summary> {
        self.selection
            .selected()
            .and_then(|i| self.visible.get(i))
            .and_then(|i| self.rows.get(*i))
    }
    /// Open the vault last used in the terminal (when `--vault` was not given).
    pub fn use_remembered_vault(&mut self) {
        if let Some(id) = crate::theme::saved_vault() {
            self.remembered = !id.eq_ignore_ascii_case(DEFAULT_VAULT);
            self.config.vault = id;
        }
    }
    pub(crate) fn startup_error(&self) -> Option<&'static str> {
        (!self.active && !self.unlocked).then_some(self.status)
    }
    pub(crate) fn start(&mut self, use_password: bool) {
        if self.client.is_some() {
            self.status = "Previous session is closing. Press Enter again shortly.";
            return;
        }
        self.setup_offer = false;
        {
            use std::os::unix::fs::PermissionsExt;
            match std::fs::metadata(&self.config.helper) {
                Err(_) => {
                    self.status =
                        "Helper not found at the --helper path. Check the path and restart.";
                    return;
                }
                Ok(meta) if !meta.is_file() || meta.permissions().mode() & 0o111 == 0 => {
                    self.status = "The helper is not an executable file. Choose a current signed Chain helper.";
                    return;
                }
                Ok(_) => {}
            }
        }
        self.hide();
        match Client::start_for_unlock(self.config.clone(), use_password) {
            Ok(client) => {
                self.client = Some(client);
                self.active = true;
                self.status = if use_password {
                    "Enter your Mac password in the system prompt. Esc cancels."
                } else {
                    "Approve the system prompt. Your Mac password is required every 7 days."
                };
            }
            Err(error) => self.status = error.message(),
        }
    }
    fn submit(&mut self, action: Action) {
        if !self.active || !self.unlocked || self.pending.is_some() {
            return;
        }
        if self
            .client
            .as_ref()
            .is_some_and(|c| c.submit(action).is_ok())
        {
            self.pending = Some(self.serial);
            self.status = "Reading through the authenticated owner session…";
        } else {
            self.lock(Failure::Unavailable.message());
        }
    }
    fn reveal(&mut self, now: Instant) {
        let Some(row) = self.selected().cloned() else {
            return;
        };
        self.hide();
        self.reveal_until = Some(now + Duration::from_secs(10));
        let action = if row.category == Category::Totp
            || (self.section == Section::Otp && row.category == Category::Login)
        {
            Action::Code(self.serial, row)
        } else {
            Action::Reveal(self.serial, row)
        };
        self.submit(action);
    }
    pub fn poll(&mut self, now: Instant) -> bool {
        let mut changed = false;
        // At most the channel's two queued events, never an unbounded UI drain.
        for _ in 0..2 {
            let event = self.client.as_ref().and_then(|c| c.events.try_recv().ok());
            let Some(event) = event else { break };
            if !self.active {
                continue;
            }
            self.receive(event, now);
            changed = true;
        }
        if self.client.as_ref().is_some_and(Client::finished) {
            self.client.take();
            if self.active {
                self.lock("The owner helper stopped. Locked; Enter reconnects.");
            }
        }
        if self.unlocked
            && !self.library_requested
            && !self.searching
            && self.pending.is_none()
            && self.draft.is_none()
            && self.copy_menu.is_none()
            && self.used_recovery.is_none()
            && !self.help
            && self.linking.is_none()
            && self.change_review.is_none()
            && self.appearance.is_none()
            && self.panel.is_none()
            && self.prompt.is_none()
        {
            if let Some(row) = self.selected().cloned() {
                let key = (row.id.clone(), row.revision.clone(), row.updated_at.clone());
                if self.presentation_for.as_ref() != Some(&key) {
                    self.presentation_for = Some(key);
                    self.presentation = None;
                    self.deleted = None;
                    if row.category == Category::Archived {
                        self.presentation_request = None;
                        return true;
                    }
                    self.presentation_request = Some(self.serial);
                    let status = self.status;
                    let action = if row.category == Category::Deleted {
                        Action::Deleted(self.serial, row)
                    } else {
                        Action::Present(self.serial, row)
                    };
                    self.submit(action);
                    changed = true;
                    if self.unlocked {
                        self.status = status;
                    }
                }
            }
        }
        changed
    }
    fn receive(&mut self, event: OwnerEvent, now: Instant) {
        if !self.active {
            return;
        }
        match event {
            OwnerEvent::Validated(token, id) => {
                if self.pending == Some(token) {
                    self.pending = None;
                    if let Some(draft) = &mut self.draft {
                        draft.busy = false;
                    }
                }
                if token == self.serial && self.usable() {
                    if let Some(draft) = &mut self.draft {
                        draft.validated(id);
                    }
                }
            }
            OwnerEvent::ParsedOtp(token, record) => {
                if self.pending == Some(token) {
                    self.pending = None;
                    if let Some(draft) = &mut self.draft {
                        draft.busy = false;
                    }
                }
                // A QR image opens a new, unsaved OTP draft.
                if self.draft.is_none() && token == self.serial && self.unlocked && self.usable() {
                    self.draft = Draft::create(Category::Totp);
                    self.focus = Focus::Details;
                    self.status =
                        "QR decoded into an unsaved OTP draft. Review, then Ctrl-S validates.";
                }
                if token == self.serial && self.usable() {
                    if let Some(draft) = &mut self.draft {
                        draft.parsed(record);
                    }
                }
            }
            OwnerEvent::Generated(token, value) => {
                if self.pending == Some(token) {
                    self.pending = None;
                    if let Some(draft) = &mut self.draft {
                        draft.busy = false;
                    }
                }
                if token == self.serial && self.usable() {
                    if let Some(draft) = &mut self.draft {
                        draft.generated(value);
                    }
                }
            }
            OwnerEvent::Codes(token, codes) => {
                if self.pending == Some(token) {
                    self.pending = None;
                }
                if self.accepts(token, now) {
                    let seconds = wall_seconds();
                    if codes.is_empty() || codes.iter().any(|c| c.expires <= seconds) {
                        self.hide();
                        self.status = "No current codes. Refresh and request again.";
                    } else {
                        let expiry = codes
                            .iter()
                            .map(|c| c.expires)
                            .fold(seconds + 20., f64::min);
                        self.code_expires = Some(expiry);
                        self.reveal_until = Some(now + Duration::from_secs_f64(expiry - seconds));
                        self.codes = codes;
                        self.focus = Focus::Details;
                        self.status =
                            "Codes expire automatically · o refreshes · click a code to copy";
                    }
                }
            }
            OwnerEvent::Linked(token, rows) => {
                if self.pending == Some(token) {
                    self.pending = None;
                }
                self.saving = false;
                self.hide();
                self.set_rows(rows);
                self.presentation_for = None;
                self.status = "OTP link saved. Seed and record identity preserved.";
            }
            OwnerEvent::Opened {
                rows,
                favorites,
                name,
                started,
                idle,
                lifetime,
            } => {
                if now.duration_since(started) >= idle || now.duration_since(started) >= lifetime {
                    self.lock(Failure::Locked.message());
                    return;
                }
                self.name = name;
                // A requested vault exists now; never initialize again.
                self.config.create = None;
                self.remembered = false;
                // Only the opened vault's ID is remembered for the next launch.
                crate::theme::remember_vault(&self.config.vault);
                self.favorites = favorites.into_iter().collect();
                self.set_rows(rows);
                self.unlocked = true;
                // The empty-vault screen offers the first login and vault setup.
                self.library_requested = true;
                self.began = Some(started);
                self.last_activity = started;
                self.idle = idle.min(crate::theme::idle_timeout());
                self.lifetime = lifetime;
                self.searching = false;
                self.focus = Focus::Items;
                if self.rows.iter().all(|r| !r.is_active()) {
                    // Nothing to search yet: keep single-key shortcuts live.
                    self.status = "This vault is empty. Press n to add the first item.";
                } else {
                    self.status = LIBRARY_HINT;
                }
            }
            OwnerEvent::Deleted(token, receipt) => {
                self.presentation_request = None;
                if self.pending == Some(token) {
                    self.pending = None;
                }
                if self.unlocked && token == self.serial {
                    self.deleted = Some(receipt);
                } else {
                    self.presentation_for = None;
                }
            }
            OwnerEvent::RecoveryReady(token, receipt) => {
                if self.pending == Some(token) {
                    self.pending = None;
                }
                if self.unlocked && token == self.serial && self.usable() {
                    self.change_review = Some(Review {
                        operation: Operation::UseRecoveryCode,
                        summary: receipt.item,
                        revision: receipt.revision,
                        typed: String::new(),
                    });
                }
            }
            OwnerEvent::RecoveryUsed(token, used, rows) => {
                if self.pending == Some(token) {
                    self.pending = None;
                }
                self.saving = false;
                if self.unlocked {
                    // Reconcile a completed write, but never disclose a late/hidden result.
                    let disclose = token == self.serial && self.usable();
                    self.hide();
                    self.presentation_for = None;
                    self.set_rows(rows);
                    if let Some(index) = self
                        .visible
                        .iter()
                        .position(|i| self.rows[*i].id.eq_ignore_ascii_case(&used.item.id))
                    {
                        self.selection.select(Some(index));
                    }
                    if disclose {
                        self.reveal_until = Some(now + Duration::from_secs(20));
                        self.used_recovery = Some(used);
                        self.focus = Focus::Details;
                        self.status = "Recovery code marked used · shown for 20 seconds · c copies";
                    } else {
                        self.status = "Recovery code marked used. Value hidden; explicitly reveal or copy if needed.";
                    }
                }
            }
            OwnerEvent::DeleteReady(token, receipt) => {
                if self.pending == Some(token) {
                    self.pending = None;
                }
                if self.unlocked && token == self.serial && self.usable() {
                    self.change_review = Some(Review {
                        operation: Operation::Trash(TrashOperation::Move),
                        summary: receipt.item,
                        revision: receipt.revision,
                        typed: String::new(),
                    });
                }
            }
            OwnerEvent::Trashed(token, rows, operation) => {
                if self.pending == Some(token) {
                    self.pending = None;
                }
                self.saving = false;
                if self.unlocked {
                    self.hide();
                    self.presentation_for = None;
                    self.deleted = None;
                    self.set_rows(rows);
                    self.status = match operation {
                        TrashOperation::Archive => "Archived. Agent permissions revoked.",
                        TrashOperation::Unarchive => "Unarchived. Agent permissions stay revoked.",
                        TrashOperation::Move => "Moved to Recycle Bin. Recoverable for 30 days.",
                        TrashOperation::Restore(_) => {
                            "Restored. Permissions and OTP links must be set up again."
                        }
                        TrashOperation::Purge => "Permanently deleted and verified.",
                    };
                }
            }
            OwnerEvent::Presented(token, presentation) => {
                self.presentation_request = None;
                if self.pending == Some(token) {
                    self.pending = None;
                }
                if self.unlocked && token == self.serial {
                    self.presentation = Some(presentation);
                } else {
                    self.presentation_for = None;
                }
            }
            OwnerEvent::Vaults(token, rows) => {
                if self.pending == Some(token) {
                    self.pending = None;
                }
                if self.unlocked && token == self.serial && self.usable() {
                    self.panel = Some(panel::Panel::new(panel::Kind::Vaults(rows)));
                    self.status = "Choose a vault. Switching locks this session first.";
                }
            }
            OwnerEvent::Projects(token, catalog) => {
                if self.pending == Some(token) {
                    self.pending = None;
                }
                self.saving = false;
                if self.unlocked && token == self.serial && self.usable() {
                    self.panel = Some(panel::Panel::new(panel::Kind::Projects(catalog)));
                    self.status = "Groups · n new · r rename · D delete";
                }
            }
            OwnerEvent::FileReview(token, review) => {
                if self.pending == Some(token) {
                    self.pending = None;
                }
                if self.unlocked && token == self.serial && self.usable() {
                    self.panel = Some(panel::Panel::new(panel::Kind::FileReview(review)));
                    self.status = "Preview only. No records changed.";
                }
            }
            OwnerEvent::FileSaved(token, backup) => {
                if self.pending == Some(token) {
                    self.pending = None;
                }
                self.saving = false;
                self.lock(if backup {
                    "Encrypted backup verified. Enter to unlock."
                } else {
                    "Import verified. Unlock to reload this vault."
                });
            }
            OwnerEvent::Folders(token, summary, folders, revision) => {
                if self.pending == Some(token) {
                    self.pending = None;
                }
                if self.unlocked && token == self.serial && self.usable() {
                    self.panel = Some(panel::Panel::new(panel::Kind::Folders {
                        summary,
                        revision,
                        folders,
                    }));
                    self.status = "Choose a group. Credentials stay unchanged.";
                }
            }
            OwnerEvent::Assigned(token, rows) => {
                if self.pending == Some(token) {
                    self.pending = None;
                }
                self.saving = false;
                if self.unlocked {
                    self.hide();
                    self.set_rows(rows);
                    self.presentation_for = None;
                    self.status = "Group updated and verified. Credentials unchanged.";
                }
            }
            OwnerEvent::Favorited(token, id, favorite, rows) => {
                if self.pending == Some(token) {
                    self.pending = None;
                }
                self.saving = false;
                if self.unlocked {
                    if favorite {
                        self.favorites.insert(id.clone());
                    } else {
                        self.favorites.remove(&id);
                    }
                    // The favorite flag changes the record revision: refresh rows.
                    self.set_rows(rows);
                    if let Some(index) = self
                        .visible
                        .iter()
                        .position(|i| self.rows[*i].id.eq_ignore_ascii_case(&id))
                    {
                        self.selection.select(Some(index));
                    }
                    self.presentation_for = None;
                    self.status = if favorite {
                        "Added to favorites."
                    } else {
                        "Removed from favorites."
                    };
                }
            }
            OwnerEvent::Grants(token, summary, grants) => {
                if self.pending == Some(token) {
                    self.pending = None;
                }
                let revoked = self.saving;
                self.saving = false;
                if self.unlocked && token == self.serial && self.usable() {
                    self.panel = Some(panel::Panel::new(panel::Kind::Grants { summary, grants }));
                    self.status = if revoked {
                        "Grant revoked and verified. Values already disclosed cannot be recalled."
                    } else {
                        "Agent access for this item. Default deny; Enter reviews a revoke."
                    };
                } else if revoked && self.unlocked {
                    self.status = "Grant revoked and verified.";
                }
            }
            OwnerEvent::Exported(token, _name, bytes) => {
                if self.pending == Some(token) {
                    self.pending = None;
                }
                if self.unlocked {
                    self.hide();
                    self.status = if bytes == 0 {
                        "Empty attachment exported to a new private file."
                    } else {
                        "Attachment exported to a new private file. Existing files are never overwritten."
                    };
                }
            }
            OwnerEvent::Renamed(token, name, rows) => {
                if self.pending == Some(token) {
                    self.pending = None;
                }
                self.saving = false;
                if self.unlocked {
                    self.name = name;
                    self.hide();
                    if token == self.serial && self.usable() {
                        self.panel = Some(panel::Panel::new(panel::Kind::Vaults(rows)));
                    }
                    self.status = "Vault renamed and verified.";
                }
            }
            OwnerEvent::Closed(Failure::NotInitialized) if self.config.create.is_none() => {
                if self.remembered {
                    // The saved vault is gone here: fall back, and say so.
                    self.remembered = false;
                    self.config.vault = DEFAULT_VAULT.into();
                    crate::theme::remember_vault(DEFAULT_VAULT);
                    self.lock("The last-used vault is not set up on this Mac. Enter opens the default vault.");
                } else {
                    self.lock("This vault is not set up yet. Press n to name and create it, or q to quit.");
                    self.setup_offer = true;
                }
            }
            // A helper that stops mid-session is not a setup problem.
            OwnerEvent::Closed(Failure::Unavailable) if self.unlocked => {
                self.lock("The owner helper stopped. Locked; Enter reconnects.")
            }
            OwnerEvent::Closed(error) => self.lock(error.message()),
            OwnerEvent::Failed(token, error) => {
                if self.presentation_request == Some(token) {
                    self.presentation_request = None;
                    if error == Failure::Unsupported {
                        self.pending = None;
                        return;
                    }
                }

                let interrupted_save = self.saving && self.pending == Some(token);
                if self.pending == Some(token) {
                    self.pending = None;
                }
                if token == self.serial || interrupted_save {
                    self.saving = false;
                    if let Some(draft) = &mut self.draft {
                        draft.busy = false;
                        draft.message = error.message();
                        draft.conceal();
                        if let Failure::InvalidField(field) = error {
                            draft.focus_field(field.wire());
                        }
                        if error == Failure::Conflict {
                            draft.conflicted = true;
                        }
                    }
                    self.hide();
                    self.status = error.message();
                }
            }
            OwnerEvent::Rows(token, rows) => {
                if self.pending == Some(token) {
                    self.pending = None;
                }
                if self.unlocked && token == self.serial {
                    self.matches = None;
                    self.set_rows(rows);
                    self.presentation_for = None;
                    self.status = "Vault titles refreshed.";
                }
            }
            OwnerEvent::RevocationPlan(token, plan) => {
                if self.pending == Some(token) {
                    self.pending = None;
                }
                if self.unlocked && token == self.serial && self.usable() {
                    if plan.grants == 0 {
                        self.status = "No matching client grants in this vault.";
                    } else {
                        self.open_prompt(prompt::Purpose::RevokeClientConfirm(plan), "");
                        self.status = "Review the complete impact, then type the confirmation.";
                    }
                }
            }
            OwnerEvent::AgentRevoked(token, receipt) => {
                if self.pending == Some(token) {
                    self.pending = None;
                }
                self.saving = false;
                if self.unlocked {
                    self.hide();
                    self.presentation_for = None;
                    self.status = if !receipt.complete {
                        "Revocation incomplete or uncertain. Review the client again before relying on it."
                    } else if receipt.revoked == 0 {
                        "No grants were revoked. Review the client again."
                    } else {
                        "Client access revoked and verified. Disclosed values cannot be recalled."
                    };
                }
            }
            OwnerEvent::WifiQr(token, summary, lines) => {
                if self.pending == Some(token) {
                    self.pending = None;
                }
                if self.accepts(token, now) {
                    if self.qr_fits(&lines) {
                        self.wifi_qr = Some((summary.label, lines));
                        self.focus = Focus::Details;
                        self.status = "Wi-Fi QR shown for 20 seconds · contains the network password · Esc hides.";
                    } else {
                        self.hide();
                        self.status =
                            "Enlarge the window to show this QR, or press X to export a PNG.";
                    }
                }
            }
            OwnerEvent::MfaReady(token, login, mfa) => {
                if self.pending == Some(token) {
                    self.pending = None;
                }
                if self.unlocked && token == self.serial && self.usable() {
                    self.open_prompt(prompt::Purpose::MfaConfirm(login, mfa), "");
                    self.status = "Review the authenticator. The seed stays hidden.";
                }
            }
            OwnerEvent::MfaAdded(token, rows, linked) => {
                if self.pending == Some(token) {
                    self.pending = None;
                }
                self.saving = false;
                if self.unlocked {
                    self.hide();
                    self.set_rows(rows);
                    self.presentation_for = None;
                    self.status = if linked {
                        "Authenticator saved and linked. o shows its codes."
                    } else {
                        "Authenticator saved but NOT linked. Open OTP (6), select it and press L."
                    };
                }
            }
            OwnerEvent::VaultDeleted(token) => {
                if self.pending == Some(token) {
                    self.pending = None;
                }
                self.saving = false;
                if self.active {
                    self.config.vault = DEFAULT_VAULT.into();
                    crate::theme::remember_vault(DEFAULT_VAULT);
                    self.lock("Empty vault deleted. Enter unlocks the default vault.");
                }
            }
            OwnerEvent::WifiExported(token) => {
                if self.pending == Some(token) {
                    self.pending = None;
                }
                if self.unlocked {
                    self.hide();
                    self.status =
                        "Wi-Fi QR exported to a new private PNG. It contains the network password.";
                }
            }
            OwnerEvent::Activity(token, rows) => {
                if self.pending == Some(token) {
                    self.pending = None;
                }
                if self.unlocked && token == self.serial && self.usable() {
                    self.panel = Some(panel::Panel::new(panel::Kind::Activity(rows)));
                    self.status = "Recent activity on this Mac.";
                }
            }
            OwnerEvent::Health(token, report) => {
                if self.pending == Some(token) {
                    self.pending = None;
                }
                if self.unlocked && token == self.serial && self.usable() {
                    let findings = report
                        .findings
                        .iter()
                        .map(|(id, concerns)| {
                            let label = self
                                .rows
                                .iter()
                                .find(|r| r.id.eq_ignore_ascii_case(id))
                                .map_or_else(|| id.clone(), |r| r.label.clone());
                            (label, concerns.iter().map(|c| c.message()).collect())
                        })
                        .collect();
                    self.panel = Some(panel::Panel::new(panel::Kind::Health {
                        checked: report.checked,
                        breach_checked: report.breach_checked,
                        findings,
                    }));
                    self.focus = Focus::Details;
                    self.status = "Local check complete · no breach lookup.";
                }
            }
            OwnerEvent::Searched(token, query, rows) => {
                if self.pending == Some(token) {
                    self.pending = None;
                }
                if self.unlocked && token == self.serial && query == self.query {
                    self.matches = Some((
                        query,
                        rows.into_iter()
                            .map(|r| (r.id.to_ascii_lowercase(), r.revision, r.updated_at))
                            .collect(),
                    ));
                    self.filter();
                    self.status = "Search complete · titles, usernames, domains and tags.";
                }
            }
            OwnerEvent::Editing(token, envelope) => {
                if self.pending == Some(token) {
                    self.pending = None;
                }
                if self.unlocked && token == self.serial && self.usable() {
                    self.draft = Draft::new(envelope);
                    self.focus = Focus::Details;
                    self.status = if self.draft.is_some() {
                        "Editing locally. Ctrl-S validates; Esc reviews unsaved changes."
                    } else {
                        Failure::Unsupported.message()
                    };
                }
            }
            OwnerEvent::Saved(token, mut summary) => {
                if self.pending == Some(token) {
                    self.pending = None;
                }
                self.saving = false;
                if self.unlocked {
                    if self.draft.as_ref().is_some_and(|d| d.creating) {
                        self.query.clear();
                        if self.section == Section::Mfa {
                            self.section = Section::Logins;
                        }
                    }
                    self.draft = None;
                    self.presentation_for = None;
                    if let Some(row) = self
                        .rows
                        .iter_mut()
                        .find(|r| r.id.eq_ignore_ascii_case(&summary.id))
                    {
                        if let Some(info) = &mut summary.library {
                            info.favorite = row.library.is_some_and(|old| old.favorite);
                        } else {
                            summary.library = row.library;
                        }
                        *row = summary.clone();
                    } else {
                        self.rows.push(summary.clone());
                    }
                    self.filter_selecting(Some(&summary.id));
                    self.hide();
                    self.status =
                        "Saved and verified. Your entry keeps its identity, links and metadata.";
                }
            }
            OwnerEvent::Inspected(token, inspection) => {
                if self.pending == Some(token) {
                    self.pending = None;
                }
                if self.unlocked && token == self.serial && self.usable() {
                    self.copy_menu = Some(inspection);
                    self.focus = Focus::Details;
                    self.copy_selection = 0;
                    self.status =
                        "Choose one field to copy. OTP fields copy a code, never its seed.";
                }
            }
            OwnerEvent::Copied(token, lease, expires) => {
                if self.pending == Some(token) {
                    self.pending = None;
                }
                if self.unlocked
                    && token == self.serial
                    && self.usable()
                    && expires > wall_seconds()
                {
                    self.clipboard = Some((lease, expires));
                    self.status = "Copied locally. Clears within 30 seconds, or on lock/quit.";
                }
            }
            OwnerEvent::Record(token, envelope) => {
                if self.pending == Some(token) {
                    self.pending = None;
                }
                if !self.accepts(token, now) {
                    self.status = "Reveal cancelled or expired. Fields remain hidden.";
                    return;
                }
                let record = envelope.item;
                self.lines.push(display_safe(&record.summary.label));
                self.lines.push(String::new());
                for (key, value) in &record.fields {
                    let kind = record.field_type(key);
                    let shown = match kind {
                        FieldType::Mfa => "Seed hidden. Open Codes for the current code.".into(),
                        FieldType::Attachment => {
                            "Stored attachment. Use the existing Chain export workflow.".into()
                        }
                        _ => display_safe(&value.replace('\n', " ↵ ").replace('\t', "  ")),
                    };
                    self.lines.push(format!("{}: {shown}", display_safe(key)));
                }
                self.status = "Visible for up to 10 seconds. Esc hides; Page Up/Down scrolls.";
            }
            OwnerEvent::Code(token, otp, expires) => {
                if self.pending == Some(token) {
                    self.pending = None;
                }
                if !self.accepts(token, now) {
                    self.status = "Reveal cancelled or expired. Fields remain hidden.";
                    return;
                }
                let seconds = wall_seconds();
                if expires <= seconds {
                    self.hide();
                    self.status = "Code expired. Reveal again for the current code.";
                    return;
                }
                self.reveal_until = self
                    .reveal_until
                    .map(|limit| limit.min(now + Duration::from_secs_f64(expires - seconds)));
                self.code_expires = Some(expires);
                self.lines = vec![format!("Code: {}", otp.code)];
                self.status = "Code expires automatically. The OTP seed stays in the helper.";
            }
        }
    }
    /// The whole symbol plus its warning must be visible inside the details pane.
    /// The whole symbol plus its warning must be visible: in the details pane
    /// or, when that is too narrow (an 80-column terminal), over the content.
    fn qr_fits(&self, lines: &[String]) -> bool {
        self.qr_area(lines).is_some()
    }
    fn qr_area(&self, lines: &[String]) -> Option<Rect> {
        let width = lines.first().map_or(0, |l| l.chars().count());
        let fits = |area: Rect| {
            usize::from(area.width.saturating_sub(2)) >= width
                && usize::from(area.height.saturating_sub(2)) >= lines.len() + 3
        };
        [self.detail_area, self.content_area]
            .into_iter()
            .find(|area| fits(*area))
    }
    fn accepts(&self, token: u64, now: Instant) -> bool {
        self.active
            && self.unlocked
            && self.usable()
            && self.serial == token
            && self.reveal_until.is_some_and(|until| now < until)
    }
    pub fn tick(&mut self, now: Instant) {
        if self
            .clipboard
            .as_ref()
            .is_some_and(|(_, expires)| wall_seconds() >= *expires)
        {
            self.clipboard = None;
        }
        let wall = SystemTime::now();
        // A suspended renderer must never redisplay a previously revealed frame.
        let suspended = now.duration_since(self.previous_tick) > Duration::from_secs(2)
            || wall
                .duration_since(self.previous_wall)
                .map_or(true, |elapsed| elapsed > Duration::from_secs(2));
        self.previous_wall = wall;
        self.previous_tick = now;
        if self.unlocked
            && (suspended
                || self
                    .began
                    .is_some_and(|begin| now.duration_since(begin) >= self.lifetime)
                || now.duration_since(self.last_activity) >= self.idle)
        {
            self.lock("Session locked after inactivity or suspension.");
            return;
        }
        if self.reveal_until.is_some_and(|until| now >= until)
            || self
                .code_expires
                .is_some_and(|expires| wall_seconds() >= expires)
        {
            self.hide();
        }
    }
    pub fn event(&mut self, event: Event, now: Instant) -> bool {
        if let Event::Resize(_, _) = event {
            // The status must not keep instructions for a view this closes.
            let closing = self.panel.is_some()
                || self.prompt.is_some()
                || self.copy_menu.is_some()
                || self.change_review.is_some()
                || self.linking.is_some()
                || !self.lines.is_empty()
                || !self.codes.is_empty()
                || self.wifi_qr.is_some()
                || self.used_recovery.is_some();
            self.hide();
            if let Some(draft) = &mut self.draft {
                draft.conceal();
            }
            if closing && self.unlocked && !self.saving {
                self.status = "Window resized · the open view was closed; nothing was changed.";
            }
            self.size = Rect::default();
            return false;
        }
        if let Event::FocusLost = event {
            if self.unlocked {
                self.hide();
                if let Some(draft) = &mut self.draft {
                    draft.conceal();
                }
                self.status =
                    "Fields hidden while away. Clipboard expiry and session limits remain active.";
            }
            return false;
        }
        if let Event::Key(mut key) = event {
            if key.kind != KeyEventKind::Press {
                return false;
            }
            #[cfg(feature = "test-panic")]
            if key.code == KeyCode::F(12) {
                panic!("synthetic test-only panic");
            }
            if key.code == KeyCode::Char('c') && key.modifiers.contains(KeyModifiers::CONTROL) {
                return true;
            }
            if key.code == KeyCode::Char('l') && key.modifiers.contains(KeyModifiers::CONTROL) {
                self.lock("Locked. Enter to unlock.");
                return false;
            }
            if self.saving && self.draft.is_none() {
                if key.code == KeyCode::Esc {
                    self.lock(Failure::SaveUncertain.message());
                }
                return false;
            }
            if self.draft.is_some() && self.unlocked {
                if !self.usable() || self.detail_area.height < 8 {
                    return false;
                }
                if self.saving {
                    if key.code == KeyCode::Esc {
                        self.lock(Failure::SaveUncertain.message());
                    }
                    return false;
                }
                self.activity(now);
                let intent = self.draft.as_mut().unwrap().key(key);
                match intent {
                    Intent::Cancel => {
                        self.draft = None;
                        self.hide();
                        self.status = "Draft discarded. Stored entry unchanged.";
                    }
                    Intent::Validate => {
                        let draft = self.draft.as_ref().unwrap();
                        let action =
                            Action::Validate(self.serial, draft.candidate(), draft.creating);
                        self.submit(action);
                        self.draft.as_mut().unwrap().busy = self.pending == Some(self.serial);
                    }
                    Intent::ParseOtp(uri) => {
                        self.submit(Action::ParseOtp(self.serial, uri));
                        self.draft.as_mut().unwrap().busy = self.pending == Some(self.serial);
                    }
                    Intent::Generate(kind, size) => {
                        self.submit(Action::Generate(self.serial, kind, size));
                        self.draft.as_mut().unwrap().busy = self.pending == Some(self.serial);
                    }
                    Intent::Save => {
                        let draft = self.draft.as_ref().unwrap();
                        let mut envelope = draft.envelope.clone();
                        envelope.item = draft.candidate();
                        let creating = draft.creating;
                        let password = draft.password_change(&envelope.item);
                        self.hide();
                        self.submit(if creating {
                            Action::Create(self.serial, envelope.item)
                        } else if let Some(password) = password {
                            Action::EditPassword(
                                self.serial,
                                envelope.item.summary,
                                envelope.revision,
                                password,
                            )
                        } else {
                            Action::Save(self.serial, envelope)
                        });
                        self.saving = self.pending.is_some();
                        self.status =
                            "Saving… Esc locks; an interrupted write may already have completed.";
                    }
                    Intent::None => {}
                }
                return false;
            }
            // A locked session only ever prompts for a new vault's name.
            let setup_prompt = !self.unlocked
                && !self.active
                && self
                    .prompt
                    .as_ref()
                    .is_some_and(|p| matches!(p.purpose, prompt::Purpose::VaultCreate));
            if self.prompt.is_some() && (self.unlocked || setup_prompt) && self.usable() {
                match self.prompt_key(key) {
                    prompt::Next::Stay => {}
                    prompt::Next::Close(message) => {
                        self.hide();
                        self.status = message;
                    }
                    prompt::Next::Prompt(next) => self.prompt = Some(*next),
                    prompt::Next::Submit(action) => {
                        let mutation = matches!(action.as_ref(), Action::File(_, job, _) if job.writes())
                            || matches!(
                                *action,
                                Action::SetTags(..)
                                    | Action::SaveProjects(..)
                                    | Action::CreateGrant(..)
                                    | Action::RenameVault(..)
                                    | Action::RevokeAgent(..)
                                    | Action::DeleteVault(..)
                                    | Action::AddMfa(..)
                            );
                        self.prompt = None;
                        self.clipboard = None;
                        self.submit(*action);
                        self.saving = mutation && self.pending.is_some();
                        if self.saving {
                            self.status = "Applying change… Esc locks; an interrupted write may already have completed.";
                        }
                    }
                    prompt::Next::CreateVault(name) if !self.unlocked => {
                        // Initialize the selected (uninitialized) vault itself.
                        self.config.create = Some(name);
                        self.lock("Vault named · Enter authenticates, creates and opens it.");
                    }
                    prompt::Next::CreateVault(name) => match new_vault_id() {
                        Some(id) => {
                            self.config.vault = id;
                            self.config.create = Some(name);
                            self.lock(
                                "New vault named · Enter authenticates, creates and opens it.",
                            );
                        }
                        None => {
                            self.hide();
                            self.status = "Could not create a vault identifier. Nothing changed.";
                        }
                    },
                }
                self.activity(now);
                return false;
            }
            if key.code == KeyCode::Esc {
                let clear = self.browsing()
                    && (self.searching || (self.focus == Focus::Items && !self.query.is_empty()));
                self.help = false;
                if let Some(previous) = self.appearance.take() {
                    self.theme = previous;
                }
                if self.active && !self.unlocked {
                    self.lock("Unlock cancelled.");
                } else {
                    self.hide();
                    self.searching = false;
                    self.focus = Focus::Items;
                    if clear {
                        self.query.clear();
                        self.matches = None;
                        self.filter();
                    }
                    if self.unlocked {
                        self.status = LIBRARY_HINT;
                    }
                }
                return false;
            }
            if !self.searching && key.code == KeyCode::Char('q') {
                return true;
            }
            // Reviews own their typed input, including the V in REVOKE.
            if key.code == KeyCode::Char('V')
                && !self.searching
                && self.pending.is_none()
                && (self.browsing() || (!self.unlocked && !self.active))
            {
                self.lock("Switching vaults.");
                self.manager_requested = true;
                return true;
            }
            if !self.searching && key.code == KeyCode::Char('l') {
                self.lock("Locked. Enter to unlock.");
                return false;
            }
            if !self.usable() {
                return false;
            }
            if !self.unlocked {
                if matches!(key.code, KeyCode::Enter | KeyCode::Char('p')) && !self.active {
                    self.start(key.code == KeyCode::Char('p'));
                } else if key.code == KeyCode::Char('n') && self.setup_offer && !self.active {
                    self.prompt = Some(prompt::Prompt::new(prompt::Purpose::VaultCreate, ""));
                    self.status = "Name the new vault · Enter continues · Esc cancels.";
                }
                return false;
            }
            if let Some(review) = &mut self.change_review {
                if review.fits(self.size) && review.key(key) {
                    let review = self.change_review.take().unwrap();
                    self.hide();
                    self.clipboard = None;
                    self.submit(match review.operation {
                        Operation::Trash(operation) => {
                            Action::Trash(self.serial, review.summary, review.revision, operation)
                        }
                        Operation::UseRecoveryCode => {
                            Action::UseRecovery(self.serial, review.summary, review.revision)
                        }
                    });
                    self.saving = self.pending.is_some();
                    self.status="Applying change… Esc locks; an interrupted write may already have completed.";
                }
                self.activity(now);
                return false;
            }
            if self.panel.is_some() {
                match self.panel_key(key) {
                    panel::Outcome::New(kind) => {
                        self.hide();
                        self.draft = Draft::create(kind);
                        self.focus = Focus::Details;
                        self.status = "Review the new item with Ctrl-S.";
                    }
                    panel::Outcome::None => {}
                    panel::Outcome::Close => {
                        self.hide();
                        self.status = "Panel closed.";
                    }
                    panel::Outcome::Submit(action) => {
                        self.panel = None;
                        self.clipboard = None;
                        self.submit(*action);
                        self.saving = self.pending.is_some();
                        self.status = "Applying change… Esc locks; an interrupted write may already have completed.";
                    }
                    panel::Outcome::Prompt(purpose) => {
                        self.open_prompt(*purpose, "");
                    }
                    panel::Outcome::StartGrant => self.start_grant(),
                    panel::Outcome::DeleteVault => {
                        if self.config.vault.eq_ignore_ascii_case(DEFAULT_VAULT) {
                            self.hide();
                            self.status = "The default vault cannot be deleted here.";
                        } else {
                            let name = self.name.clone();
                            self.open_prompt(prompt::Purpose::VaultDelete(name), "");
                        }
                    }
                    panel::Outcome::Switch(vault) => {
                        self.config.vault = vault;
                        self.lock("Vault selected · Enter unlocks it with macOS authentication.");
                    }
                    panel::Outcome::Run(shortcut) => {
                        // Exactly the shortcut's own path, reviews included.
                        self.hide();
                        self.activity(now);
                        return self.event(
                            Event::Key(KeyEvent::new(KeyCode::Char(shortcut), KeyModifiers::NONE)),
                            now,
                        );
                    }
                }
                self.activity(now);
                return false;
            }
            if key.modifiers.contains(KeyModifiers::CONTROL) && key.code == KeyCode::Char('f') {
                self.section(Section::Search);
                return false;
            }
            if self.browsing()
                && key.modifiers == KeyModifiers::CONTROL
                && matches!(key.code, KeyCode::Char('n' | 'e' | 'd'))
            {
                if key.code == KeyCode::Char('d') {
                    key.code = KeyCode::Char('*');
                }
                key.modifiers = KeyModifiers::NONE;
            }
            self.activity(now);
            if self.help {
                let page = self.help_page.max(1);
                match key.code {
                    KeyCode::Esc | KeyCode::F(1) | KeyCode::Char('?') => self.help = false,
                    KeyCode::Down | KeyCode::Char('j') => {
                        self.help_offset = (self.help_offset + 1).min(self.help_max)
                    }
                    KeyCode::Up | KeyCode::Char('k') => {
                        self.help_offset = self.help_offset.saturating_sub(1)
                    }
                    KeyCode::PageDown => {
                        self.help_offset = (self.help_offset + page).min(self.help_max)
                    }
                    KeyCode::PageUp => self.help_offset = self.help_offset.saturating_sub(page),
                    KeyCode::Home => self.help_offset = 0,
                    KeyCode::End => self.help_offset = self.help_max,
                    _ => {}
                }
                return false;
            }
            if self.appearance.is_some() {
                match key.code {
                    KeyCode::Up => {
                        self.theme.preset = (self.theme.preset + PRESETS.len() - 1) % PRESETS.len()
                    }
                    KeyCode::Down => self.theme.preset = (self.theme.preset + 1) % PRESETS.len(),
                    KeyCode::Char('m') | KeyCode::Left | KeyCode::Right => self.theme.set_mode(
                        (self.theme.mode() + if key.code == KeyCode::Left { 2 } else { 1 }) % 3,
                    ),
                    KeyCode::Enter => {
                        self.appearance = None;
                        self.status = if self.theme.save() {
                            "Appearance saved for future sessions."
                        } else {
                            "Appearance applied for this session; it could not be saved."
                        };
                    }
                    _ => {}
                }
                return false;
            }
            if key.code == KeyCode::F(2)
                || (key.modifiers.contains(KeyModifiers::CONTROL) && key.code == KeyCode::Char('p'))
            {
                self.hide();
                self.searching = false;
                self.panel = Some(panel::Panel::new(panel::Kind::Menu(self.menu_actions())));
                self.status = "Actions for this selection · Enter runs one · Esc closes.";
                return false;
            }
            if key.code == KeyCode::F(3) && self.pending.is_none() {
                self.hide();
                self.focus = Focus::Items;
                self.searching = false;
                self.status = LIBRARY_HINT;
                return false;
            }
            if key.code == KeyCode::F(1) {
                self.hide();
                self.help = true;
                self.help_offset = 0;
                return false;
            }
            if key.modifiers.contains(KeyModifiers::ALT) {
                if let KeyCode::Char(c) = key.code {
                    if let Some(section) = browser::shortcut(c) {
                        self.section(section);
                    }
                }
                return false;
            }
            if self.linking.is_some() {
                if self.link_confirming {
                    let lines = self.link_review();
                    if key.code == KeyCode::Char('y')
                        && self.usable()
                        && lines.len() + 2 <= usize::from(self.size.height.saturating_sub(4))
                    {
                        let (row, index) = self.linking.take().unwrap();
                        let logins: Vec<_> = self
                            .rows
                            .iter()
                            .filter(|r| r.category == Category::Login)
                            .collect();
                        let target = if index == 0 {
                            None
                        } else {
                            Some(logins[index - 1].id.clone())
                        };
                        self.hide();
                        self.submit(Action::Link(self.serial, row, target));
                        self.saving = self.pending.is_some();
                    }
                    return false;
                }
                let count = self
                    .rows
                    .iter()
                    .filter(|r| r.category == Category::Login)
                    .count();
                let (_, index) = self.linking.as_mut().unwrap();
                match key.code {
                    KeyCode::Down => *index = (*index + 1).min(count),
                    KeyCode::Up => *index = index.saturating_sub(1),
                    KeyCode::Enter => self.link_confirming = true,
                    _ => {}
                }
                return false;
            }
            if self.copy_menu.is_some() {
                let menu = self.copy_menu.as_ref().unwrap();
                let fields: Vec<_> = menu
                    .fields
                    .iter()
                    .filter(|k| menu.field_types[*k] != FieldType::Attachment)
                    .cloned()
                    .collect();
                match key.code {
                    KeyCode::Down | KeyCode::Char('j') => {
                        self.copy_selection =
                            (self.copy_selection + 1).min(fields.len().saturating_sub(1))
                    }
                    KeyCode::Up | KeyCode::Char('k') => {
                        self.copy_selection = self.copy_selection.saturating_sub(1)
                    }
                    KeyCode::Enter => {
                        if let Some(field) = fields.get(self.copy_selection) {
                            let summary = menu.item.clone();
                            let revision = menu.revision.clone();
                            let field = field.clone();
                            self.hide();
                            self.clipboard = None;
                            self.submit(Action::Copy(self.serial, summary, field, revision));
                        }
                    }
                    _ => {}
                }
                return false;
            }
            if self.searching {
                match key.code {
                    KeyCode::Enter
                        if chain_engine::record::search::validate(&self.query).is_ok() =>
                    {
                        self.searching = false;
                        self.focus = Focus::Items;
                        if self.pending.is_some() {
                            self.status =
                                "Still reading. Press / then Enter again to search details.";
                        } else {
                            self.hide();
                            self.submit(Action::Search(self.serial, self.query.clone()));
                            if self.pending.is_some() {
                                self.status = "Searching titles, usernames, domains and tags…";
                            }
                        }
                    }
                    KeyCode::Enter | KeyCode::Down | KeyCode::Tab => {
                        self.searching = false;
                        self.focus = Focus::Items;
                    }
                    KeyCode::Backspace => {
                        if let Some((i, _)) = self.query.grapheme_indices(true).next_back() {
                            self.query.truncate(i);
                        }
                        self.matches = None;
                        self.filter();
                    }
                    KeyCode::Char(c) => self.search_text(&c.to_string()),
                    _ => {}
                }
                return false;
            }
            if key
                .modifiers
                .intersects(KeyModifiers::CONTROL | KeyModifiers::SUPER)
            {
                return false;
            }
            if let KeyCode::Char(c) = key.code {
                if let Some(section) = browser::shortcut(c) {
                    self.section(section);
                    return false;
                }
            }
            match key.code {
                KeyCode::Enter | KeyCode::Right
                    if self.focus == Focus::Categories
                        && matches!(
                            self.section,
                            Section::Folders | Section::Review | Section::Activity
                        ) =>
                {
                    let key = match self.section {
                        Section::Folders => 'J',
                        Section::Activity => 'Y',
                        _ => 'h',
                    };
                    return self.event(Event::Key(KeyCode::Char(key).into()), now);
                }
                KeyCode::Enter | KeyCode::Right
                    if self.focus == Focus::Categories && self.section == Section::Overview =>
                {
                    self.focus = Focus::Details;
                }
                KeyCode::Enter if self.focus == Focus::Items && self.section == Section::Agents => {
                    return self.event(Event::Key(KeyCode::Char('A').into()), now);
                }
                KeyCode::Right if self.focus == Focus::Details => {}
                KeyCode::Left if self.focus == Focus::Categories => {}
                KeyCode::Tab | KeyCode::Right => self.move_focus(false),
                KeyCode::BackTab | KeyCode::Left => self.move_focus(true),
                KeyCode::Down | KeyCode::Char('j') if self.focus == Focus::Categories => {
                    let i = (self.section.index() + 1).min(SECTIONS.len() - 1);
                    self.section(SECTIONS[i]);
                    self.searching = false;
                    self.focus = Focus::Categories;
                }
                KeyCode::Up | KeyCode::Char('k') if self.focus == Focus::Categories => {
                    let i = self.section.index().saturating_sub(1);
                    self.section(SECTIONS[i]);
                    self.searching = false;
                    self.focus = Focus::Categories;
                }
                KeyCode::Down | KeyCode::Char('j') if self.focus == Focus::Details => {
                    self.scroll = self.scroll.saturating_add(1)
                }
                KeyCode::Up | KeyCode::Char('k') if self.focus == Focus::Details => {
                    self.scroll = self.scroll.saturating_sub(1)
                }
                KeyCode::Down | KeyCode::Char('j') => self.select(1),
                KeyCode::Up | KeyCode::Char('k') => self.select(-1),
                KeyCode::Enter if self.focus == Focus::Categories => {
                    self.focus = Focus::Items;
                }
                KeyCode::Enter if self.focus == Focus::Items && self.selected().is_some() => {
                    self.move_focus(false);
                }
                KeyCode::Enter if self.focus == Focus::Details => {
                    return self.event(Event::Key(KeyCode::F(2).into()), now);
                }
                KeyCode::Char('?') => {
                    self.hide();
                    self.help = true;
                    self.help_offset = 0;
                }
                KeyCode::Char(',') => {
                    self.hide();
                    self.appearance = Some(self.theme);
                }
                KeyCode::Char(']') if self.pending.is_none() => {
                    self.hide();
                    let previous = self.kind_filter.take();
                    self.filter();
                    let linked = self.linked_logins();
                    self.kind_filter = browser::next_filter(
                        self.visible
                            .iter()
                            .map(|&i| self.filter_label(&self.rows[i], &linked)),
                        previous.as_deref(),
                    );
                    self.filter();
                    self.status = LIBRARY_HINT;
                }
                KeyCode::Char('J') if self.pending.is_none() => {
                    self.hide();
                    self.submit(Action::Projects(self.serial));
                }
                KeyCode::Char('I') if self.pending.is_none() => {
                    self.hide();
                    self.panel = Some(panel::Panel::new(panel::Kind::Files));
                }
                KeyCode::Char('Q' | 'X')
                    if self.pending.is_none()
                        && self
                            .selected()
                            .is_some_and(|r| r.category == Category::Wifi) =>
                {
                    let row = self.selected().cloned().unwrap();
                    if key.code == KeyCode::Char('X') {
                        self.open_prompt(prompt::Purpose::WifiQrPath(row), "");
                    } else {
                        self.hide();
                        self.reveal_until = Some(now + Duration::from_secs(20));
                        self.submit(Action::WifiQr(self.serial, row, None));
                    }
                }
                KeyCode::Char('Q') if self.pending.is_none() && self.draft.is_none() => {
                    self.open_prompt(prompt::Purpose::QrPath, "");
                }
                KeyCode::Char('#') | KeyCode::Char('X')
                    if self.pending.is_none()
                        && self
                            .selected()
                            .is_some_and(|r| r.is_active()) =>
                {
                    let row = self.selected().cloned().unwrap();
                    if key.code == KeyCode::Char('#') {
                        let tags = self
                            .presentation
                            .as_ref()
                            .filter(|p| p.item.id.eq_ignore_ascii_case(&row.id))
                            .map(|p| p.tags.join(", "));
                        match tags {
                            Some(tags) => self.open_prompt(prompt::Purpose::Tags(row), &tags),
                            None => self.status = "Entry still loading. Try again in a moment.",
                        }
                    } else {
                        let fields = self.attachment_fields(&row);
                        match fields.first().cloned() {
                            Some(first) => self
                                .open_prompt(prompt::Purpose::AttachmentField(row, fields), &first),
                            None => self.status = "This entry has no attachments.",
                        }
                    }
                }
                KeyCode::Char('Y') if self.pending.is_none() => {
                    self.hide();
                    self.submit(Action::Activity(self.serial));
                }
                KeyCode::Char('v') if self.pending.is_none() => {
                    self.hide();
                    self.submit(Action::Vaults(self.serial));
                }
                KeyCode::Char('m' | 'M')
                    if self.pending.is_none()
                        && self
                            .selected()
                            .is_some_and(|r| r.category == Category::Login) =>
                {
                    let row = self.selected().cloned().unwrap();
                    self.open_prompt(
                        if key.code == KeyCode::Char('m') {
                            prompt::Purpose::MfaUri(row)
                        } else {
                            prompt::Purpose::MfaPath(row)
                        },
                        "",
                    );
                }
                KeyCode::Char('h') if self.pending.is_none() => {
                    self.hide();
                    self.submit(Action::Health(self.serial));
                    if self.pending.is_some() {
                        self.status = "Checking login passwords locally…";
                    }
                }
                KeyCode::Char('F') | KeyCode::Char('A') | KeyCode::Char('*')
                    if self.pending.is_none()
                        && self
                            .selected()
                            .is_some_and(|r| r.is_active()) =>
                {
                    let saving = key.code == KeyCode::Char('*');
                    self.open_panel(match key.code {
                        KeyCode::Char('F') => Action::Folders,
                        KeyCode::Char('A') => Action::Grants,
                        _ => Action::Favorite,
                    });
                    self.saving = saving && self.pending.is_some();
                }
                KeyCode::Home | KeyCode::End | KeyCode::PageDown | KeyCode::PageUp
                    if self.focus == Focus::Items && !self.visible.is_empty() =>
                {
                    let page = usize::from(self.list_area.height.saturating_sub(2)).max(1);
                    let last = self.visible.len() - 1;
                    let current = self.selection.selected().unwrap_or(0);
                    let target = match key.code {
                        KeyCode::Home => 0,
                        KeyCode::End => last,
                        KeyCode::PageDown => (current + page).min(last),
                        _ => current.saturating_sub(page),
                    };
                    self.hide();
                    self.selection.select(Some(target));
                }
                KeyCode::PageDown => self.scroll = self.scroll.saturating_add(5),
                KeyCode::PageUp => self.scroll = self.scroll.saturating_sub(5),
                KeyCode::Char('/') => {
                    self.section(Section::Search);
                }
                KeyCode::Char('n')
                    if self.pending.is_none() || self.pending == self.presentation_request =>
                {
                    self.hide();
                    if matches!(
                        self.section,
                        Section::Search
                            | Section::Favorites
                            | Section::Folders
                            | Section::Review
                            | Section::Overview
                            | Section::Activity
                            | Section::Agents
                            | Section::Keys
                    ) {
                        self.panel = Some(panel::Panel::new(panel::Kind::New(
                            crate::workspace::categories(false),
                        )));
                        self.status = "Choose an item type.";
                        return false;
                    }
                    self.draft = Draft::create(self.section.category());
                    if self.draft.is_some() {
                        self.focus = Focus::Details;
                        self.status = "New entry stays local until validated and explicitly saved.";
                    } else {
                        // Trash holds no new entries.
                        self.status = "Choose a category first (1–9 or C) to add an entry here.";
                    }
                }
                KeyCode::Char('o') if self.pending.is_none() && self.selected().is_some_and(|r| r.is_active()) => {
                    if let Some(row) = self.selected().cloned() {
                        let mut targets = vec![row.clone()];
                        targets.extend(
                            self.rows
                                .iter()
                                .filter(|r| {
                                    r.linked_login_id
                                        .as_ref()
                                        .is_some_and(|id| id.eq_ignore_ascii_case(&row.id))
                                })
                                .cloned(),
                        );
                        self.hide();
                        self.reveal_until = Some(now + Duration::from_secs(20));
                        self.submit(Action::Codes(self.serial, targets));
                    }
                }
                KeyCode::Char('L') if self.pending.is_none() => {
                    if let Some(row) = self
                        .selected()
                        .filter(|r| r.category == Category::Totp)
                        .cloned()
                    {
                        self.hide();
                        self.linking = Some((row, 0));
                        self.focus = Focus::Details;
                    }
                }
                KeyCode::Char('r') if self.reveal_until.is_some() => {
                    // Invalidate a slow helper response as well as a visible value.
                    self.hide();
                    self.status = LIBRARY_HINT;
                }
                KeyCode::Char(action @ ('U' | 'r' | 'c'))
                    if self.pending.is_none()
                        && self
                            .selected()
                            .is_some_and(|r| r.category == Category::RecoveryCode) =>
                {
                    let row = self.selected().unwrap().clone();
                    if let Some(revision) = self.used_revision(&row).map(str::to_owned) {
                        match action {
                            'r' => self.reveal(now),
                            'c' => {
                                self.hide();
                                self.clipboard = None;
                                self.submit(Action::Copy(
                                    self.serial,
                                    row,
                                    "value".into(),
                                    revision,
                                ));
                            }
                            _ => self.status = "Already used. Press r to reveal or c to copy.",
                        }
                    } else {
                        self.hide();
                        self.submit(Action::PrepareRecoveryUse(self.serial, row));
                    }
                }
                KeyCode::Char('e')
                    if self.pending.is_none()
                        && self
                            .selected()
                            .is_some_and(|r| r.is_active()) =>
                {
                    if let Some(row) = self.selected().cloned() {
                        self.hide();
                        self.submit(Action::Edit(self.serial, row));
                    }
                }
                KeyCode::Char('c')
                    if self.pending.is_none()
                        && self
                            .selected()
                            .is_some_and(|r| r.is_active()) =>
                {
                    if let Some(row) = self.selected().cloned() {
                        self.hide();
                        self.submit(Action::Inspect(self.serial, row));
                    }
                }
                KeyCode::Char('r')
                    if self
                        .selected()
                        .is_some_and(|r| r.is_active())
                        && self.pending.is_none() =>
                {
                    self.reveal(now);
                }
                KeyCode::Char('z') if self.pending.is_none() => {
                    if let Some(row) = self.selected().cloned().filter(|r| r.category != Category::Deleted && r.linked_login_id.is_none()) {
                        let Some(revision) = row.revision.clone() else {
                            self.status = "Save the entry before archiving it.";
                            return false;
                        };
                        self.hide();
                        self.change_review = Some(Review {
                            operation: Operation::Trash(if row.is_active() { TrashOperation::Archive } else { TrashOperation::Unarchive }),
                            summary: row,
                            revision,
                            typed: String::new(),
                        });
                    }
                }
                KeyCode::Char(action @ ('d' | 'u')) if self.pending.is_none() => {
                    if let Some(row) = self.selected().cloned() {
                        if row.category == Category::Deleted {
                            if let Some(receipt) = self.deleted.clone().filter(|r| {
                                r.item.id == row.id
                                    && r.item.revision == row.revision
                                    && r.item.updated_at == row.updated_at
                            }) {
                                if action == 'd'
                                    || (receipt.can_restore
                                        && chain_engine::wire::timestamp(&receipt.expires_at)
                                            .is_ok_and(|expiry| expiry > wall_seconds()))
                                {
                                    self.hide();
                                    self.change_review = Some(Review {
                                        operation: Operation::Trash(if action == 'd' {
                                            TrashOperation::Purge
                                        } else {
                                            TrashOperation::Restore(receipt.original_category)
                                        }),
                                        summary: row,
                                        revision: receipt.revision,
                                        typed: String::new(),
                                    });
                                } else {
                                    self.status="Recovery period expired. Only permanent deletion is available.";
                                }
                            }
                        } else if action == 'd' && row.is_active() {
                            self.hide();
                            self.submit(Action::PrepareDelete(self.serial, row));
                        }
                    }
                }
                KeyCode::Char('R') | KeyCode::Char('g') if self.pending.is_none() => {
                    self.hide();
                    self.submit(Action::Refresh(self.serial));
                }
                _ => {}
            }
        } else if let Event::Paste(value) = event {
            if self.usable() && self.unlocked && self.prompt.is_some() {
                self.activity(now);
                self.prompt_paste(&value);
            } else if self.usable() && self.unlocked && self.draft.is_some() && !self.saving {
                self.activity(now);
                self.draft.as_mut().unwrap().paste(&value);
            } else if self.usable() && self.unlocked && self.searching {
                self.activity(now);
                self.search_text(&value);
            }
        } else if let Event::Mouse(mouse) = event {
            if self.saving || self.panel.is_some() || self.prompt.is_some() {
                return false;
            }
            if self.browsing() && self.detail_area.contains((mouse.column, mouse.row)) {
                match mouse.kind {
                    MouseEventKind::ScrollDown => self.scroll = self.scroll.saturating_add(1),
                    MouseEventKind::ScrollUp => self.scroll = self.scroll.saturating_sub(1),
                    _ => {}
                }
            }
            if self.usable()
                && self.unlocked
                && !self.saving
                && mouse.kind == MouseEventKind::Down(MouseButton::Left)
            {
                if let Some(draft) = &mut self.draft {
                    draft.select_at(mouse.column, mouse.row);
                    self.activity(now);
                    return false;
                }
                if let Some(menu) = &self.copy_menu {
                    let inner = self.copy_area.inset();
                    if inner.contains((mouse.column, mouse.row)) {
                        let fields: Vec<_> = menu
                            .fields
                            .iter()
                            .filter(|k| menu.field_types[*k] != FieldType::Attachment)
                            .cloned()
                            .collect();
                        let index = self.copy_offset + usize::from(mouse.row - inner.y);
                        if let Some(field) = fields.get(index) {
                            let summary = menu.item.clone();
                            let revision = menu.revision.clone();
                            let field = field.clone();
                            self.hide();
                            self.clipboard = None;
                            self.activity(now);
                            self.submit(Action::Copy(self.serial, summary, field, revision));
                        }
                    }
                    return false;
                }
            }
            if self.usable()
                && self.unlocked
                && self.draft.is_none()
                && self.linking.is_none()
                && self.change_review.is_none()
                && !self.help
                && self.appearance.is_none()
                && mouse.kind == MouseEventKind::Down(MouseButton::Left)
            {
                if self.search_area.contains((mouse.column, mouse.row)) {
                    self.hide();
                    self.searching = true;
                    self.focus = Focus::Items;
                    self.activity(now);
                    return false;
                }
                let inner = self.sidebar_area.inset();
                if inner.contains((mouse.column, mouse.row)) {
                    let i = crate::workspace::rail_section(
                        usize::from(mouse.row - inner.y),
                        self.section.index(),
                        SECTIONS.len(),
                        usize::from(inner.height),
                    );
                    if let Some(section) = SECTIONS.get(i) {
                        self.section(*section);
                    }
                    return false;
                }
                if self.pending.is_none() {
                    if let Some((_, summary, field, revision)) = self
                        .code_hits
                        .iter()
                        .find(|(area, _, _, _)| area.contains((mouse.column, mouse.row)))
                        .cloned()
                    {
                        self.hide();
                        self.clipboard = None;
                        self.activity(now);
                        self.submit(Action::Copy(self.serial, summary, field, revision));
                        return false;
                    }
                }
                if self.pending.is_none() {
                    let hit = self
                        .field_hits
                        .iter()
                        .find(|(area, _, _)| area.contains((mouse.column, mouse.row)))
                        .cloned();
                    if let Some((_, field, revision)) = hit {
                        if let Some(row) = self.selected().cloned() {
                            self.hide();
                            self.clipboard = None;
                            self.submit(Action::Copy(self.serial, row, field, revision));
                        }
                        return false;
                    }
                }
            }
            if self.usable()
                && self.unlocked
                && self.linking.is_none()
                && self.change_review.is_none()
                && !self.help
                && self.appearance.is_none()
                && !self.searching
                && self.draft.is_none()
                && mouse.kind == MouseEventKind::Down(MouseButton::Left)
                && self.list_area.inset().contains((mouse.column, mouse.row))
            {
                let index =
                    self.selection.offset() + usize::from(mouse.row - self.list_area.y - 1) / 2;
                if index < self.visible.len() {
                    self.hide();
                    self.selection.select(Some(index));
                    self.focus = Focus::Items;
                    self.activity(now);
                }
            }
        }
        false
    }
    /// What an empty details pane says, by cause. Never lists credential values.
    fn empty_state(&self) -> Vec<&'static str> {
        let entries = self
            .rows
            .iter()
            .filter(|r| r.is_active())
            .count();
        if !self.query.trim().is_empty() {
            vec![
                "No matching entries",
                "",
                "Titles are filtered as you type.",
                "Press / then Enter to also search usernames, domains and tags.",
            ]
        } else if self.section == Section::Folders {
            vec!["Manage groups", "", "Press Enter to organize entries."]
        } else if self.section == Section::Review {
            vec![
                "Password health",
                "",
                "Press Enter to check for weak or reused passwords locally.",
            ]
        } else if self.section == Section::Activity {
            vec![
                "Access activity",
                "",
                "Press Enter to review recent access on this Mac.",
            ]
        } else if self.section == Section::Archive {
            vec!["Archive is empty", "", "Archived entries stay here until you restore them."]
        } else if self.section == Section::Deleted {
            vec![
                "Nothing in Recycle Bin",
                "",
                "Deleted entries stay here for 30 days.",
            ]
        } else if entries == 0 {
            vec![
                "This vault is empty",
                "",
                "Press n to add the first item.",
                "F2 lists everything you can do here.",
            ]
        } else {
            vec![
                "No entries in this category",
                "",
                "Press n to add one here.",
            ]
        }
    }
    /// Actions that apply to the current selection, in calm-first order.
    fn menu_actions(&self) -> Vec<(char, &'static str, &'static str)> {
        let mut actions = vec![(
            '/',
            "Find an item",
            "Filter titles while typing; Enter also searches usernames, domains and tags.",
        )];
        let row = self.selected();
        if !matches!(self.section, Section::Deleted | Section::Archive) {
            actions.push((
                'n',
                "New item in this category",
                "Open a concealed draft; nothing is saved until you validate and confirm.",
            ));
        }
        match row {
            Some(row) if row.category == Category::Archived => {
                actions.push(('z', "Unarchive…", "Return to the library. Agent permissions stay revoked."));
            }
            Some(row) if row.category == Category::Deleted => {
                actions.push((
                    'u',
                    "Restore deleted item…",
                    "Restore within 30 days; agent access and OTP links must be set up again.",
                ));
                actions.push((
                    'd',
                    "Permanently delete item…",
                    "Remove this retained record after typed review. This cannot be undone.",
                ));
            }
            Some(row) => {
                let id = row.id.to_ascii_lowercase();
                actions.push((
                    'e',
                    "Edit selected item",
                    "Edit locally; Ctrl-S validates and asks before saving.",
                ));
                if row.category == Category::RecoveryCode && self.used_revision(row).is_none() {
                    actions.push((
                        'U',
                        "Use recovery code once…",
                        "Mark this code used, then show it for 20 seconds.",
                    ));
                } else {
                    actions.push((
                        'c',
                        if row.category == Category::RecoveryCode {
                            "Copy used code"
                        } else {
                            "Copy a field"
                        },
                        "The clipboard clears within 30 seconds or on lock.",
                    ));
                    actions.push((
                        'r',
                        "Reveal selected item",
                        "Show values for up to 10 seconds. Press r again to hide.",
                    ));
                }
                let linked = self.rows.iter().any(|r| {
                    r.linked_login_id
                        .as_ref()
                        .is_some_and(|l| l.eq_ignore_ascii_case(&id))
                });
                if row.category == Category::Totp || linked {
                    actions.push((
                        'o',
                        "Show one-time codes",
                        "Show expiring codes; the OTP seed stays in the helper.",
                    ));
                }
                if row.category == Category::Login {
                    actions.push((
                        'm',
                        "Add an authenticator…",
                        "Paste an otpauth URI; it is saved and linked to this login.",
                    ));
                    actions.push((
                        'M',
                        "Add an authenticator from a QR image…",
                        "Read a private PNG/JPEG and link the authenticator to this login.",
                    ));
                }
                if row.category == Category::Totp {
                    actions.push((
                        'L',
                        "Link or unlink a login",
                        "Choose the login this authenticator belongs to; no seed is shown.",
                    ));
                }
                if row.category == Category::Wifi {
                    actions.push((
                        'Q',
                        "Show Wi-Fi QR code",
                        "Show a scannable code containing the network password for 20 seconds.",
                    ));
                    actions.push((
                        'X',
                        "Export Wi-Fi QR…",
                        "Save a private PNG containing the network password after typed EXPORT.",
                    ));
                } else if !self.attachment_fields(row).is_empty() {
                    actions.push((
                        'X',
                        "Export an attachment…",
                        "Save one original file to a new private path; never overwrites.",
                    ));
                }
                actions.push((
                    '*',
                    "Toggle favorite",
                    "Mark or unmark this entry as a favorite.",
                ));
                actions.push((
                    'F',
                    "Move to a group…",
                    "Change only the group reference; credentials stay unchanged.",
                ));
                actions.push((
                    '#',
                    "Edit tags…",
                    "Replace this entry's tags; every other property is kept.",
                ));
                actions.push((
                    'A',
                    "Review agent access",
                    "Default deny. Grant exact fields, revoke a grant or revoke a client.",
                ));
                if row.linked_login_id.is_none() {
                    actions.push(('z', "Archive…", "Keep indefinitely and revoke agent permissions."));
                }
                actions.push((
                    'd',
                    "Move to Recycle Bin…",
                    "Recoverable for 30 days after a typed review.",
                ));
            }
            None => {}
        }
        if !row.is_some_and(|r| r.category == Category::Wifi) {
            actions.push((
                'Q',
                "Import an authenticator QR…",
                "Read a private PNG/JPEG into an unsaved OTP draft.",
            ));
        }
        actions.push((
            'h',
            "Check password health",
            "Local weak and reused checks; no network request.",
        ));
        actions.push((
            'Y',
            "Access activity",
            "Review recent access in this vault.",
        ));
        actions.push((
            'V',
            "Vault Manager and Settings",
            "Lock and choose a Keychain or KeePass vault.",
        ));
        actions.push((
            'v',
            "Keychain vaults",
            "Switch, create, rename or delete an empty vault.",
        ));
        actions.push(('R', "Refresh", "Reload entry titles from the helper."));
        actions.push((
            'J',
            "Manage groups",
            "Create, rename or delete groups in this vault.",
        ));
        actions.push((
            'I',
            "Import and recovery",
            "Import a small file or password CSV, back up this vault or restore an archive.",
        ));
        actions.push((
            ',',
            "Appearance",
            "Preview accents and light/dark; Enter saves it.",
        ));
        actions.push(('?', "Keyboard help", "List every shortcut."));
        actions.push((
            'l',
            "Lock",
            "Clear displayed values and drafts; unlocking needs authentication.",
        ));
        actions
    }
    fn used_revision(&self, row: &Summary) -> Option<&str> {
        let current = |item: &Summary| {
            item.id.eq_ignore_ascii_case(&row.id)
                && item.category == Category::RecoveryCode
                && item.revision == row.revision
                && item.updated_at == row.updated_at
        };
        if let Some(used) = self.used_recovery.as_ref().filter(|u| current(&u.item)) {
            return Some(&used.revision);
        }
        let p = self.presentation.as_ref().filter(|p| current(&p.item))?;
        p.fields
            .iter()
            .any(|f| f.key == "state" && !f.concealed && f.value.as_deref() == Some("used"))
            .then_some(&p.revision)
    }
    fn link_review(&self) -> Vec<String> {
        let Some((row, index)) = &self.linking else {
            return vec![];
        };
        let target = if *index == 0 {
            "No login (unlink)".into()
        } else {
            self.rows
                .iter()
                .filter(|r| r.category == Category::Login)
                .nth(index - 1)
                .map(|r| display_safe(&r.label))
                .unwrap_or_default()
        };
        let text=format!("Change OTP link?\n{}\nTo: {}\nThe seed and entry identity stay unchanged.\ny applies · Esc cancels",display_safe(&row.label),target);
        text.lines()
            .flat_map(|line| {
                crate::confirmation::wrap(line, self.size.width.saturating_sub(8).min(62))
            })
            .collect()
    }
    fn activity(&mut self, now: Instant) {
        self.last_activity = now;
        if let Some(client) = &self.client {
            client.activity();
        }
    }
    pub fn take_library_request(&mut self) -> bool {
        self.unlocked && self.pending.is_none() && std::mem::take(&mut self.library_requested)
    }
    fn search_text(&mut self, text: &str) {
        self.hide();
        for g in display_safe(text).graphemes(true) {
            if self.query.len() + g.len() > 128 {
                break;
            }
            self.query.push_str(g);
        }
        self.matches = None;
        self.filter();
    }
    fn select(&mut self, step: isize) {
        self.hide();
        if let Some(current) = self.selection.selected() {
            self.selection.select(Some(
                current
                    .saturating_add_signed(step)
                    .min(self.visible.len().saturating_sub(1)),
            ));
        }
    }
}

/// A random version-4 UUID for a new vault (from the OS entropy source).
fn new_vault_id() -> Option<String> {
    use std::io::Read;
    let mut bytes = [0u8; 16];
    std::fs::File::open("/dev/urandom")
        .ok()?
        .read_exact(&mut bytes)
        .ok()?;
    bytes[6] = (bytes[6] & 0x0f) | 0x40;
    bytes[8] = (bytes[8] & 0x3f) | 0x80;
    let hex = bytes.iter().fold(String::new(), |mut out, b| {
        out.push_str(&format!("{b:02x}"));
        out
    });
    Some(format!(
        "{}-{}-{}-{}-{}",
        &hex[..8],
        &hex[8..12],
        &hex[12..16],
        &hex[16..20],
        &hex[20..]
    ))
}
fn wall_seconds() -> f64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs_f64()
}

#[cfg(test)]
mod tests {
    use super::*;
    use chain_engine::wire::Envelope;
    use serde_json::json;
    fn row() -> Summary {
        serde_json::from_value(json!({"id":"00000000-0000-0000-0000-000000000100","label":"Synthetic Login","category":"login","createdAt":"2026-01-01T00:00:00Z","updatedAt":"2026-01-01T00:00:00Z"})).unwrap()
    }
    fn envelope() -> Envelope {
        Envelope::parse(json!({"revision":format!("legacy-{}","0".repeat(64)),"item":{"schemaVersion":2,"summary":{"id":"00000000-0000-0000-0000-000000000100","label":"Synthetic Login","category":"login","createdAt":"2026-01-01T00:00:00Z","updatedAt":"2026-01-01T00:00:00Z"},"fields":{"password":"synthetic-live-secret","customMFA":"synthetic-seed"},"fieldTypes":{"customMFA":"mfa"},"tags":[]}}),&row()).unwrap()
    }
    fn render(app: &mut App, width: u16, height: u16) -> String {
        crate::surface::snapshot(width, height, |frame| app.draw(frame))
    }
    fn opened(app: &mut App, now: Instant) {
        app.active = true;
        app.receive(
            OwnerEvent::Opened {
                favorites: vec![],
                rows: vec![row()],
                name: "Synthetic Vault".into(),
                started: now,
                idle: Duration::from_secs(300),
                lifetime: Duration::from_secs(3600),
            },
            now,
        );
    }
    fn app() -> App {
        App::new(Config {
            helper: "/synthetic-not-executed".into(),
            vault: "00000000-0000-0000-0000-000000000002".into(),
            create: None,
        })
    }
    fn press(app: &mut App, code: KeyCode) {
        app.event(
            Event::Key(KeyEvent::new(code, KeyModifiers::NONE)),
            Instant::now(),
        );
    }
    #[test]
    fn file_import_review_requires_typing_and_shows_the_storage_policy() {
        let mut app = app();
        opened(&mut app, Instant::now());
        render(&mut app, 120, 36);
        app.searching = false;
        let job = chain_owner_client::FileJob {
            format: "attachment",
            path: "/synthetic/.env".into(),
            label: Some("Synthetic config".into()),
            receipt: Some("test".into()),
        };
        app.open_prompt(prompt::Purpose::FileConfirm(job, 1), "");
        let screen = render(&mut app, 120, 36);
        assert!(screen.contains("iCloud Keychain"));
        assert!(screen.contains("Synthetic config"));
        app.event(Event::Paste("IMPORT".into()), Instant::now());
        press(&mut app, KeyCode::Enter);
        assert!(app.prompt.as_ref().is_some_and(|p| p.value.is_empty()));
        press(&mut app, KeyCode::Esc);
        assert!(app.prompt.is_none() && !app.saving);
    }
    #[test]
    fn new_in_recently_deleted_explains_instead_of_claiming_a_draft() {
        let mut app = app();
        let now = Instant::now();
        opened(&mut app, now);
        render(&mut app, 100, 30);
        app.section(Section::Deleted);
        app.searching = false;
        press(&mut app, KeyCode::Char('n'));
        assert!(app.draft.is_none());
        assert_eq!(
            app.status,
            "Choose a category first (1–9 or C) to add an entry here."
        );
        app.section(Section::Notes);
        app.searching = false;
        press(&mut app, KeyCode::Char('n'));
        assert!(app.draft.is_some());
    }
    #[test]
    fn resize_replaces_instructions_for_views_it_closes() {
        let mut app = app();
        let now = Instant::now();
        opened(&mut app, now);
        render(&mut app, 100, 30);
        app.searching = false;
        press(&mut app, KeyCode::Char('Q'));
        assert!(app.prompt.is_some(), "QR import prompt open");
        app.event(Event::Resize(80, 24), now);
        assert!(app.prompt.is_none());
        assert_eq!(
            app.status,
            "Window resized · the open view was closed; nothing was changed."
        );
        let before = app.status;
        app.status = "Vault titles refreshed.";
        app.event(Event::Resize(100, 30), now);
        assert_eq!(
            app.status, "Vault titles refreshed.",
            "nothing open: status kept"
        );
        assert_ne!(before, app.status);
    }
    #[test]
    fn help_scrolls_in_small_windows_and_shows_more_markers() {
        let mut app = app();
        let now = Instant::now();
        opened(&mut app, now);
        render(&mut app, 80, 24);
        app.searching = false;
        press(&mut app, KeyCode::Char('?'));
        let first = render(&mut app, 80, 24);
        assert!(first.contains("KEYBOARD HELP ▼ more"), "{first}");
        assert!(
            !first.contains("Esc closes"),
            "the last line starts below the fold"
        );
        press(&mut app, KeyCode::End);
        let last = render(&mut app, 80, 24);
        assert!(last.contains("▲") && last.contains("Esc closes") && !last.contains("▼ more"));
        press(&mut app, KeyCode::Home);
        assert!(render(&mut app, 80, 24).contains("F2 actions for the selection"));
        let tall = {
            press(&mut app, KeyCode::Esc);
            press(&mut app, KeyCode::Char('?'));
            render(&mut app, 100, 40)
        };
        assert!(
            tall.contains("Esc closes") && !tall.contains("▼ more"),
            "fits without scrolling"
        );
    }
    #[test]
    fn clearing_search_and_refresh_keep_identity_even_with_duplicate_titles() {
        let mut app = app();
        opened(&mut app, Instant::now());
        render(&mut app, 100, 30);
        let mut other = row();
        other.id = "00000000-0000-0000-0000-000000000101".into();
        app.set_rows(vec![row(), other.clone()]);
        app.select(1);
        app.searching = true;
        app.search_text("login");
        assert_eq!(app.selected().unwrap().id, other.id);
        press(&mut app, KeyCode::Backspace);
        assert_eq!(app.selected().unwrap().id, other.id);
        press(&mut app, KeyCode::Esc);
        assert!(app.query.is_empty());
        assert_eq!(app.selected().unwrap().id, other.id);
        other.label = "A different title".into();
        app.set_rows(vec![row(), other.clone()]);
        assert_eq!(app.selected().unwrap().id, other.id);
        assert_eq!(app.selection.selected(), Some(0));
        app.search_text("login");
        assert_eq!(app.selected().unwrap().id, row().id);
        app.set_rows(vec![]);
        assert!(app.selected().is_none());
        assert!(app.lines.is_empty() && app.reveal_until.is_none());
    }
    #[test]
    fn item_list_pages_and_jumps_without_revealing() {
        let mut app = app();
        let now = Instant::now();
        opened(&mut app, now);
        let rows = (0..40)
            .map(|i| {
                let mut r = row();
                r.id = format!("00000000-0000-0000-0000-{:012}", 200 + i);
                r.label = format!("Synthetic {i:02}");
                r
            })
            .collect();
        app.set_rows(rows);
        render(&mut app, 100, 30);
        app.searching = false;
        app.focus = Focus::Items;
        press(&mut app, KeyCode::End);
        assert_eq!(app.selection.selected(), Some(39));
        press(&mut app, KeyCode::Home);
        assert_eq!(app.selection.selected(), Some(0));
        press(&mut app, KeyCode::PageDown);
        let page = app.selection.selected().unwrap();
        assert!(page > 5 && page < 39, "moves by a visible page: {page}");
        press(&mut app, KeyCode::PageUp);
        assert_eq!(app.selection.selected(), Some(0));
        assert!(app.lines.is_empty() && app.reveal_until.is_none());
    }
    #[test]
    fn empty_states_explain_why_nothing_is_shown() {
        let mut app = app();
        let now = Instant::now();
        opened(&mut app, now);
        let screen = |app: &mut App| render(app, 100, 30);
        app.section(Section::Notes);
        assert!(screen(&mut app).contains("No entries in this category"));
        app.section(Section::Deleted);
        assert!(screen(&mut app).contains("Nothing in Recycle Bin"));
        app.section(Section::Search);
        app.search_text("zzzz");
        let text = screen(&mut app);
        assert!(text.contains("No matching entries") && text.contains("also search usernames"));
        app.set_rows(vec![]);
        app.section(Section::Search);
        assert!(screen(&mut app).contains("This vault is empty"));
        let narrow = render(&mut app, 80, 24);
        assert!(
            narrow.contains("Press n to add the first") && narrow.contains("item."),
            "wraps at 80 columns: {narrow}"
        );
        assert!(
            screen(&mut app).contains("F2 Actions"),
            "footer names the action menu"
        );
    }
    #[test]
    fn action_menu_lists_only_actions_for_the_selection() {
        let mut app = app();
        let now = Instant::now();
        opened(&mut app, now);
        let keys = |app: &App| app.menu_actions().iter().map(|a| a.0).collect::<String>();
        let login = keys(&app);
        for key in [
            '/', 'n', 'e', 'c', 'r', 'A', '*', 'F', '#', 'd', 'Q', 'h', 'v', 'l',
        ] {
            assert!(login.contains(key), "{key} missing from {login}");
        }
        assert!(!login.contains('L') && !login.contains('U') && !login.contains('o'));
        let titled = |app: &App, key| {
            app.menu_actions()
                .into_iter()
                .find(|a| a.0 == key)
                .map(|a| a.1)
        };
        assert_eq!(titled(&app, 'Q'), Some("Import an authenticator QR…"));
        let mut wifi = row();
        wifi.category = Category::Wifi;
        app.set_rows(vec![wifi]);
        assert_eq!(titled(&app, 'Q'), Some("Show Wi-Fi QR code"));
        assert_eq!(titled(&app, 'X'), Some("Export Wi-Fi QR…"));
        let mut archived = row();
        archived.category = Category::Archived;
        app.set_rows(vec![archived]);
        assert!(app.visible.is_empty());
        app.section(Section::Archive);
        assert_eq!(titled(&app, 'z'), Some("Unarchive…"));
        assert!(!keys(&app).contains(['c', 'r', 'e', 'd', 'n', '*']));
        let mut deleted = row();
        deleted.category = Category::Deleted;
        app.set_rows(vec![deleted]);
        app.section = Section::Deleted;
        app.filter();
        let trash = keys(&app);
        assert!(
            trash.contains('u')
                && trash.contains('d')
                && !trash.contains('e')
                && !trash.contains('n')
        );
        app.lock("Locked.");
        assert!(
            !keys(&app).contains('e'),
            "no item actions without a selection"
        );
    }
    #[test]
    fn recovery_use_disclosure_is_bounded_and_late_results_only_reconcile_metadata() {
        for hide in [None, Some(Event::FocusLost), Some(Event::Resize(50, 12))] {
            let mut app = app();
            let now = Instant::now();
            opened(&mut app, now);
            render(&mut app, 100, 30);
            let token = app.serial;
            app.pending = Some(token);
            app.saving = true;
            let stale = hide.is_some();
            if let Some(event) = hide {
                app.event(event, now);
                render(&mut app, 100, 30);
            }
            let mut summary = row();
            summary.category = Category::RecoveryCode;
            let used = chain_owner_client::UsedRecovery {
                item: summary.clone(),
                revision: "verified".into(),
                code: "synthetic-used-value".into(),
            };
            app.receive(OwnerEvent::RecoveryUsed(token, used, vec![summary]), now);
            assert!(!app.saving && app.pending.is_none());
            assert_eq!(app.rows.len(), 1);
            assert_eq!(
                render(&mut app, 100, 30).contains("synthetic-used-value"),
                !stale
            );
            if !stale {
                app.previous_tick = now + Duration::from_secs(20);
                app.tick(now + Duration::from_secs(20));
                assert!(app.unlocked && app.used_recovery.is_none());
            }
        }
    }
    #[test]
    fn locked_recovery_completion_cannot_restore_records_or_disclose() {
        let mut app = app();
        let now = Instant::now();
        opened(&mut app, now);
        let token = app.serial;
        app.saving = true;
        app.lock("Locked");
        let used = chain_owner_client::UsedRecovery {
            item: row(),
            revision: "verified".into(),
            code: "synthetic-used-value".into(),
        };
        app.receive(OwnerEvent::RecoveryUsed(token, used, vec![row()]), now);
        assert!(app.rows.is_empty() && app.used_recovery.is_none() && !app.unlocked);
    }
    #[test]
    fn initially_locked_without_spawning_or_loading_metadata() {
        let mut app = app();
        let screen = render(&mut app, 100, 30);
        assert!(app.client.is_none());
        assert!(!screen.contains("Synthetic Login"));
        assert!(screen.contains("Enter to unlock"));
    }
    #[test]
    fn metadata_does_not_fetch_values_and_reveal_hides_mfa_seed() {
        let mut app = app();
        let now = Instant::now();
        opened(&mut app, now);
        assert!(!render(&mut app, 100, 30).contains("synthetic-live-secret"));
        app.reveal_until = Some(now + Duration::from_secs(10));
        app.pending = Some(app.serial);
        app.receive(OwnerEvent::Record(app.serial, envelope()), now);
        let screen = render(&mut app, 100, 30);
        assert!(screen.contains("synthetic-live-secret"));
        assert!(!screen.contains("synthetic-seed"));
        app.tick(now + Duration::from_secs(10));
        assert!(!render(&mut app, 100, 30).contains("synthetic-live-secret"));
    }
    #[test]
    fn lock_discards_late_unlock_and_secret_responses() {
        let mut app = app();
        let now = Instant::now();
        opened(&mut app, now);
        render(&mut app, 100, 30);
        app.reveal_until = Some(now + Duration::from_secs(10));
        let token = app.serial;
        app.lock("Locked");
        app.receive(OwnerEvent::Record(token, envelope()), now);
        app.receive(
            OwnerEvent::Opened {
                favorites: vec![],
                rows: vec![row()],
                name: "Stale".into(),
                started: now,
                idle: Duration::from_secs(300),
                lifetime: Duration::from_secs(3600),
            },
            now,
        );
        assert!(app.rows.is_empty() && app.lines.is_empty() && !app.unlocked);
    }
    #[test]
    fn resized_or_expired_disclosure_cannot_reappear() {
        let mut app = app();
        let now = Instant::now();
        opened(&mut app, now);
        render(&mut app, 100, 30);
        app.reveal_until = Some(now + Duration::from_secs(10));
        let token = app.serial;
        app.pending = Some(token);
        app.event(Event::Resize(20, 5), now);
        render(&mut app, 100, 30);
        app.receive(OwnerEvent::Record(token, envelope()), now);
        assert!(app.lines.is_empty() && app.pending.is_none());
        let token = app.serial;
        app.reveal_until = Some(now);
        app.receive(OwnerEvent::Record(token, envelope()), now);
        assert!(app.lines.is_empty());
    }
    #[test]
    fn native_session_limits_focus_and_renderer_suspension_lock_locally() {
        let mut app = app();
        let now = Instant::now();
        opened(&mut app, now);
        app.lines.push("synthetic-revealed-value".into());
        app.reveal_until = Some(now + Duration::from_secs(10));
        app.event(Event::FocusLost, now);
        assert!(app.unlocked);
        assert!(app.lines.is_empty() && app.reveal_until.is_none());
        opened(&mut app, now);
        app.tick(now + Duration::from_secs(3));
        assert!(!app.unlocked);
        app.active = true;
        app.receive(
            OwnerEvent::Opened {
                favorites: vec![],
                rows: vec![row()],
                name: "Expired".into(),
                started: now,
                idle: Duration::from_secs(1),
                lifetime: Duration::from_secs(60),
            },
            now + Duration::from_secs(2),
        );
        assert!(app.rows.is_empty() && !app.unlocked);
    }
    #[test]
    fn resize_during_save_conflict_keeps_draft_but_never_leaves_saving_stuck() {
        let mut app = app();
        let now = Instant::now();
        opened(&mut app, now);
        app.draft = Draft::new(envelope());
        app.saving = true;
        let token = app.serial;
        app.pending = Some(token);
        app.event(Event::Resize(20, 5), now);
        app.receive(OwnerEvent::Failed(token, Failure::Conflict), now);
        assert!(!app.saving && app.pending.is_none());
        assert!(app.draft.as_ref().unwrap().conflicted);
        assert!(!render(&mut app, 20, 5).contains("synthetic-live-secret"));
    }
    #[test]
    fn tiny_frames_hide_all_fields() {
        let mut app = app();
        let now = Instant::now();
        opened(&mut app, now);
        for width in [0, 1, 20, 63, 64] {
            for height in [0, 1, 5, 17, 18] {
                let screen = render(&mut app, width, height);
                assert!(!screen.contains("synthetic-live-secret"));
            }
        }
    }
}
