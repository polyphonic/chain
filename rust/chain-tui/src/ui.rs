use crate::surface::{Choices, Erase, Frame, Line, Pane, Rect, Selection, TextRows};
use chain_engine::policy::{default_field_type, Category};
use crossterm::event::{Event, KeyCode, KeyEventKind, KeyModifiers, MouseEventKind};
use opentui::style::Attributes;
use std::time::{Duration, Instant};
use unicode_segmentation::UnicodeSegmentation;

struct Entry {
    title: String,
    category: Category,
    fields: Vec<(&'static str, &'static str)>,
}
#[derive(Debug, PartialEq, Eq)]
enum Mode {
    Browse,
    Search,
    EditTitle,
    ConfirmReveal,
}
pub struct App {
    pub library_requested: bool,
    favorites: std::collections::HashSet<usize>,
    adding: bool,
    entries: Vec<Entry>,
    selected: usize,
    query: String,
    draft: String,
    mode: Mode,
    locked: bool,
    revealed_until: Option<Instant>,
    last_activity: Instant,
    size: Rect,
    list_area: Rect,
    visible: Vec<usize>,
    status: &'static str,
}
fn category_title(category: Category) -> &'static str {
    match category {
        Category::Password => "Logins",
        Category::ApiKey => "API keys",
        Category::SecureNote => "Notes",
        Category::CreditCard => "Cards",
        Category::WalletRecovery => "Wallets",
        Category::Totp => "OTP",
        Category::Wifi => "Wi-Fi",
        Category::RecoveryCode => "Recovery",
        Category::Passkey => "Passkeys",
        Category::EnvironmentKey => "Environment",
        Category::VaultPassword => "File vaults",
        Category::Deleted => "Deleted",
        other => crate::browser::category_title(other),
    }
}
pub(crate) fn display_safe(value: &str) -> String {
    value.chars().filter(|c| !c.is_control() && !matches!(*c, '\u{061c}' | '\u{200b}' | '\u{200e}' | '\u{200f}' | '\u{202a}'..='\u{202e}' | '\u{2060}'..='\u{206f}' | '\u{feff}')).collect()
}
fn append_text(target: &mut String, value: &str) {
    for grapheme in display_safe(value).graphemes(true) {
        if target.len() + grapheme.len() > 128 {
            break;
        }
        target.push_str(grapheme);
    }
}
fn backspace(target: &mut String) {
    if let Some((index, _)) = target.grapheme_indices(true).next_back() {
        target.truncate(index);
    }
}
impl App {
    pub fn demo() -> Self {
        let entries = vec![
            Entry {
                title: "Example login".into(),
                category: Category::Password,
                fields: vec![
                    ("username", "synthetic-user"),
                    ("password", "synthetic-test-only"),
                ],
            },
            Entry {
                title: "Example Wi-Fi".into(),
                category: Category::Wifi,
                fields: vec![("ssid", "Demo network"), ("password", "demo-wifi-only")],
            },
            Entry {
                title: "旅行メモ • Travel".into(),
                category: Category::SecureNote,
                fields: vec![("value", "A synthetic note. Nothing is saved.")],
            },
            Entry {
                title: "Example verification code".into(),
                category: Category::Totp,
                fields: vec![],
            },
            Entry {
                title: "Example wallet".into(),
                category: Category::WalletRecovery,
                fields: vec![
                    ("network", "Demo only"),
                    ("privateKey", "not-a-real-private-key"),
                ],
            },
        ];
        Self {
            library_requested: true,
            favorites: Default::default(),
            adding: false,
            entries,
            selected: 0,
            query: String::new(),
            draft: String::new(),
            mode: Mode::Browse,
            locked: false,
            revealed_until: None,
            last_activity: Instant::now(),
            size: Rect::default(),
            list_area: Rect::default(),
            visible: (0..5).collect(),
            status: "Demo changes disappear on exit.",
        }
    }
    fn usable(&self) -> bool {
        self.size.width >= 64 && self.size.height >= 18
    }
    fn hide(&mut self) {
        self.revealed_until = None;
    }
    pub fn lock(&mut self) {
        self.library_requested = false;
        self.adding = false;
        self.locked = true;
        self.hide();
        self.mode = Mode::Browse;
        self.draft.clear();
        self.query.clear();
        self.filter();
    }
    fn filter(&mut self) {
        let query = self.query.to_lowercase();
        self.visible = self
            .entries
            .iter()
            .enumerate()
            .filter(|(_, entry)| entry.title.to_lowercase().contains(&query))
            .map(|(index, _)| index)
            .collect();
        self.selected = 0;
    }

    pub fn library(&mut self, active: impl FnMut(bool) -> bool + 'static) -> std::io::Result<bool> {
        use crate::workspace::{self, Command, Row};
        self.library_requested = false;
        self.hide();
        let rows = self
            .entries
            .iter()
            .enumerate()
            .map(|(i, e)| Row {
                title: e.title.clone(),
                kind: category_title(e.category).into(),
                deleted: false,
                favorite: self.favorites.contains(&i),
                details: e
                    .fields
                    .iter()
                    .map(|(name, _)| format!("{name}   ••••"))
                    .collect::<Vec<_>>()
                    .join("\n"),
            })
            .collect();
        let choice = workspace::library("Synthetic Demo Vault", rows, active)?;
        self.query.clear();
        self.filter();
        self.selected = choice.row.unwrap_or_default();
        self.last_activity = Instant::now();
        match choice.command {
            Command::Quit => return Ok(true),
            Command::Lock => self.lock(),
            Command::Favorite => {
                if !self.favorites.remove(&self.selected) {
                    self.favorites.insert(self.selected);
                }
                self.library_requested = true;
            }
            Command::Open | Command::Tools => {
                self.status = "F3 Library · e Edit title · r Reveal synthetic fields"
            }
            Command::Edit | Command::New => {
                self.adding = choice.command == Command::New;
                self.draft = if self.adding {
                    String::new()
                } else {
                    self.entries[self.selected].title.clone()
                };
                self.mode = Mode::EditTitle;
            }
        }
        Ok(false)
    }
    fn current(&self) -> Option<usize> {
        self.visible.get(self.selected).copied()
    }
    pub fn tick(&mut self, now: Instant) {
        if self.revealed_until.is_some_and(|end| now >= end) {
            self.hide();
        }
        if now.duration_since(self.last_activity) >= Duration::from_secs(300) {
            self.lock();
        }
    }
    pub fn event(&mut self, event: Event, now: Instant) -> bool {
        self.tick(now);
        if let Event::Resize(_, _) = event {
            self.hide();
            // Any resize invalidates pending disclosure, even after expanding again.
            if self.mode == Mode::ConfirmReveal {
                self.mode = Mode::Browse;
            }
            self.size = Rect::default(); // refuse actions until a fresh frame is visible
            return false;
        }
        if let Event::Key(key) = event {
            if key.kind != KeyEventKind::Press {
                return false;
            }
            if key.code == KeyCode::Char('c') && key.modifiers.contains(KeyModifiers::CONTROL) {
                return true;
            }
            if key.code == KeyCode::Esc {
                self.adding = false;
                self.hide();
                self.mode = Mode::Browse;
                self.draft.clear();
                self.query.clear();
                self.filter();
                return false;
            }
            if self.mode == Mode::Browse && key.code == KeyCode::Char('q') {
                return true;
            }
            if !self.usable() {
                return false;
            }
            self.last_activity = now;
            if self.locked {
                if key.code == KeyCode::Enter {
                    self.locked = false;
                    self.status = "Demo unlocked. No system authentication or storage.";
                }
                return false;
            }
            if key
                .modifiers
                .intersects(KeyModifiers::CONTROL | KeyModifiers::ALT | KeyModifiers::SUPER)
            {
                return false;
            }
            match self.mode {
                Mode::ConfirmReveal => {
                    if key.code == KeyCode::Char('y') {
                        self.revealed_until = Some(now + Duration::from_secs(10));
                        self.mode = Mode::Browse;
                    } else if matches!(key.code, KeyCode::Char('n') | KeyCode::Enter) {
                        self.mode = Mode::Browse;
                    }
                }
                Mode::Search | Mode::EditTitle => match key.code {
                    KeyCode::Enter => {
                        if self.mode == Mode::EditTitle && !self.draft.trim().is_empty() {
                            if self.adding {
                                self.entries.push(Entry {
                                    title: self.draft.trim().into(),
                                    category: Category::SecureNote,
                                    fields: vec![],
                                });
                            } else if let Some(index) = self.current() {
                                self.entries[index].title = self.draft.trim().into();
                            }
                            self.filter();
                            self.status = "Demo title changed in memory only.";
                        }
                        self.adding = false;
                        self.mode = Mode::Browse;
                    }
                    KeyCode::Backspace => {
                        if self.mode == Mode::Search {
                            backspace(&mut self.query);
                            self.filter();
                        } else {
                            backspace(&mut self.draft);
                        }
                    }
                    KeyCode::Char(c) => self.text(&c.to_string()),
                    _ => {}
                },
                Mode::Browse => match key.code {
                    KeyCode::F(3) => self.library_requested = true,
                    KeyCode::Down | KeyCode::Char('j') => {
                        self.hide();
                        self.selected =
                            (self.selected + 1).min(self.visible.len().saturating_sub(1));
                    }
                    KeyCode::Up | KeyCode::Char('k') => {
                        self.hide();
                        self.selected = self.selected.saturating_sub(1);
                    }
                    KeyCode::Char('/') => {
                        self.hide();
                        self.mode = Mode::Search;
                    }
                    KeyCode::Char('e') => {
                        if let Some(index) = self.current() {
                            self.hide();
                            self.draft = self.entries[index].title.clone();
                            self.mode = Mode::EditTitle;
                        }
                    }
                    KeyCode::Char('r') => {
                        if self.current().is_some() {
                            if self.revealed_until.is_some() {
                                self.hide();
                            } else {
                                self.mode = Mode::ConfirmReveal;
                            }
                        }
                    }
                    KeyCode::Char('l') => self.lock(),
                    _ => {}
                },
            }
        } else if let Event::Paste(text) = event {
            if self.usable() && !self.locked {
                if matches!(self.mode, Mode::Search | Mode::EditTitle) {
                    self.last_activity = now;
                }
                self.text(&text);
            }
        } else if let Event::Mouse(mouse) = event {
            if self.usable()
                && !self.locked
                && self.mode == Mode::Browse
                && mouse.kind == MouseEventKind::Down(crossterm::event::MouseButton::Left)
                && self.list_area.inset().contains((mouse.column, mouse.row))
            {
                let row = usize::from(mouse.row.saturating_sub(self.list_area.y + 1));
                if row < self.visible.len() {
                    self.hide();
                    self.last_activity = now;
                    self.selected = row;
                }
            }
        }
        false
    }
    fn text(&mut self, text: &str) {
        match self.mode {
            Mode::Search => {
                append_text(&mut self.query, text);
                self.filter();
            }
            Mode::EditTitle => append_text(&mut self.draft, text),
            _ => {} // Pasted commands cannot approve a disclosure or unlock.
        }
    }
    pub fn draw(&mut self, frame: &mut Frame, seconds: u64) {
        self.size = frame.area();
        if !self.usable() {
            self.hide();
            if self.mode == Mode::ConfirmReveal {
                self.mode = Mode::Browse;
            }
            frame.paint(
                TextRows::new("Chain demo\nResize to 64 x 18\nq quit"),
                self.size,
            );
            return;
        }
        // The same three-pane direction, theme and footer as the owner view.
        let theme = crate::theme::Theme::load();
        frame.paint(Pane::default().style(theme.canvas()), self.size);
        let rows = self.size.rows([2, self.size.height.saturating_sub(5), 3]);
        frame.paint(
            TextRows::new(vec![
                Line::styled(
                    "◇ CHAIN  /  Synthetic Demo Vault",
                    theme.accent().add(Attributes::BOLD),
                ),
                Line::styled(
                    "SYNTHETIC DEMO — no vault access · edits stay in memory",
                    theme.muted(),
                ),
            ])
            .style(theme.canvas()),
            rows[0],
        );
        let pane = |title: String, active: bool| {
            Pane::bordered()
                .title(title)
                .border_style(theme.accent())
                .style(theme.panel())
                .title_style(if active {
                    theme.accent().add(Attributes::BOLD)
                } else {
                    theme.muted()
                })
        };
        if self.locked {
            frame.paint(
                TextRows::new("Demo locked\n\nEnter to unlock demo • q to quit\nReal Touch ID / password authentication is not connected here.")
                    .style(theme.panel())
                    .block(pane(" LOCKED ".into(), true)),
                rows[1],
            );
            return;
        }
        let wide = rows[1].width >= 78;
        let rail = if wide { 20 } else { 0 };
        let items = (u32::from(rows[1].width) * if wide { 36 } else { 40 } / 100) as u16;
        let columns = rows[1].columns([rail, items, rows[1].width - rail - items]);
        if wide {
            let mut categories: Vec<(Category, usize)> = Vec::new();
            for entry in &self.entries {
                match categories.iter_mut().find(|(c, _)| *c == entry.category) {
                    Some((_, n)) => *n += 1,
                    None => categories.push((entry.category, 1)),
                }
            }
            let mut lines = vec![Line::styled(
                format!("› All  {}", self.entries.len()),
                theme.selected(false),
            )];
            for (category, count) in categories {
                lines.push(Line::from(format!(
                    "  {}  {count}",
                    category_title(category)
                )));
            }
            frame.paint(
                TextRows::new(lines)
                    .style(theme.panel())
                    .block(pane(" CATEGORIES ".into(), false)),
                columns[0],
            );
        }
        self.list_area = columns[1];
        let items: Vec<_> = self
            .visible
            .iter()
            .enumerate()
            .map(|(position, index)| {
                TextRows::new(format!(
                    "{}{}",
                    if position == self.selected {
                        "› "
                    } else {
                        "  "
                    },
                    display_safe(&self.entries[*index].title)
                ))
                .style(if position == self.selected {
                    theme.selected(true)
                } else {
                    theme.panel()
                })
            })
            .collect();
        frame.choices(
            Choices::new(items).block(pane(format!(" ITEMS ({}) ", self.visible.len()), true)),
            columns[1],
            &mut Selection::default(),
        );
        let mut lines = Vec::new();
        if let Some(index) = self.current() {
            let entry = &self.entries[index];
            lines.push(Line::styled(
                display_safe(&entry.title),
                theme.accent().add(Attributes::BOLD),
            ));
            lines.push(Line::styled(category_title(entry.category), theme.muted()));
            lines.push(Line::from(""));
            for (name, value) in &entry.fields {
                let concealed = default_field_type(entry.category, name).concealed();
                lines.push(Line::styled(name.to_string(), theme.accent()));
                lines.push(Line::from(if concealed && self.revealed_until.is_none() {
                    "••••••••".into()
                } else {
                    display_safe(value)
                }));
                lines.push(Line::from(""));
            }
            if entry.category == Category::Totp {
                // Public RFC seed only. Real seeds will arrive through the custody interface.
                let code = if self.revealed_until.is_some() {
                    chain_engine::totp(b"12345678901234567890", seconds as f64, 30, 6, 1)
                        .map(|code| format!("{code:06}"))
                        .unwrap_or_else(|_| "Unavailable".into())
                } else {
                    "••••••".into()
                };
                lines.push(Line::styled("Code", theme.accent()));
                lines.push(Line::from(code));
                lines.push(Line::styled(
                    format!("Refreshes in {}s", 30 - seconds % 30),
                    theme.muted(),
                ));
            }
            if self.revealed_until.is_some() {
                lines.push(Line::styled(
                    "Visible briefly • r or Esc to hide",
                    theme.accent(),
                ));
            } else {
                lines.push(Line::styled("Fields hidden · r reveals", theme.muted()));
            }
        } else {
            lines.push(Line::from("No matching demo entries"));
        }
        frame.paint(
            TextRows::new(lines)
                .wrapped()
                .style(theme.panel())
                .block(pane(" DETAILS ".into(), false)),
            columns[2],
        );
        let footer = match self.mode {
            Mode::Search => vec![
                Line::styled(
                    format!("Search: {}", display_safe(&self.query)),
                    theme.accent(),
                ),
                Line::from("Enter finish • Esc clear"),
            ],
            _ => vec![
                Line::styled(self.status, theme.accent()),
                Line::from("↑↓ / jk select • / search • r reveal • e title • l lock • q quit"),
            ],
        };
        frame.paint(
            TextRows::new(footer).wrapped().style(theme.canvas()),
            rows[2],
        );
        if matches!(self.mode, Mode::ConfirmReveal | Mode::EditTitle) {
            let popup = Rect::new(
                self.size.x + (self.size.width - 58) / 2,
                self.size.y + (self.size.height - 8) / 2,
                58,
                8,
            );
            let (title, text) = if self.mode == Mode::ConfirmReveal {
                (" Reveal demo entry ", "Show the selected entry's hidden fields for 10 seconds?\n\ny reveal • n / Enter / Esc cancel\nResizing cancels this confirmation.".into())
            } else {
                (
                    " Edit demo title ",
                    format!(
                        "{}\n\nEnter save in memory • Esc cancel",
                        display_safe(&self.draft)
                    ),
                )
            };
            let theme = crate::theme::Theme::load();
            frame.paint(Erase, popup);
            frame.paint(
                TextRows::new(text)
                    .wrapped()
                    .style(theme.panel())
                    .block(Pane::bordered().title(title).border_style(theme.accent())),
                popup,
            );
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crossterm::event::KeyEvent;
    fn render(app: &mut App, width: u16, height: u16, seconds: u64) -> String {
        crate::surface::snapshot(width, height, |frame| app.draw(frame, seconds))
    }
    fn key(app: &mut App, c: char, now: Instant) {
        app.event(
            Event::Key(KeyEvent::new(KeyCode::Char(c), KeyModifiers::NONE)),
            now,
        );
    }
    #[test]
    fn disclosure_expires_and_lock_hides_everything() {
        let mut app = App::demo();
        let now = Instant::now();
        assert!(!render(&mut app, 100, 30, 59).contains("synthetic-test-only"));
        key(&mut app, 'r', now);
        key(&mut app, 'y', now);
        assert!(render(&mut app, 100, 30, 59).contains("synthetic-test-only"));
        app.tick(now + Duration::from_secs(10));
        assert!(!render(&mut app, 100, 30, 59).contains("synthetic-test-only"));
        key(&mut app, 'r', now);
        key(&mut app, 'y', now);
        key(&mut app, 'l', now);
        let screen = render(&mut app, 100, 30, 59);
        assert!(!screen.contains("synthetic-user"));
        assert!(screen.contains("Demo locked"));
    }
    #[test]
    fn resize_invalidates_confirmation_and_reveal() {
        let mut app = App::demo();
        let now = Instant::now();
        render(&mut app, 100, 30, 59);
        key(&mut app, 'r', now);
        app.event(Event::Resize(20, 5), now);
        key(&mut app, 'y', now);
        assert!(!render(&mut app, 20, 5, 59).contains("synthetic-test-only"));
        render(&mut app, 100, 30, 59);
        key(&mut app, 'y', now);
        assert!(app.revealed_until.is_none());
        key(&mut app, 'r', now);
        key(&mut app, 'y', now);
        render(&mut app, 1, 1, 59);
        assert!(app.revealed_until.is_none());
    }
    #[test]
    fn paste_cannot_approve_and_navigation_hides() {
        let mut app = App::demo();
        let now = Instant::now();
        render(&mut app, 100, 30, 59);
        key(&mut app, 'r', now);
        app.event(Event::Paste("y\nr".into()), now);
        assert!(app.revealed_until.is_none());
        key(&mut app, 'y', now);
        key(&mut app, 'j', now);
        assert!(app.revealed_until.is_none());
    }
    #[test]
    fn unicode_edits_are_bounded_and_remove_whole_graphemes() {
        let mut family = String::new();
        append_text(&mut family, "👩‍👩‍👧‍👦");
        assert_eq!(family, "👩‍👩‍👧‍👦");
        backspace(&mut family);
        assert!(family.is_empty());
        let mut value = String::new();
        append_text(&mut value, "旅行e\u{301}🔑");
        backspace(&mut value);
        backspace(&mut value);
        assert_eq!(value, "旅行");
        append_text(&mut value, &"🔑".repeat(100));
        assert!(value.len() <= 128);
        assert_eq!(display_safe("a\x1b[31m\n\u{202e}b"), "a[31mb");
    }
    #[test]
    fn countdown_wraps_without_disclosing_seed_or_code() {
        let mut app = App::demo();
        app.selected = 3;
        let before = render(&mut app, 100, 30, 59);
        assert!(before.contains("Refreshes in 1s"));
        assert!(!before.contains("287082"));
        assert!(render(&mut app, 100, 30, 60).contains("Refreshes in 30s"));
        let now = Instant::now();
        key(&mut app, 'r', now);
        key(&mut app, 'y', now);
        assert!(render(&mut app, 100, 30, 59).contains("287082"));
    }
    #[test]
    fn mouse_selects_rows_but_not_borders_and_idle_locks() {
        use crossterm::event::{MouseButton, MouseEvent};
        let mut app = App::demo();
        let now = Instant::now();
        render(&mut app, 100, 30, 59);
        let click = |column, row| {
            Event::Mouse(MouseEvent {
                kind: MouseEventKind::Down(MouseButton::Left),
                column,
                row,
                modifiers: KeyModifiers::NONE,
            })
        };
        app.event(click(app.list_area.x + 1, app.list_area.y + 2), now);
        assert_eq!(app.selected, 1);
        app.event(click(app.list_area.x, app.list_area.y + 1), now);
        assert_eq!(app.selected, 1);
        app.tick(now + Duration::from_secs(300));
        assert!(app.locked);
        assert!(!render(&mut app, 100, 30, 59).contains("Demo network"));
    }
    #[test]
    fn all_small_dimensions_render_without_panicking() {
        let mut app = App::demo();
        for width in [0, 1, 20, 63, 64, 100] {
            for height in [0, 1, 5, 17, 18, 30] {
                render(&mut app, width, height, 59);
            }
        }
    }
    #[test]
    fn search_and_title_edit_do_not_persist_or_run_commands() {
        let mut app = App::demo();
        let now = Instant::now();
        render(&mut app, 100, 30, 59);
        key(&mut app, '/', now);
        app.event(Event::Paste("旅行".into()), now);
        assert_eq!(app.current(), Some(2));
        app.event(
            Event::Key(KeyEvent::new(KeyCode::Enter, KeyModifiers::NONE)),
            now,
        );
        key(&mut app, 'e', now);
        app.draft.clear();
        app.event(Event::Paste("新しいタイトル".into()), now);
        app.event(
            Event::Key(KeyEvent::new(KeyCode::Enter, KeyModifiers::NONE)),
            now,
        );
        assert_eq!(app.entries[2].title, "新しいタイトル");
        assert_ne!(App::demo().entries[2].title, app.entries[2].title);
    }
}
