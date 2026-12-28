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
    Actions,
    Search,
    EditTitle,
}
pub struct App {
    focus: crate::browser::Focus,
    sections: Vec<String>,
    section: usize,
    sidebar_area: Rect,
    search_area: Rect,
    action: usize,
    scroll: u16,
    theme: crate::theme::Theme,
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
                title: "Example code".into(),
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
        let sections = crate::browser::SECTIONS
            .iter()
            .filter(|s| {
                !matches!(
                    s,
                    crate::browser::Section::Folders
                        | crate::browser::Section::Overview
                        | crate::browser::Section::Review
                        | crate::browser::Section::Activity
                        | crate::browser::Section::Agents
                )
            })
            .map(|s| s.title().to_owned())
            .collect();
        Self {
            focus: crate::browser::Focus::Items,
            sections,
            section: 0,
            sidebar_area: Rect::default(),
            search_area: Rect::default(),
            action: 0,
            scroll: 0,
            theme: crate::theme::Theme::load(),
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
        self.size.width >= 50 && self.size.height >= 12
    }
    fn hide(&mut self) {
        self.scroll = 0;
        self.revealed_until = None;
    }
    pub fn lock(&mut self) {
        self.section = 0;
        self.focus = crate::browser::Focus::Items;
        self.adding = false;
        self.locked = true;
        self.hide();
        self.mode = Mode::Browse;
        self.draft.clear();
        self.query.clear();
        self.visible.clear();
        self.filter();
    }
    fn filter(&mut self) {
        let previous = self.current();
        let query = self.query.to_lowercase();
        self.visible = self
            .entries
            .iter()
            .enumerate()
            .filter(|(i, entry)| match self.section {
                0 => true,
                1 => self.favorites.contains(i),
                n if n + 1 == self.sections.len() => false,
                n => crate::browser::SECTIONS[n] == crate::browser::collection(entry.category),
            })
            .filter(|(_, entry)| {
                crate::browser::score(&query, &entry.title).is_some()
                    || category_title(entry.category)
                        .to_lowercase()
                        .contains(&query)
            })
            .map(|(index, _)| index)
            .collect();
        self.selected = previous
            .and_then(|index| self.visible.iter().position(|i| *i == index))
            .unwrap_or(0);
    }

    pub fn unlocked(&self) -> bool {
        !self.locked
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
        use crate::browser::Focus;
        self.tick(now);
        if matches!(event, Event::FocusLost) {
            self.lock();
            return false;
        }
        if let Event::Resize(_, _) = event {
            self.hide();
            // Any resize invalidates pending disclosure, even after expanding again.
            if matches!(self.mode, Mode::Actions) {
                self.mode = Mode::Browse;
            }
            self.size = Rect::default(); // refuse actions until a fresh frame is visible
            return false;
        }
        if let Event::Key(mut key) = event {
            if key.kind != KeyEventKind::Press {
                return false;
            }
            if key.code == KeyCode::Char('c') && key.modifiers.contains(KeyModifiers::CONTROL) {
                return true;
            }
            if key.code == KeyCode::Esc {
                let clear = self.mode == Mode::Search
                    || (self.mode == Mode::Browse
                        && self.focus == Focus::Items
                        && self.revealed_until.is_none());
                self.adding = false;
                self.hide();
                self.mode = Mode::Browse;
                self.draft.clear();
                self.focus = Focus::Items;
                if clear && !self.query.is_empty() {
                    self.query.clear();
                    self.filter();
                }
                return false;
            }
            if key.modifiers.contains(KeyModifiers::CONTROL) && key.code == KeyCode::Char('l') {
                self.lock();
                return false;
            }
            if self.mode == Mode::Browse && key.modifiers.contains(KeyModifiers::CONTROL) {
                key.code = match key.code {
                    KeyCode::Char('f') => KeyCode::Char('/'),
                    KeyCode::Char('e' | 'n') => key.code,
                    KeyCode::Char('d') => KeyCode::Char('*'),
                    KeyCode::Char('p') => KeyCode::F(2),
                    _ => return false,
                };
                key.modifiers = KeyModifiers::NONE;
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
                    self.status = "Demo unlocked. Changes stay in memory.";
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
                Mode::Actions => match key.code {
                    KeyCode::Up => self.action = self.action.saturating_sub(1),
                    KeyCode::Down => self.action = (self.action + 1).min(DEMO_ACTIONS.len() - 1),
                    KeyCode::Enter => {
                        self.mode = Mode::Browse;
                        key.code = KeyCode::Char(DEMO_ACTIONS[self.action].0);
                        return self.event(Event::Key(key), now);
                    }
                    _ => {}
                },
                Mode::Search | Mode::EditTitle => match key.code {
                    KeyCode::Down if self.mode == Mode::Search => {
                        self.mode = Mode::Browse;
                        self.focus = Focus::Items;
                    }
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
                            let index = if self.adding {
                                Some(self.entries.len() - 1)
                            } else {
                                self.current()
                            };
                            self.filter();
                            if let Some(index) = index {
                                if !self.visible.contains(&index) {
                                    self.section = 0;
                                    self.query.clear();
                                    self.filter();
                                }
                                self.selected =
                                    self.visible.iter().position(|i| *i == index).unwrap_or(0);
                            }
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
                    KeyCode::F(3) => {
                        self.hide();
                        self.focus = Focus::Items;
                    }
                    KeyCode::Char(c @ ('1' | '2' | '3' | 'f' | 'T')) => {
                        self.hide();
                        self.section = match c {
                            '1' => 0,
                            '2' | 'f' => 1,
                            _ => self.sections.len() - 1,
                        };
                        self.filter();
                        self.focus = Focus::Items;
                    }
                    KeyCode::Char('*') => {
                        if let Some(index) = self.current() {
                            self.hide();
                            if !self.favorites.remove(&index) {
                                self.favorites.insert(index);
                            }
                            if self.section == 1 {
                                self.filter();
                            }
                        }
                    }
                    KeyCode::Char('n') => {
                        self.hide();
                        self.adding = true;
                        self.draft.clear();
                        self.mode = Mode::EditTitle;
                    }
                    KeyCode::F(2) | KeyCode::Char('?') => {
                        self.hide();
                        self.action = 0;
                        self.mode = Mode::Actions;
                    }
                    KeyCode::Enter if self.focus == Focus::Details => {
                        self.hide();
                        self.action = 0;
                        self.mode = Mode::Actions;
                    }
                    KeyCode::Right if self.focus == Focus::Details => {}
                    KeyCode::Left if self.focus == Focus::Categories => {}
                    KeyCode::Tab
                    | KeyCode::Right
                    | KeyCode::Enter
                    | KeyCode::Left
                    | KeyCode::BackTab => {
                        self.hide();
                        self.focus = self
                            .focus
                            .next(matches!(key.code, KeyCode::Left | KeyCode::BackTab));
                    }
                    KeyCode::Down | KeyCode::Char('j') if self.focus == Focus::Details => {
                        self.scroll = self.scroll.saturating_add(1);
                    }
                    KeyCode::Up | KeyCode::Char('k') if self.focus == Focus::Details => {
                        self.scroll = self.scroll.saturating_sub(1);
                    }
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
                        self.focus = Focus::Items;
                        self.query.clear();
                        self.filter();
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
                                self.revealed_until = Some(now + Duration::from_secs(10));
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
                && self.search_area.contains((mouse.column, mouse.row))
                && mouse.kind == MouseEventKind::Down(crossterm::event::MouseButton::Left)
            {
                self.hide();
                self.mode = Mode::Search;
                return false;
            }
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
            frame.paint(
                TextRows::new(if cfg!(windows) {
                    "Chain demo\nResize to 50 x 12\nq exit"
                } else {
                    "Chain demo\nResize to 50 x 12\nq quit"
                }),
                self.size,
            );
            return;
        }
        // The same three-pane direction, theme and footer as the owner view.
        let theme = self.theme;
        frame.paint(Pane::default().style(theme.canvas()), self.size);
        let rows = self.size.rows([2, self.size.height.saturating_sub(5), 3]);
        frame.paint(
            TextRows::new(vec![
                Line::styled(
                    "◇ CHAIN  /  Synthetic Demo Vault",
                    theme.accent().add(Attributes::BOLD),
                ),
                Line::styled("SYNTHETIC DEMO", theme.muted()),
            ])
            .style(theme.canvas()),
            rows[0],
        );
        let pane = |title: String, active: bool| {
            Pane::bordered()
                .title(title)
                .border_style(if active {
                    theme.accent()
                } else {
                    theme.muted()
                })
                .style(theme.panel())
                .title_style(if active {
                    theme.accent().add(Attributes::BOLD)
                } else {
                    theme.muted()
                })
        };
        if self.locked {
            frame.paint(
                TextRows::new(if cfg!(windows) {
                    "Demo locked\n\nEnter to unlock demo • q to exit\nNo password or Windows Hello required."
                } else {
                    "Demo locked\n\nEnter to unlock demo • q to quit\nThe demo needs no password or Touch ID."
                })
                    .style(theme.panel())
                    .block(pane(" LOCKED ".into(), true)),
                rows[1],
            );
            return;
        }
        self.search_area = Rect::new(18, 1, self.size.width - 18, 1);
        let wide = rows[1].width >= 78;
        let sidebar = self.focus == crate::browser::Focus::Categories;
        let columns = if !wide && sidebar {
            [rows[1], Rect::default(), Rect::default()]
        } else {
            let rail = if wide { 20 } else { 0 };
            let items = (u32::from(rows[1].width) * if wide { 36 } else { 40 } / 100) as u16;
            rows[1].columns([rail, items, rows[1].width - rail - items])
        };
        self.sidebar_area = columns[0];
        self.list_area = columns[1];
        if frame.widgets && matches!(self.mode, Mode::Browse | Mode::Search) {
            if wide || sidebar {
                frame.paint(
                    pane(
                        " Library ".into(),
                        self.focus == crate::browser::Focus::Categories,
                    ),
                    columns[0],
                );
            }
            frame.paint(
                pane(
                    format!(" {} · {} ", self.sections[self.section], self.visible.len()),
                    self.focus == crate::browser::Focus::Items && self.mode != Mode::Search,
                ),
                columns[1],
            );
        } else {
            if wide || sidebar {
                frame.paint(
                    crate::workspace::review_rail(
                        &self.sections,
                        self.section,
                        columns[0],
                        theme,
                        sidebar,
                    )
                    .block(pane(" Library ".into(), sidebar)),
                    columns[0],
                );
            }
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
                Choices::new(items).block(pane(
                    format!(" {} · {} ", self.sections[self.section], self.visible.len()),
                    self.focus == crate::browser::Focus::Items,
                )),
                columns[1],
                &mut Selection::default(),
            );
        }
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
            lines.push(Line::from("No matching items"));
        }
        self.scroll = self
            .scroll
            .min(lines.len().saturating_sub(columns[2].inset().height.into()) as u16);
        frame.paint(
            TextRows::new(lines)
                .wrapped()
                .skip(self.scroll)
                .style(theme.panel())
                .block(pane(
                    " Item details ".into(),
                    self.focus == crate::browser::Focus::Details,
                )),
            columns[2],
        );
        let footer = match self.mode {
            Mode::Search => vec![Line::from(
                "↓ Results   Enter Done   Esc Clear   Ctrl-L Lock",
            )],
            Mode::Actions => vec![Line::from(
                "↑↓ Select   Enter Choose   Esc Back   Ctrl-L Lock",
            )],
            Mode::EditTitle => vec![Line::from("Enter Save   Esc Cancel   Ctrl-L Lock")],
            Mode::Browse if self.focus == crate::browser::Focus::Details => vec![
                Line::styled(self.status, theme.accent()),
                Line::from("← Items   ↑↓ Scroll   Enter Actions   Esc Back"),
                Line::from("Ctrl-F Find   E Edit   * Favorite   Ctrl-L Lock"),
            ],
            _ => vec![
                Line::styled(self.status, theme.accent()),
                Line::from("← → Panes   ↑↓ Select   Enter Open   Esc Back"),
                Line::from(
                    if frame.widgets && self.size.width >= 66 && self.mode == Mode::Browse {
                        ""
                    } else if cfg!(windows) {
                        "F2 Actions   N New   E Edit   Ctrl-L Lock   Q Exit"
                    } else {
                        "F2 Actions   N New   E Edit   Ctrl-L Lock   Q Quit"
                    },
                ),
            ],
        };
        frame.paint(
            TextRows::new(footer).wrapped().style(theme.canvas()),
            rows[2],
        );
        if self.mode == Mode::Actions {
            let mut selected = Selection::default();
            selected.select(Some(self.action));
            frame.choices(
                Choices::new(
                    DEMO_ACTIONS
                        .iter()
                        .map(|(_, label)| TextRows::new(*label))
                        .collect(),
                )
                .block(pane(" Actions · Enter choose · Esc back ".into(), true))
                .highlight_symbol("› ")
                .highlight_style(theme.selected(true)),
                rows[1],
                &mut selected,
            );
        }
        if matches!(self.mode, Mode::EditTitle) {
            let width = self.size.width.min(58);
            let popup = Rect::new(
                self.size.x + (self.size.width - width) / 2,
                self.size.y + (self.size.height - 8) / 2,
                width,
                8,
            );
            let (title, text) = {
                (
                    " Edit demo title ",
                    format!(
                        "{}\n\nEnter save in memory • Esc cancel",
                        display_safe(&self.draft)
                    ),
                )
            };
            frame.paint(Erase, popup);
            frame.paint(
                TextRows::new(text)
                    .wrapped()
                    .style(theme.panel())
                    .block(pane(title.into(), true)),
                popup,
            );
        }
    }
}

const DEMO_ACTIONS: [(char, &str); 6] = [
    ('/', "Find an item"),
    ('n', "New item"),
    ('e', "Edit title"),
    ('*', "Toggle favorite"),
    ('r', "Reveal or hide fields"),
    ('l', "Lock"),
];
const ACTION_BAR: &[crate::workspace::session::Shortcut] = &[
    ("F2 Actions", KeyCode::F(2)),
    ("N New", KeyCode::Char('n')),
    ("E Edit", KeyCode::Char('e')),
    ("* Favorite", KeyCode::Char('*')),
    ("Ctrl-L Lock", KeyCode::Char('l')),
    (
        if cfg!(windows) { "Q Exit" } else { "Q Quit" },
        KeyCode::Char('q'),
    ),
];

impl crate::workspace::session::Model for App {
    fn check_deadlines(&mut self, now: Instant) {
        self.tick(now);
    }
    fn update(&mut self, now: Instant) -> bool {
        let timed = self.revealed_until.is_some();
        self.tick(now);
        timed
            || self.locked
            || self
                .current()
                .is_some_and(|i| self.entries[i].category == Category::Totp)
    }
    fn menu(&self) -> Option<crate::workspace::session::Menu> {
        if self.mode != Mode::Actions || !self.usable() {
            return None;
        }
        Some(crate::workspace::session::Menu {
            area: Rect::new(1, 3, self.size.width - 2, self.size.height - 7),
            labels: DEMO_ACTIONS
                .iter()
                .map(|(key, name)| format!("{key}  {name}"))
                .collect(),
            selected: self.action,
            theme: self.theme,
        })
    }
    fn highlight(&mut self, index: usize) {
        self.action = index;
        self.last_activity = Instant::now();
    }
    fn unlocked(&self) -> bool {
        !self.locked
    }
    fn draw_session(&mut self, frame: &mut Frame) {
        let seconds = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap_or_default()
            .as_secs();
        self.draw(frame, seconds);
    }
    fn navigation(&self) -> Option<crate::workspace::session::Navigation<'_>> {
        if !self.usable() || !matches!(self.mode, Mode::Browse | Mode::Search) {
            return None;
        }
        Some(crate::workspace::session::Navigation {
            rail: self.sidebar_area.inset(),
            items: self.list_area.inset(),
            search: self.search_area,
            sections: self.sections.clone(),
            section: self.section,
            rows: self
                .visible
                .iter()
                .map(|i| {
                    let entry = &self.entries[*i];
                    let star = if self.favorites.contains(i) {
                        "★ "
                    } else {
                        ""
                    };
                    (
                        format!("{star}{}", display_safe(&entry.title)),
                        category_title(entry.category).into(),
                    )
                })
                .collect(),
            selected: self.selected,
            focus: self.focus,
            query: &self.query,
            searching: self.mode == Mode::Search,
            theme: self.theme,
            toolbar: (self.size.width >= 66
                && self.mode == Mode::Browse
                && self.focus != crate::browser::Focus::Details)
                .then_some((self.size.height - 1, ACTION_BAR)),
        })
    }
    fn select_row(&mut self, pane: crate::browser::Focus, index: usize) {
        self.last_activity = Instant::now();
        self.hide();
        self.mode = Mode::Browse;
        self.focus = pane;
        if pane == crate::browser::Focus::Categories {
            self.section = index;
            self.filter();
        } else {
            self.selected = index;
        }
    }
    fn search(&mut self, query: &str) {
        self.last_activity = Instant::now();
        self.hide();
        self.mode = Mode::Search;
        self.query.clear();
        self.text(query);
    }
    fn handle(&mut self, event: Event) -> bool {
        self.event(event, Instant::now())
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
    fn resize_invalidates_reveal() {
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
        app.event(Event::Paste("y\nr".into()), now);
        assert!(app.revealed_until.is_none());
        key(&mut app, 'r', now);
        assert!(app.revealed_until.is_some());
        key(&mut app, 'r', now);
        assert!(app.revealed_until.is_none());
        key(&mut app, 'r', now);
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
    fn clearing_demo_search_keeps_the_match_until_lock() {
        let mut app = App::demo();
        let now = Instant::now();
        render(&mut app, 100, 30, 59);
        key(&mut app, '/', now);
        app.event(Event::Paste("旅行".into()), now);
        assert_eq!(app.current(), Some(2));
        app.event(
            Event::Key(KeyEvent::new(KeyCode::Esc, KeyModifiers::NONE)),
            now,
        );
        assert!(app.query.is_empty());
        assert_eq!(app.current(), Some(2));
        app.lock();
        assert_eq!(app.current(), Some(0));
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
