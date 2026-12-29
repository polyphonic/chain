//! OpenTUI sees only the metadata the owner reviewed. The caller keeps the
//! corresponding identities and revisions, and performs the chosen operation.
use crate::ui::display_safe;
pub mod dialog;
pub mod lifecycle;
mod scopes;
pub mod session;
use opentui::input::KeyEventKind;
use opentui::prelude::*;
use scopes::Scope;
use std::{
    cell::{Cell, RefCell},
    io,
    rc::Rc,
    time::{Duration, Instant, SystemTime},
};

pub(crate) fn terminal() -> io::Result<App> {
    let saved = crate::theme::Theme::load();
    let palette = saved.widgets();
    let mut options = AppOptions {
        copy_on_select: false,
        suspend_on_ctrl_z: false,
        ..Default::default()
    };
    options.host.terminal.clear_on_close = true;
    // Terminal.app prints parts of OpenTUI's capability queries as text.
    // lifecycle::run switches screens before those queries can reach the shell.
    if std::env::var("TERM_PROGRAM").as_deref() == Ok("Apple_Terminal") {
        options.host.terminal.alternate_screen = false;
    }
    let app = App::new(options.with_theme(palette).with_title("Chain"))
        .map_err(|_| io::Error::other("Cannot open terminal"))?;
    if matches!(
        saved.depth,
        crate::theme::Depth::None | crate::theme::Depth::Ansi16
    ) {
        // The theme also applies to the ink of cells the native layout leaves blank.
        app.root().filter(opentui::post::from_fn(|surface, _| {
            for y in 0..surface.height() {
                for x in 0..surface.width() {
                    surface.set_fg(x, y, Color::DEFAULT_FOREGROUND);
                    surface.set_bg(x, y, Color::DEFAULT_BACKGROUND);
                }
            }
        }));
    }
    #[cfg(unix)]
    lifecycle::bind_suspend(&app);
    Ok(app)
}

pub(crate) fn fits() -> bool {
    crossterm::terminal::size().is_ok_and(|(cols, lines)| cols >= 50 && lines >= 12)
}

// Keep the last row outside the scrolling window. The widget receives exactly
// one screenful so its mouse coordinates and the visible rows always agree.
fn rail_window(section: usize, count: usize, sections: usize) -> usize {
    let body = count.saturating_sub(1);
    let last = sections - 2;
    let index = |i| i + (0..=i).filter(|&n| rail_heading(n).is_some()).count();
    index(section.min(last))
        .saturating_sub(body / 2)
        .min((index(last) + 1).saturating_sub(body))
}
fn rail_rows(sections: &[String], height: u16, current: usize) -> Vec<String> {
    let count = usize::from(height.max(1));
    let offset = rail_window(current, count, sections.len());
    let mut rows = Vec::new();
    for (i, label) in sections[..sections.len() - 1].iter().enumerate() {
        if let Some(heading) = rail_heading(i) {
            rows.push(heading.into());
        }
        rows.push(if label.len() >= 15 {
            label.clone()
        } else {
            format!(" {label}")
        });
    }
    rows.drain(..offset);
    rows.resize(count - 1, String::new());
    rows.push(sections.last().unwrap().clone());
    rows
}
fn refresh_rail(rail: &Select, sections: &[String], height: u16, current: usize) {
    rail.options(rail_rows(sections, height, current));
    rail.select(rail_index(current, rail.option_count(), sections.len()));
}
fn rail_heading(i: usize) -> Option<&'static str> {
    use crate::browser::{Section, SECTIONS};
    match SECTIONS[i] {
        Section::Search => Some("Vault"),
        Section::Logins => Some("Categories"),
        Section::Folders => Some("Folders"),
        Section::Overview => Some("Review"),
        _ => None,
    }
}
fn rail_index(section: usize, count: usize, sections: usize) -> usize {
    if section + 1 == sections {
        count - 1
    } else {
        (section + (0..=section).filter(|&i| rail_heading(i).is_some()).count())
            .saturating_sub(rail_window(section, count, sections))
    }
}
pub(crate) fn rail_section(index: usize, current: usize, sections: usize, count: usize) -> usize {
    let trash = sections - 1;
    if index + 1 == count {
        return trash;
    }
    let index = index + rail_window(current, count, sections);
    let mut row = 0;
    for i in 0..trash {
        row += usize::from(rail_heading(i).is_some());
        if index == row {
            return i;
        }
        if index < row {
            return if current < i { i } else { i.saturating_sub(1) };
        }
        row += 1;
    }
    if current == trash {
        trash - 1
    } else {
        trash
    }
}
// Reviews and editors replace the interactive widgets. Keep the same
// window, hit positions and Trash styling while they are open.
pub(crate) fn review_rail(
    sections: &[String],
    current: usize,
    area: crate::surface::Rect,
    theme: crate::theme::Theme,
    focused: bool,
) -> crate::surface::TextRows {
    use crate::surface::{Line, TextRows};
    let body = area.inset();
    let rows = rail_rows(sections, body.height, current);
    let selected = rail_index(current, rows.len(), sections.len());
    let last = rows.len() - 1;
    let lines = rows
        .into_iter()
        .enumerate()
        .map(|(i, label)| {
            let active = i == selected;
            let prefix = if active { " ▶ " } else { "   " };
            let style = if i == last && !theme.basic() {
                if active {
                    theme.trash_selected()
                } else {
                    theme.panel().fg(theme.danger())
                }
            } else if active {
                theme.selected(focused)
            } else {
                theme.panel()
            };
            let width = usize::from(body.width.saturating_sub(3));
            Line::styled(format!("{prefix}{label:<width$}"), style)
        })
        .collect::<Vec<_>>();
    TextRows::new(lines).style(theme.panel())
}
#[cfg(test)]
#[test]
fn rail_preserves_selection_and_trash_on_every_library_height() {
    let sections = crate::browser::SECTIONS.map(|s| s.title().to_owned());
    let trash = sections.len() - 1;
    for height in 4..64 {
        for current in 0..sections.len() {
            let rows = rail_rows(&sections, height, current);
            assert_eq!(
                rows.last().unwrap(),
                if cfg!(windows) {
                    "Recycle Bin"
                } else {
                    "Trash"
                }
            );
            let selected = rail_index(current, rows.len(), sections.len());
            assert_eq!(rows[selected].trim(), sections[current]);
            assert_eq!(
                rail_section(selected, current, sections.len(), rows.len()),
                current
            );
            assert_eq!(
                rail_section(rows.len() - 1, current, sections.len(), rows.len()),
                trash
            );
        }
    }
}
fn style_rail(rail: &Select, theme: crate::theme::Theme) {
    let widget = rail.clone();
    rail.filter(opentui::post::from_fn(move |surface, _| {
        if surface.height() > 0 && !theme.basic() {
            let selected = widget.selected() + 1 == widget.option_count();
            let highlight = theme.trash_selected();
            let y = surface.height() - 1;
            for x in 0..surface.width() {
                if selected {
                    surface.set_fg(x, y, highlight.fg.unwrap());
                    surface.set_bg(x, y, highlight.bg.unwrap());
                } else {
                    surface.set_fg(x, y, theme.danger());
                }
            }
        }
    }));
}

pub(crate) fn heading(app: &App, title: &str) -> Text {
    Text::new(
        app,
        vec![
            " CHAIN ".fg(app.theme().accent).bold(),
            format!("  /  {}", display_safe(title)).bold(),
        ],
    )
}

pub fn categories(include_passkey: bool) -> Vec<chain_engine::policy::Category> {
    use chain_engine::policy::Category::*;
    let mut kinds = vec![
        Login,
        SecureNote,
        ApiKey,
        Secret,
        Totp,
        Wifi,
        RecoveryCode,
        Card,

        WalletRecovery,
        LoyaltyCard,
        DriversLicense,
        IdentityDocument,
        Passport,
        BankAccount,
        ServerConnection,
        DatabaseConnection,
        SoftwareLicense,
    ];
    if include_passkey {
        kinds.push(Passkey);
    }
    kinds
}

pub fn csv_format() -> io::Result<Option<&'static str>> {
    let formats = [
        ("Apple Passwords", "apple-csv"),
        ("Chrome", "chrome-csv"),
        ("Firefox", "firefox-csv"),
        ("Generic CSV", "generic-csv"),
    ];
    let rows = formats.map(|(name, id)| (name.into(), id.into()));
    Ok(menu("Import passwords", &rows, 0)?.map(|i| formats[i].1))
}

/// A mouse or Enter chooses the highlighted row. No action is pre-approved.
pub fn menu(
    title: &str,
    choices: &[(String, String)],
    initial: usize,
) -> io::Result<Option<usize>> {
    let app = terminal()?;
    let choice = Rc::new(Cell::new(None));
    let relock = Rc::new(Cell::new(false));
    let exit = Rc::new(Cell::new(false));
    let lifetime = Duration::from_secs(300);
    #[cfg(windows)]
    let lifetime = lifetime.min(crate::theme::idle_timeout());
    let deadline = Instant::now() + lifetime;
    let tick = Rc::new(Cell::new(SystemTime::now()));
    app.set_interval(Duration::from_millis(100), {
        let tick = tick.clone();
        let relock = relock.clone();
        move |cx| {
            if Instant::now() >= deadline
                || !tick
                    .replace(SystemTime::now())
                    .elapsed()
                    .is_ok_and(|d| d < Duration::from_secs(2))
            {
                relock.set(true);
                cx.quit();
            }
        }
    });
    app.on_terminal_focus({
        let relock = relock.clone();
        move |cx, focused| {
            if !focused {
                relock.set(true);
                cx.quit();
            }
        }
    });
    let choices: Vec<_> = choices
        .iter()
        .map(|(name, note)| (display_safe(name), display_safe(note)))
        .collect();
    let visible = Rc::new(RefCell::new((0..choices.len()).collect::<Vec<usize>>()));
    let list = Select::new(&app)
        .description_colors(app.theme().muted, app.theme().highlight_fg)
        .options(choices.clone())
        .select(initial)
        .wrap_selection(false)
        .grow(1.);
    let search = Input::new(&app)
        .height(1)
        .placeholder("/ Find an action")
        .max_length(128);
    search.on_change({
        let (list, visible) = (list.clone(), visible.clone());
        move |_, q| {
            let q = q.to_lowercase();
            let mut indexes = visible.borrow_mut();
            *indexes = (0..choices.len())
                .filter(|&i| choices[i].0.to_lowercase().contains(&q))
                .collect();
            list.options(indexes.iter().map(|&i| choices[i].clone()))
                .select(0);
        }
    });
    list.on_select({
        let choice = choice.clone();
        move |cx, index, _| {
            if fits()
                && Instant::now() < deadline
                && tick
                    .get()
                    .elapsed()
                    .is_ok_and(|d| d < Duration::from_secs(2))
            {
                choice.set(visible.borrow().get(index).copied());
                cx.quit();
            }
        }
    });
    let body = View::new(&app)
        .border(BorderStyle::Rounded)
        .title(" Choose ")
        .highlight_focus()
        .grow(1.)
        .child(&list);
    app.root()
        .add(&heading(&app, title))
        .add(&search)
        .add(&body)
        .add(&Text::new(
            &app,
            " ↑↓ Select   Enter Open   Esc Back   •   50 × 12 minimum",
        ));
    app.on_key_capture({
        let relock = relock.clone();
        let exit = exit.clone();
        let list = list.clone();
        move |cx, key| {
            if (!search.is_focused() && key.matches("/")) || key.matches("ctrl+f") {
                search.focus();
                cx.stop_propagation();
                cx.prevent_default();
                return;
            }
            if search.is_focused() && (key.matches("enter") || key.matches("down")) {
                list.focus();
                cx.stop_propagation();
                cx.prevent_default();
                return;
            }
            if key.matches("escape")
                || (!search.is_focused() && key.matches("left"))
                || (!search.is_focused() && key.matches("q"))
                || key.matches("ctrl+l")
                || key.matches("ctrl+z")
                || key.matches("ctrl+c")
            {
                relock.set(key.matches("ctrl+l"));
                exit.set(key.matches("ctrl+c"));
                cx.stop_propagation();
                cx.quit();
            }
        }
    });
    list.focus();
    lifecycle::run(app)?;
    if relock.get() {
        return Err(lifecycle::relock());
    }
    if exit.get() {
        return Err(lifecycle::exit());
    }
    Ok(choice.get())
}

/// Render two square modules per character cell, with a four-module quiet
/// zone. Never wrap a partial code or put the payload on the clipboard.
pub fn wifi_qr(payload: &str) -> io::Result<()> {
    let code = qrcode::QrCode::new(payload.as_bytes())
        .map_err(|_| io::Error::other("Network details exceed QR capacity"))?;
    let width = code.width() + 8;
    let height = width.div_ceil(2);
    let (cols, lines) = crossterm::terminal::size()?;
    if usize::from(cols) < width || usize::from(lines) < height + 2 {
        return Err(io::Error::other(format!(
            "Resize to at least {width} × {} to show the QR",
            height + 2
        )));
    }
    let dark = |x: usize, y: usize| {
        (4..width - 4).contains(&x)
            && (4..width - 4).contains(&y)
            && code[(x - 4, y - 4)] == qrcode::Color::Dark
    };
    let mut matrix = String::new();
    for y in (0..width).step_by(2) {
        if y > 0 {
            matrix.push('\n');
        }
        for x in 0..width {
            matrix.push(match (dark(x, y), dark(x, y + 1)) {
                (true, true) => '█',
                (true, false) => '▀',
                (false, true) => '▄',
                _ => ' ',
            });
        }
    }
    let app = terminal()?;
    app.root()
        .add(&Text::new(&app, "Wi-Fi QR · contains network password"))
        .add(
            &Text::new(&app, matrix)
                .width(width as u32)
                .height(height as u32)
                .fg(Color::BLACK)
                .bg(Color::WHITE)
                .selectable(false),
        )
        .add(&Text::new(&app, "Any key hides · 20 seconds"));
    app.on_resize(|cx, _, _| cx.quit());
    app.on_terminal_focus(|cx, focused| {
        if !focused {
            cx.quit();
        }
    });
    app.on_key_capture(|cx, _| {
        cx.stop_propagation();
        cx.quit();
    });
    app.on_mouse(|cx, _| cx.quit());
    app.set_timeout(Duration::from_secs(20), |cx| cx.quit());
    lifecycle::run(app)
}

pub(crate) fn overview(rows: impl Iterator<Item = (bool, bool, bool)>) -> String {
    let (mut total, mut favorites, mut keys, mut trash) = (0, 0, 0, 0);
    for (deleted, favorite, key) in rows {
        if deleted {
            trash += 1;
        } else {
            total += 1;
            favorites += usize::from(favorite);
            keys += usize::from(key);
        }
    }
    let bin = crate::browser::BIN;
    format!("Vault overview\n\nAll items   {total}\nFavorites   {favorites}\nKeys        {keys}\n{bin:<12}{trash}")
}

pub struct Row {
    pub key: bool,
    pub folder: Option<Rc<chain_vault::kdbx::GroupInfo>>,
    pub tags: Vec<String>,
    pub attachments: bool,
    pub recovery_file: bool,
    pub inline_code: bool,
    pub filter_label: &'static str,
    pub title: String,
    /// Approved search metadata only. Never render these strings in the list.
    pub search: zeroize::Zeroizing<Vec<String>>,
    pub kind: String,
    pub collection: Option<crate::browser::Section>,
    pub favorite: bool,
    pub deleted: bool,
    /// Metadata labels only. Never a field value, OTP seed or QR payload.
    pub details: String,
}

impl Row {
    fn filter_in(&self, section: usize) -> &'static str {
        if crate::browser::SECTIONS[section] == crate::browser::Section::Files {
            if self.recovery_file {
                "Text"
            } else if self.collection != Some(crate::browser::Section::Files) && self.attachments {
                "Attachments"
            } else {
                self.filter_label
            }
        } else if self.inline_code
            && crate::browser::SECTIONS[section] == crate::browser::Section::Otp
        {
            "Authenticator"
        } else {
            self.filter_label
        }
    }

    pub(crate) fn belongs_to(&self, section: crate::browser::Section) -> bool {
        use crate::browser::Section;
        if self.collection == Some(Section::Archive) {
            return section == Section::Archive;
        }
        if self.deleted || section == Section::Deleted {
            return self.deleted && section == Section::Deleted;
        }
        match section {
            Section::Search => true,
            Section::Favorites => self.favorite,
            Section::Keys => self.key,
            Section::Files if self.recovery_file || self.attachments => true,
            Section::Otp if self.inline_code => true,
            _ => self.collection == Some(section),
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Command {
    Item(usize),
    Folders,
    Review,
    New,
    Edit,
    Favorite,
    Tools,
    Manager,
    Settings,
    Activity,
    Agents,
    Lock,
    Quit,
}

#[derive(Clone, Copy)]
pub struct Choice {
    pub command: Command,
    pub row: Option<usize>,
}

struct Library {
    rows: Vec<Row>,
    visible: Vec<usize>,
    scopes: Vec<Scope>,
    scope: usize,
    last_selected: Option<usize>,
    section: usize,
    kind_filter: Option<String>,
    sections: Vec<String>,
    list: Select,
    info: Text,
    scroll: ScrollBox,
    items: View,
    menu: Select,
    find_action: Input,
    guide: Text,
    action_labels: Vec<(String, String)>,
    action_indexes: Vec<usize>,
    revealed_until: Option<Instant>,
}

impl Library {
    fn filter_actions(&mut self, query: &str) {
        let query = display_safe(query).to_lowercase();
        self.action_indexes = (0..self.action_labels.len())
            .filter(|&i| self.action_labels[i].0.to_lowercase().contains(&query))
            .collect();
        let back = ("Back".to_owned(), "Return to item details".to_owned());
        self.menu
            .options(
                std::iter::once(back).chain(
                    self.action_indexes
                        .iter()
                        .map(|&i| self.action_labels[i].clone()),
                ),
            )
            .select(0);
    }

    fn close_actions(&mut self) {
        if self.menu.is_visible() {
            self.menu.visible(false);
            self.find_action.visible(false);
            self.action_labels.clear();
            self.action_indexes.clear();
            self.scroll.visible(true);
            self.guide.set_text(BROWSE_GUIDE);
        }
    }

    fn filter(&mut self, query: &str) {
        self.close_actions();
        // Row indices are stable within this unlocked, immutable snapshot.
        if let Some(previous) = self.visible.get(self.list.selected()) {
            self.last_selected = Some(*previous);
        }
        let query = display_safe(query).to_lowercase();
        self.visible = self
            .rows
            .iter()
            .enumerate()
            .filter(|(_, row)| {
                row.belongs_to(crate::browser::SECTIONS[self.section])
                    && (!self.can_filter() || self.scopes[self.scope].matches(row))
                    && self
                        .kind_filter
                        .as_ref()
                        .is_none_or(|kind| kind == row.filter_in(self.section))
                    && (query.is_empty()
                        || chain_engine::record::search::matches_candidates(&row.search, &query)
                            .unwrap_or(false)
                        || row.kind.to_lowercase().contains(&query))
            })
            .map(|(i, _)| i)
            .collect();
        let selected = self
            .last_selected
            .and_then(|row| self.visible.iter().position(|&i| i == row))
            .unwrap_or(0);
        self.list
            .options(self.visible.iter().map(|i| {
                let row = &self.rows[*i];
                (
                    format!("{}{}", if row.favorite { "★ " } else { "" }, row.title),
                    row.kind.clone(),
                )
            }))
            .select(selected);
        let section = self
            .kind_filter
            .as_ref()
            .unwrap_or(&self.sections[self.section]);
        let scope = if self.scope != 0 && self.can_filter() {
            format!(" · {}", self.scopes[self.scope].label())
        } else {
            String::new()
        };
        self.items
            .title(format!(" {section} · {}{scope} ", self.visible.len()));
        self.inspect(selected);
    }

    fn can_filter(&self) -> bool {
        use crate::browser::{Section, SECTIONS};
        !matches!(
            SECTIONS[self.section],
            Section::Folders
                | Section::Overview
                | Section::Review
                | Section::Activity
                | Section::Agents
                | Section::Archive
                | Section::Deleted
        )
    }

    fn inspect(&mut self, index: usize) {
        self.revealed_until = None;
        self.close_actions();
        let info = self
            .visible
            .get(index)
            .map(|i| {
                let row = &self.rows[*i];
                format!("{}\n{}\n\n{}", row.title, row.kind, row.details)
            })
            .unwrap_or_else(|| {
                use crate::browser::{Section, SECTIONS};
                match SECTIONS[self.section] {
                    Section::Overview => {
                        return overview(self.rows.iter().filter(|r| r.collection != Some(Section::Archive))
                            .map(|r| (r.deleted, r.favorite, r.key)))
                    }
                    Section::Archive => return "Archived items stay here until you restore them.".into(),
                    Section::Activity => {
                        return "Press Enter to review recent access on this device.".into()
                    }
                    Section::Agents => return "Press Enter to review agent permissions.".into(),
                    _ => {}
                }
                if crate::browser::SECTIONS[self.section] == crate::browser::Section::Folders {
                    "F3 filters items by folder or tag. Press Enter to manage folders.".into()
                } else if crate::browser::SECTIONS[self.section] == crate::browser::Section::Review
                {
                    "Press Enter to check for weak or reused passwords locally.".into()
                } else if self.rows.is_empty() {
                    "Press n to add the first item.".into()
                } else {
                    "No matching items".into()
                }
            });
        self.info.set_text(info);
        self.scroll.scroll_to(0., 0.);
    }

    fn conceal(&mut self) {
        if self.revealed_until.is_some() {
            self.inspect(self.list.selected());
        }
    }
}

const BROWSE_GUIDE: &str =
    " ←→ Panes  ↑↓ Select  F3 Folder/tag  Enter Open  r Reveal  ] Type  Y Activity  A Agents";
const DETAIL_GUIDE: &str =
    " ← Items  ↑↓ Scroll  Enter Actions  r Reveal  Esc Back  Y Activity  A Agents";

pub fn library(
    title: &str,
    mut rows: Vec<Row>,
    actions_for: impl Fn(usize) -> Vec<(String, String)> + Clone + 'static,
    reveal: impl Fn(usize, bool) -> Option<chain_vault::access::OwnerField> + 'static,
) -> io::Result<Choice> {
    let app = terminal()?;
    for row in &mut rows {
        row.title = display_safe(&row.title);
        row.kind = display_safe(&row.kind);
    }
    let sections: Vec<String> = crate::browser::SECTIONS
        .iter()
        .map(|s| s.title().into())
        .collect();
    let rail = Select::new(&app)
        .options(sections.clone())
        .show_description(false)
        .wrap_selection(false)
        .grow(1.);
    let list = Select::new(&app)
        .wrap_selection(false)
        .show_scroll_indicator(true)
        .grow(1.);
    let info = Text::new(&app, "").selectable(false);
    let scroll = ScrollBox::new(&app).grow(1.).child(&info);
    let menu = Select::new(&app)
        .description_colors(app.theme().muted, app.theme().highlight_fg)
        .wrap_selection(false)
        .show_scroll_indicator(true)
        .grow(1.)
        .visible(false);
    let find_action = Input::new(&app)
        .placeholder("/ Find an action")
        .height(1)
        .max_length(128)
        .visible(false);
    let guide = Text::new(&app, BROWSE_GUIDE).height(1);
    let items = View::new(&app)
        .grow(1.)
        .basis(0)
        .border(BorderStyle::Rounded)
        .highlight_focus()
        .bg(app.theme().surface)
        .child(&list);
    let theme = crate::theme::Theme::load();
    style_rail(&rail, theme);
    for select in [&rail, &list] {
        let palette = app.theme();
        let update = move |select: &Select, focused| {
            let style = theme.selected(focused);
            let ink = style.fg.unwrap_or(palette.foreground);
            select
                .show_indicator(focused || !theme.basic())
                .selected_colors(ink, style.bg.unwrap_or(palette.surface))
                .description_colors(palette.muted, ink);
        };
        update(select, false);
        let widget = select.clone();
        select.on_focus(move |_, focused| update(&widget, focused));
    }
    let input = Input::new(&app)
        .placeholder("  /  Search items    Ctrl-F")
        .max_length(128)
        .height(1);
    let scopes = Scope::choices(&rows);
    let scope_list = Select::new(&app)
        .options(scopes.iter().map(Scope::option))
        .description_colors(app.theme().muted, app.theme().highlight_fg)
        .wrap_selection(false)
        .show_scroll_indicator(true)
        .grow(1.);
    let scope_panel = View::new(&app)
        .border(BorderStyle::Rounded)
        .title(" Filter by folder or tag ")
        .grow(1.)
        .child(&scope_list)
        .child(&Text::new(
            &app,
            " ↑↓ Select   Enter Apply   Esc Back   Ctrl-L Lock",
        ))
        .visible(false);
    let state = Rc::new(RefCell::new(Library {
        rows,
        visible: vec![],
        last_selected: None,
        scopes,
        scope: 0,
        section: 0,
        kind_filter: None,
        sections,
        list: list.clone(),
        info: info.clone(),
        scroll: scroll.clone(),
        items: items.clone(),
        menu: menu.clone(),
        find_action: find_action.clone(),
        guide: guide.clone(),
        action_labels: Vec::new(),
        action_indexes: Vec::new(),
        revealed_until: None,
    }));
    state.borrow_mut().filter("");
    rail.on_change({
        let (state, input, rail) = (state.clone(), input.clone(), rail.clone());
        move |_, index, _| {
            let mut model = state.borrow_mut();
            model.section = rail_section(
                index,
                model.section,
                model.sections.len(),
                rail.option_count(),
            );
            model.kind_filter = None;
            refresh_rail(
                &rail,
                &model.sections,
                rail.option_count() as u16,
                model.section,
            );
            model.filter(&input.value());
        }
    });
    input.on_change({
        let state = state.clone();
        move |_, value| state.borrow_mut().filter(value)
    });
    input.on_focus({
        let state = Rc::downgrade(&state);
        move |_, focused| {
            if let Some(state) = state.upgrade().filter(|_| focused) {
                state.borrow_mut().close_actions();
            }
        }
    });
    list.on_change({
        let state = Rc::downgrade(&state);
        move |_, index, _| {
            if let Some(state) = state.upgrade() {
                state.borrow_mut().inspect(index);
            }
        }
    });
    find_action.on_change({
        let state = Rc::downgrade(&state);
        move |_, query| {
            if let Some(state) = state.upgrade() {
                state.borrow_mut().filter_actions(query);
            }
        }
    });

    let filters = View::new(&app)
        .width(20)
        .border(BorderStyle::Rounded)
        .title(" Library ")
        .bg(app.theme().surface)
        .highlight_focus()
        .child(&rail);
    let detail = View::new(&app)
        .grow(1.)
        .basis(0)
        .border(BorderStyle::Rounded)
        .title(" Item details ")
        .highlight_focus()
        .bg(app.theme().surface)
        .padding_x(1)
        .child(&scroll)
        .child(&find_action)
        .child(&menu);
    let panes = View::new(&app)
        .row()
        .grow(1.)
        .child(&filters)
        .child(&items)
        .child(&detail);
    let actions = View::new(&app).row().height(1);
    let browser = View::new(&app)
        .grow(1.)
        .child(&input)
        .child(&panes)
        .child(&guide)
        .child(&actions);
    let page = View::new(&app)
        .grow(1.)
        .child(&heading(&app, title))
        .child(&browser)
        .child(&scope_panel);
    let small = Text::new(&app, "Resize to 50 × 12   ·   Ctrl-L Lock");
    app.root().add(&page).add(&small);
    let layout = {
        let filters = filters.clone();
        let actions = actions.clone();
        let (rail, items, detail) = (rail.clone(), items.clone(), detail.clone());
        let sections = state.borrow().sections.clone();
        let model = Rc::downgrade(&state);
        move |width, height: u16| {
            let Some(model) = model.upgrade() else { return };
            let current = model.borrow().section;
            let show_actions = width >= 76;
            refresh_rail(
                &rail,
                &sections,
                height.saturating_sub(if show_actions { 6 } else { 5 }),
                current,
            );
            let usable = width >= 50 && height >= 12;
            page.visible(usable);
            small.visible(!usable);
            let sidebar = width < 78 && rail.is_focused();
            filters
                .visible(width >= 78 || sidebar)
                .width(if sidebar { width } else { 20 });
            items.visible(!sidebar);
            detail.visible(!sidebar);
            actions.visible(show_actions);
        }
    };
    let (width, height) = app.size();
    layout(width, height);
    let close_scopes = {
        let (scope_panel, browser, list) = (scope_panel.clone(), browser.clone(), list.clone());
        move || {
            scope_panel.visible(false);
            browser.visible(true);
            list.focus();
        }
    };
    scope_list.on_select({
        let state = Rc::downgrade(&state);
        let (close, input, rail, panel) = (
            close_scopes.clone(),
            input.clone(),
            rail.clone(),
            scope_panel.clone(),
        );
        move |cx, index, _| {
            if !panel.is_shown() || !fits() || cx.app().is_quitting() {
                return;
            }
            let Some(state) = state.upgrade() else { return };
            {
                let mut model = state.borrow_mut();
                if index >= model.scopes.len() {
                    return;
                }
                model.scope = index;
                if !model.can_filter() {
                    model.section = 0;
                    model.kind_filter = None;
                    refresh_rail(&rail, &model.sections, rail.option_count() as u16, 0);
                }
                model.filter(&input.value());
            }
            close();
        }
    });
    rail.on_focus({
        let layout = layout.clone();
        move |cx, _| {
            let (w, h) = cx.app().size();
            layout(w, h);
        }
    });
    app.on_resize({
        let state = state.clone();
        let scroll = scroll.clone();
        let list = list.clone();
        let scope_list = scope_list.clone();
        move |cx, w, h| {
            state.borrow_mut().conceal();
            if state.borrow().menu.is_visible() {
                state.borrow_mut().close_actions();
                scroll.focus();
            }
            layout(w, h);
            if cx.app().focused().is_none() {
                if scope_list.is_shown() {
                    scope_list.focus();
                } else if list.is_shown() {
                    list.focus();
                }
            }
        }
    });

    let result = Rc::new(Cell::new(Choice {
        command: Command::Lock,
        row: None,
    }));
    let idle = crate::theme::idle_timeout();
    let last_input = Cell::new(Instant::now());
    let last_tick = Cell::new(SystemTime::now());
    let began = Instant::now();
    let active = Rc::new(RefCell::new(move |activity| {
        let now = Instant::now();
        let elapsed = last_tick.replace(SystemTime::now()).elapsed();
        let valid = elapsed.is_ok_and(|d| d < Duration::from_secs(2))
            && now.duration_since(last_input.get()) < idle
            && began.elapsed() < Duration::from_secs(3600);
        if activity && valid {
            last_input.set(now);
        }
        valid
    }));
    let choose = {
        let (state, result, active) = (Rc::downgrade(&state), result.clone(), active.clone());
        move |cx: &mut Cx, command| {
            if !(active.borrow_mut())(true) {
                cx.quit();
                return;
            }
            if (cx.app().is_quitting()
                || !fits()
                || crossterm::terminal::size().ok() != Some(cx.app().size()))
                && !matches!(command, Command::Lock | Command::Quit)
            {
                return;
            }
            let Some(state) = state.upgrade() else {
                return;
            };
            let model = state.borrow();
            let row = model.visible.get(model.list.selected()).copied();
            if matches!(
                command,
                Command::Item(_) | Command::Edit | Command::Favorite
            ) && row.is_none()
            {
                return;
            }
            result.set(Choice { command, row });
            cx.quit();
        }
    };
    let open_actions = {
        let state = Rc::downgrade(&state);
        move || {
            let Some(state) = state.upgrade() else { return };
            let mut model = state.borrow_mut();
            model.conceal();
            let Some(&row) = model.visible.get(model.list.selected()) else {
                return;
            };
            model.action_labels = actions_for(row)
                .into_iter()
                .map(|(name, note)| (display_safe(&name), display_safe(&note)))
                .collect();
            model.find_action.set_value("").visible(true);
            model.filter_actions("");
            model.scroll.visible(false);
            model.menu.visible(true).focus();
            model
                .guide
                .set_text(" ↑↓ Select   Enter Choose   / Find   Esc Back");
        }
    };
    menu.on_select({
        let state = Rc::downgrade(&state);
        let choose = choose.clone();
        move |cx, index, _| {
            let Some(state) = state.upgrade() else { return };
            if !state.borrow().menu.is_visible() {
                return;
            }
            if index == 0 {
                state.borrow_mut().close_actions();
                state.borrow().scroll.focus();
                return;
            }
            let action = state.borrow().action_indexes.get(index - 1).copied();
            if let Some(action) = action {
                choose(cx, Command::Item(action));
            }
        }
    });
    actions.child(&Text::new(&app, " Actions ").on_click({
        let open_actions = open_actions.clone();
        move |_, _| open_actions()
    }));
    for (label, command) in [
        ("N New", Command::New),
        ("E Edit", Command::Edit),
        ("* Fav", Command::Favorite),
        ("F2 Tools", Command::Tools),
        ("V Vaults", Command::Manager),
        (", Settings", Command::Settings),
        ("Ctrl-L Lock", Command::Lock),
    ] {
        let choose = choose.clone();
        actions.child(
            &Text::new(&app, format!(" {label} ")).on_click(move |cx, _| choose(cx, command)),
        );
    }
    list.on_select({
        let scroll = scroll.clone();
        let state = Rc::downgrade(&state);
        move |_, _, _| {
            if let Some(state) = state.upgrade() {
                state.borrow_mut().close_actions();
                scroll.focus();
            }
        }
    });
    scroll.on_focus({
        let menu = menu.clone();
        move |_, focused| {
            if !menu.is_visible() {
                guide.set_text(if focused { DETAIL_GUIDE } else { BROWSE_GUIDE });
            }
        }
    });
    app.on_terminal_focus(|cx, focused| {
        if !focused {
            cx.quit();
        }
    });
    app.set_interval(Duration::from_millis(100), {
        let active = active.clone();
        let state = Rc::downgrade(&state);
        move |cx| {
            if let Some(state) = state.upgrade() {
                let mut model = state.borrow_mut();
                if model
                    .revealed_until
                    .is_some_and(|end| Instant::now() >= end)
                {
                    model.conceal();
                }
            }
            if !(active.borrow_mut())(false) {
                cx.quit();
            }
        }
    });
    app.on_mouse({
        let active = active.clone();
        let state = Rc::downgrade(&state);
        move |cx, _| {
            if let Some(state) = state.upgrade() {
                state.borrow_mut().conceal();
            }
            if !(active.borrow_mut())(true) {
                cx.quit();
            }
        }
    });
    app.on_paste({
        let state = Rc::downgrade(&state);
        move |_, _| {
            if let Some(state) = state.upgrade() {
                state.borrow_mut().conceal();
            }
        }
    });
    list.focus();
    app.on_key_capture(move |cx, key| {
        if key.kind == KeyEventKind::Release {
            return;
        }
        // In compact mode the destination pane may be hidden. OpenTUI only
        // focuses a widget once all of its parents are visible.
        let focus_items = || {
            items.visible(true);
            list.focus();
        };
        let editing = input.is_focused() || find_action.is_focused();
        let was_visible = state.borrow().revealed_until.is_some();
        state.borrow_mut().conceal();
        if !(active.borrow_mut())(true)
            || key.matches("ctrl+l")
            || key.matches("ctrl+z")
            || (!editing && key.matches("l"))
        {
            cx.quit();
        } else if key.matches("ctrl+c") || (!editing && key.matches("q")) {
            choose(cx, Command::Quit);
        } else if scope_panel.is_visible() {
            if key.matches("escape") || key.matches("f3") {
                close_scopes();
            } else {
                return;
            }
        } else if menu.is_visible() {
            if key.matches("escape") || (!editing && key.matches("left")) {
                state.borrow_mut().close_actions();
                scroll.focus();
            } else if key.matches("ctrl+f") || (!editing && key.matches("/")) {
                find_action.focus();
            } else if editing && (key.matches("enter") || key.matches("down")) {
                menu.focus();
            } else {
                return;
            }
        } else if key.matches("f3") && fits() {
            scope_list.select(state.borrow().scope);
            scope_panel.visible(true);
            scope_list.focus();
            browser.visible(false);
        } else if !editing && !rail.is_focused() && key.matches("r") {
            if !was_visible
                && key.kind == KeyEventKind::Press
                && fits()
                && crossterm::terminal::size().ok() == Some(cx.app().size())
            {
                let mut model = state.borrow_mut();
                if let Some(&i) = model.visible.get(model.list.selected()) {
                    let codes =
                        crate::browser::SECTIONS[model.section] == crate::browser::Section::Otp;
                    if let Some(value) = reveal(i, codes) {
                        let now = SystemTime::now()
                            .duration_since(SystemTime::UNIX_EPOCH)
                            .unwrap_or_default()
                            .as_secs_f64();
                        let seconds = (value.expires_at.unwrap_or(now + 10.) - now).clamp(0., 10.);
                        if seconds > 0. {
                            model.info.set_text(format!(
                                "{}\n\n{}\n\nr Hide",
                                model.rows[i].title,
                                display_safe(&value.value)
                            ));
                            model.revealed_until =
                                Some(Instant::now() + Duration::from_secs_f64(seconds));
                        }
                    } else {
                        model
                            .guide
                            .set_text(" Choose an available field in Enter → Actions");
                    }
                }
            }
        } else if key.matches("ctrl+f") || (!editing && key.matches("/")) {
            input.focus();
        } else if key.matches("escape") && (scroll.is_focused() || rail.is_focused()) {
            focus_items();
        } else if key.matches("escape") {
            if input.value().is_empty() && !editing {
                state.borrow_mut().scope = 0;
            }
            input.set_value("");
            state.borrow_mut().filter("");
            list.focus();
        } else if editing && (key.matches("enter") || key.matches("down")) {
            list.focus();
        } else if !editing && key.matches("left") {
            if scroll.is_focused() {
                list.focus();
            } else {
                filters.visible(true);
                rail.focus();
            }
        } else if rail.is_focused() && key.matches("home") {
            let mut model = state.borrow_mut();
            model.section = 0;
            model.kind_filter = None;
            refresh_rail(&rail, &model.sections, rail.option_count() as u16, 0);
            model.filter(&input.value());
        } else if !editing && (key.matches("right") || key.matches("enter")) {
            if rail.is_focused() {
                let section = crate::browser::SECTIONS[state.borrow().section];
                match section {
                    crate::browser::Section::Folders => choose(cx, Command::Folders),
                    crate::browser::Section::Review => choose(cx, Command::Review),
                    crate::browser::Section::Activity => choose(cx, Command::Activity),
                    crate::browser::Section::Agents => choose(cx, Command::Agents),
                    crate::browser::Section::Overview => scroll.focus(),
                    _ => focus_items(),
                }
            } else if scroll.is_focused() {
                if key.matches("enter") {
                    open_actions();
                }
            } else if list.option_count() > 0 {
                scroll.focus();
            }
        } else if !editing
            && (key.matches("1")
                || key.matches("2")
                || key.matches("3")
                || key.matches("f")
                || key.matches("shift+t"))
        {
            let section = if key.matches("1") {
                0
            } else if key.matches("2") || key.matches("f") {
                1
            } else {
                crate::browser::SECTIONS.len() - 1
            };
            let mut model = state.borrow_mut();
            refresh_rail(&rail, &model.sections, rail.option_count() as u16, section);
            model.section = section;
            model.kind_filter = None;
            model.filter(&input.value());
            focus_items();
        } else if !editing && key.matches("]") {
            let mut model = state.borrow_mut();
            let previous = model.kind_filter.take();
            model.filter(&input.value());
            model.kind_filter = crate::browser::next_filter(
                model
                    .visible
                    .iter()
                    .map(|&i| model.rows[i].filter_in(model.section)),
                previous.as_deref(),
            );
            model.filter(&input.value());
        } else if !editing && key.matches("shift+j") {
            choose(cx, Command::Folders);
        } else if !editing && key.matches("h") {
            choose(cx, Command::Review);
        } else if !editing && (key.matches("shift+v") || key.matches("v")) {
            choose(cx, Command::Manager);
        } else if !editing && key.matches(",") {
            choose(cx, Command::Settings);
        } else if !editing && key.matches("shift+y") {
            choose(cx, Command::Activity);
        } else if !editing && key.matches("shift+a") {
            choose(cx, Command::Agents);
        } else if key.matches("f2") || key.matches("ctrl+p") {
            choose(cx, Command::Tools);
        } else if key.matches("ctrl+n") || (!editing && key.matches("n")) {
            choose(cx, Command::New);
        } else if key.matches("ctrl+e") || (!editing && key.matches("e")) {
            choose(cx, Command::Edit);
        } else if !editing && (key.matches("ctrl+d") || key.matches("*")) {
            choose(cx, Command::Favorite);
        } else {
            return;
        }
        cx.stop_propagation();
        cx.prevent_default();
    });
    lifecycle::run(app)?;
    Ok(result.get())
}
