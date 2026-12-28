//! One OpenTUI session for browsing, details and review. Only metadata enters
//! the retained input and lists. Protected fields stay in the owner's buffer.
use crate::{
    browser::Focus,
    surface::{Frame, Rect},
    theme::Theme,
};
use crossterm::event as term;
use opentui::prelude::{Stylize, Text};
use opentui::widget::Container;
use opentui::{
    prelude::{
        App, Color, Cx, Edge, Input, KeyCode, KeyEvent, Modifiers, MouseButton, MouseEventKind,
        Select, Widget,
    },
    widget::FrameBuffer,
};
use std::{
    cell::RefCell,
    io,
    rc::Rc,
    time::{Duration, Instant},
};

pub struct Navigation<'a> {
    pub rail: Rect,
    pub items: Rect,
    pub search: Rect,
    pub sections: Vec<String>,
    pub section: usize,
    pub rows: Vec<(String, String)>,
    pub selected: usize,
    pub focus: Focus,
    pub query: &'a str,
    pub searching: bool,
    pub theme: Theme,
    pub toolbar: Option<(u16, &'static [Shortcut])>,
}

/// Only ordinary shortcuts go in the clickable bar. Disclosure and save
/// confirmations are handled exclusively by the current review.
pub type Shortcut = (&'static str, term::KeyCode);

pub struct Menu {
    pub area: Rect,
    pub labels: Vec<String>,
    pub selected: usize,
    pub theme: Theme,
}

pub trait Model {
    fn check_deadlines(&mut self, now: Instant);
    /// Always check deadlines and poll the helper. Repaint only when necessary.
    fn update(&mut self, now: Instant) -> bool;
    fn unlocked(&self) -> bool;
    fn draw_session(&mut self, frame: &mut Frame);
    fn navigation(&self) -> Option<Navigation<'_>>;
    fn menu(&self) -> Option<Menu>;
    fn highlight(&mut self, index: usize);
    fn select_row(&mut self, pane: Focus, index: usize);
    fn search(&mut self, query: &str);
    fn handle(&mut self, event: term::Event) -> bool;
}

struct Workspace<M> {
    model: Rc<RefCell<M>>,
    surface: FrameBuffer,
    rail: Select,
    items: Select,
    menu: Select,
    input: Input,
    hit_areas: std::cell::Cell<[Rect; 2]>,
    actions: Vec<Text>,
    shortcuts: std::cell::Cell<&'static [Shortcut]>,
    quit: std::cell::Cell<bool>,
}

fn configure(list: &Select, area: Rect, theme: Theme, active: bool) {
    place(list, area);
    let palette = theme.widgets();
    let style = theme.selected(active);
    let ink = style.fg.unwrap_or(palette.foreground);
    // Basic terminals have no fill to distinguish active and inactive lists.
    list.show_indicator(active || !theme.basic())
        .colors(palette.foreground, palette.surface)
        .focused_colors(palette.foreground, palette.surface)
        .selected_colors(ink, style.bg.unwrap_or(palette.surface))
        .description_colors(palette.muted, ink);
}

fn place(widget: &impl Widget, rect: Rect) {
    widget
        .visible(rect.width > 0 && rect.height > 0)
        .absolute()
        .position(Edge::Left, rect.x)
        .position(Edge::Top, rect.y)
        .width(rect.width)
        .height(rect.height);
}

fn key_event(key: &KeyEvent) -> Option<term::Event> {
    use term::KeyCode as K;
    let code = match key.code {
        KeyCode::Char(c) => K::Char(c),
        KeyCode::Enter => K::Enter,
        KeyCode::Escape => K::Esc,
        KeyCode::Tab => K::Tab,
        KeyCode::BackTab => K::BackTab,
        KeyCode::Backspace => K::Backspace,
        KeyCode::Delete => K::Delete,
        KeyCode::Left => K::Left,
        KeyCode::Right => K::Right,
        KeyCode::Up => K::Up,
        KeyCode::Down => K::Down,
        KeyCode::PageUp => K::PageUp,
        KeyCode::PageDown => K::PageDown,
        KeyCode::Home => K::Home,
        KeyCode::End => K::End,
        KeyCode::F(n) => K::F(n),
        _ => return None,
    };
    let mut mods = term::KeyModifiers::NONE;
    for (from, to) in [
        (Modifiers::CTRL, term::KeyModifiers::CONTROL),
        (Modifiers::ALT, term::KeyModifiers::ALT),
        (Modifiers::SHIFT, term::KeyModifiers::SHIFT),
        (Modifiers::SUPER, term::KeyModifiers::SUPER),
    ] {
        if key.modifiers.contains(from) {
            mods |= to;
        }
    }
    Some(term::Event::Key(term::KeyEvent::new(code, mods)))
}

impl<M: Model + 'static> Workspace<M> {
    // Select and Input invoke their own callbacks, bypassing handle(). Check
    // expiry before those callbacks can count a late keystroke as activity.
    fn widget_ready(&self, cx: &mut Cx) -> bool {
        if cx.app().is_quitting() || term_size_changed(cx.app()) {
            return false;
        }
        let mut model = self.model.borrow_mut();
        model.check_deadlines(Instant::now());
        if !model.unlocked() {
            cx.quit();
            return false;
        }
        true
    }

    fn paint(&self, app: &App) {
        let mut model = self.model.borrow_mut();
        if !model.unlocked() {
            app.quit();
            return;
        }
        let (width, height) = app.size();
        self.surface.width(width).height(height).draw(|buf| {
            let size = (u32::from(width.max(1)), u32::from(height.max(1)));
            if buf.size() != size {
                buf.resize(size.0, size.1)?;
            }
            buf.clear(Color::DEFAULT_BACKGROUND)?;
            let mut frame = Frame::new(buf, width, height).with_widgets();
            model.draw_session(&mut frame);
            frame.finish()
        });
        self.hit_areas.set([Rect::default(); 2]);
        self.shortcuts.set(&[]);
        for label in &self.actions {
            label.visible(false);
        }
        let Some(nav) = model.navigation() else {
            self.rail.visible(false);
            self.items.visible(false);
            self.input.visible(false);
            if let Some(menu) = model.menu() {
                configure(&self.menu, menu.area, menu.theme, true);
                self.menu.options(menu.labels).select(menu.selected).focus();
                self.hit_areas.set([menu.area, Rect::default()]);
            } else {
                self.menu.visible(false);
                app.blur();
            }
            return;
        };
        self.menu.visible(false);
        self.hit_areas.set([nav.rail, nav.items]);
        let palette = nav.theme.widgets();
        if app.theme() != palette {
            app.set_theme(palette);
        }
        if let Some((y, shortcuts)) = nav.toolbar {
            let mut x = 0;
            self.shortcuts.set(shortcuts);
            for (button, (label, _)) in self.actions.iter().zip(shortcuts) {
                let len = label.len() as u16;
                if x + len > width {
                    break;
                }
                place(button, Rect::new(x, y, len, 1));
                let (key, title) = label.split_at(label.find(' ').unwrap_or(label.len()));
                button.set_text(vec![
                    key.to_owned().fg(palette.accent).bold(),
                    title.to_owned().fg(palette.foreground),
                ]);
                x += len + 3;
            }
        }
        for (list, area, pane) in [
            (&self.rail, nav.rail, Focus::Categories),
            (&self.items, nav.items, Focus::Items),
        ] {
            configure(list, area, nav.theme, !nav.searching && nav.focus == pane);
        }
        super::refresh_rail(&self.rail, &nav.sections, nav.rail.height, nav.section);
        self.items.options(nav.rows).select(nav.selected);
        place(&self.input, nav.search);
        self.input
            .colors(palette.foreground, palette.background)
            .focused_colors(palette.foreground, palette.surface)
            .cursor_color(palette.accent)
            .placeholder_color(palette.muted);
        if self.input.value() != nav.query {
            self.input.set_value(nav.query);
        }
        if nav.searching {
            self.input.focus();
        } else {
            match nav.focus {
                Focus::Categories => self.rail.focus(),
                Focus::Items => self.items.focus(),
                Focus::Details => app.blur(),
            }
        }
    }

    fn dispatch(&self, cx: &mut Cx, event: term::Event) {
        if self.model.borrow_mut().handle(event) {
            self.quit.set(true);
            cx.quit();
        } else {
            self.paint(cx.app());
        }
    }

    fn key(&self, cx: &mut Cx, key: &KeyEvent) {
        use opentui::input::KeyEventKind;
        // Never let an unseen confirmation accept a queued key on resize.
        if cx.app().is_quitting()
            || term_size_changed(cx.app())
            || key.kind == KeyEventKind::Release
        {
            cx.stop_propagation();
            return;
        }
        if self.input.is_focused()
            && !matches!(
                key.code,
                KeyCode::Enter | KeyCode::Escape | KeyCode::Down | KeyCode::Tab | KeyCode::F(_)
            )
            && !key.matches("ctrl+l")
            && !key.matches("ctrl+c")
        {
            return;
        }
        if self.rail.is_focused() && key.code == KeyCode::Home {
            cx.stop_propagation();
            cx.prevent_default();
            if self.widget_ready(cx) {
                self.model.borrow_mut().select_row(Focus::Categories, 0);
                self.paint(cx.app());
            }
            return;
        }
        if (self.items.is_focused() || self.rail.is_focused() || self.menu.is_focused())
            && matches!(
                key.code,
                KeyCode::Up
                    | KeyCode::Down
                    | KeyCode::PageDown
                    | KeyCode::PageUp
                    | KeyCode::Home
                    | KeyCode::End
                    | KeyCode::Char('j' | 'k')
            )
            && !key.modifiers.contains(Modifiers::CTRL)
            && !key.modifiers.contains(Modifiers::ALT)
        {
            return;
        }
        cx.stop_propagation();
        cx.prevent_default();
        if key.kind == KeyEventKind::Repeat
            && !matches!(
                key.code,
                KeyCode::Up | KeyCode::Down | KeyCode::Left | KeyCode::Right | KeyCode::Backspace
            )
        {
            return;
        }
        if let Some(event) = key_event(key) {
            self.dispatch(cx, event);
        }
    }
}

fn term_size_changed(app: &App) -> bool {
    crossterm::terminal::size().ok() != Some(app.size())
}

pub fn run<M: Model + 'static>(model: Rc<RefCell<M>>) -> io::Result<bool> {
    let app = super::terminal()?;
    let (w, h) = app.size();
    let ui = Rc::new(Workspace {
        model,
        surface: FrameBuffer::new(&app, w, h),
        rail: Select::new(&app)
            .show_description(false)
            .wrap_selection(false)
            .show_scroll_indicator(true),
        items: Select::new(&app)
            .show_description(true)
            .wrap_selection(false)
            .show_scroll_indicator(true),
        menu: Select::new(&app)
            .show_description(false)
            .wrap_selection(false)
            .show_scroll_indicator(true),
        input: Input::new(&app)
            .placeholder("Search items    Ctrl-F")
            .max_length(128),
        hit_areas: Default::default(),
        actions: (0..8)
            .map(|_| Text::new(&app, "").selectable(false))
            .collect(),
        shortcuts: std::cell::Cell::new(&[]),
        quit: std::cell::Cell::new(false),
    });
    super::style_rail(&ui.rail, crate::theme::Theme::load());
    app.root()
        .add(&ui.surface)
        .add(&ui.rail)
        .add(&ui.items)
        .add(&ui.input)
        .add(&ui.menu);
    for (index, label) in ui.actions.iter().enumerate() {
        app.root().add(label);
        let weak = Rc::downgrade(&ui);
        label.on_click(move |cx, _| {
            if let Some(ui) = weak.upgrade() {
                if cx.app().is_quitting() || term_size_changed(cx.app()) {
                    return;
                }
                if let Some(&(_, key)) = ui.shortcuts.get().get(index) {
                    let mods = if key == term::KeyCode::Char('l') {
                        term::KeyModifiers::CONTROL
                    } else {
                        term::KeyModifiers::NONE
                    };
                    ui.dispatch(cx, term::Event::Key(term::KeyEvent::new(key, mods)));
                }
            }
        });
    }
    ui.menu.on_change({
        let weak = Rc::downgrade(&ui);
        move |cx, index, _| {
            if let Some(ui) = weak.upgrade().filter(|ui| ui.widget_ready(cx)) {
                ui.model.borrow_mut().highlight(index);
                ui.paint(cx.app());
            }
        }
    });
    ui.menu.on_select({
        let weak = Rc::downgrade(&ui);
        move |cx, _, _| {
            if let Some(ui) = weak.upgrade() {
                if !term_size_changed(cx.app()) && !cx.app().is_quitting() {
                    ui.dispatch(cx, term::Event::Key(term::KeyCode::Enter.into()));
                }
            }
        }
    });
    for (list, pane) in [(&ui.rail, Focus::Categories), (&ui.items, Focus::Items)] {
        let weak = Rc::downgrade(&ui);
        list.on_change(move |cx, index, _| {
            if let Some(ui) = weak.upgrade().filter(|ui| ui.widget_ready(cx)) {
                let index = if pane == Focus::Categories {
                    let model = ui.model.borrow();
                    let Some(nav) = model.navigation() else {
                        return;
                    };
                    super::rail_section(
                        index,
                        nav.section,
                        nav.sections.len(),
                        ui.rail.option_count(),
                    )
                } else {
                    index
                };
                ui.model.borrow_mut().select_row(pane, index);
                ui.paint(cx.app());
            }
        });
        let weak = Rc::downgrade(&ui);
        list.on_select(move |cx, index, _| {
            if let Some(ui) = weak.upgrade().filter(|ui| ui.widget_ready(cx)) {
                let index = if pane == Focus::Categories {
                    ui.model.borrow().navigation().map_or(0, |nav| nav.section)
                } else {
                    index
                };
                ui.model.borrow_mut().select_row(pane, index);
                ui.dispatch(cx, term::Event::Key(term::KeyCode::Enter.into()));
            }
        });
    }
    ui.input.on_change({
        let weak = Rc::downgrade(&ui);
        move |cx, value| {
            if let Some(ui) = weak.upgrade().filter(|ui| ui.widget_ready(cx)) {
                ui.model.borrow_mut().search(value);
                ui.paint(cx.app());
            }
        }
    });
    app.on_key_capture({
        let ui = ui.clone();
        move |cx, key| ui.key(cx, key)
    });
    app.on_paste({
        let ui = ui.clone();
        move |cx, text| {
            if !term_size_changed(cx.app()) && !cx.app().is_quitting() {
                ui.dispatch(cx, term::Event::Paste(text.to_owned()));
            }
        }
    });
    app.on_mouse({
        let ui = ui.clone();
        move |cx, mouse| {
            if term_size_changed(cx.app()) || cx.app().is_quitting() {
                return;
            }
            let point = (mouse.x, mouse.y);
            let [rail, items] = ui.hit_areas.get();
            if rail.contains(point) || items.contains(point) {
                return;
            }
            let kind = match mouse.kind {
                MouseEventKind::Down(MouseButton::Left) => {
                    term::MouseEventKind::Down(term::MouseButton::Left)
                }
                MouseEventKind::ScrollDown => term::MouseEventKind::ScrollDown,
                MouseEventKind::ScrollUp => term::MouseEventKind::ScrollUp,
                _ => return,
            };
            ui.dispatch(
                cx,
                term::Event::Mouse(term::MouseEvent {
                    column: mouse.x,
                    row: mouse.y,
                    kind,
                    modifiers: term::KeyModifiers::NONE,
                }),
            );
        }
    });
    app.on_resize({
        let ui = ui.clone();
        move |cx, w, h| ui.dispatch(cx, term::Event::Resize(w, h))
    });
    app.on_terminal_focus({
        let ui = ui.clone();
        move |cx, focused| {
            if !focused {
                ui.dispatch(cx, term::Event::FocusLost);
            }
        }
    });
    app.set_interval(Duration::from_millis(50), {
        let ui = ui.clone();
        move |cx| {
            if ui.model.borrow_mut().update(Instant::now()) {
                ui.paint(cx.app());
            }
        }
    });
    ui.paint(&app);
    super::lifecycle::run(app)?;
    Ok(ui.quit.get())
}
