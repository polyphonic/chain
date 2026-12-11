//! Cell geometry for owner reviews. Painting and snapshots use OpenTUI's native buffer.
use opentui::native::{BoxSpec, Buffer};
use opentui::style::{BorderStyle, Color, Sides, Style};
use unicode_segmentation::UnicodeSegmentation;
use unicode_width::UnicodeWidthStr;

#[derive(Clone, Copy, Default, Debug, PartialEq, Eq)]
pub struct Rect {
    pub x: u16,
    pub y: u16,
    pub width: u16,
    pub height: u16,
}

impl Rect {
    pub fn new(x: u16, y: u16, width: u16, height: u16) -> Self {
        Self {
            x,
            y,
            width,
            height,
        }
    }
    pub fn bottom(self) -> u16 {
        self.y.saturating_add(self.height)
    }
    pub fn inset(self) -> Self {
        Self::new(
            self.x + 1,
            self.y + 1,
            self.width.saturating_sub(2),
            self.height.saturating_sub(2),
        )
    }
    pub fn contains(self, (x, y): (u16, u16)) -> bool {
        (self.x..self.x.saturating_add(self.width)).contains(&x)
            && (self.y..self.bottom()).contains(&y)
    }
    pub fn rows<const N: usize>(self, heights: [u16; N]) -> [Self; N] {
        let mut y = self.y;
        heights.map(|height| {
            let row = Self::new(
                self.x,
                y,
                self.width,
                height.min(self.bottom().saturating_sub(y)),
            );
            y += row.height;
            row
        })
    }
    pub fn columns<const N: usize>(self, widths: [u16; N]) -> [Self; N] {
        let mut x = self.x;
        widths.map(|width| {
            let col = Self::new(
                x,
                self.y,
                width.min(self.width.saturating_sub(x - self.x)),
                self.height,
            );
            x += col.width;
            col
        })
    }
}

#[derive(Default)]
pub struct Selection {
    index: Option<usize>,
    first: usize,
}
impl Selection {
    pub fn selected(&self) -> Option<usize> {
        self.index
    }
    pub fn select(&mut self, index: Option<usize>) {
        self.index = index;
    }
    pub fn offset(&self) -> usize {
        self.first
    }
}

pub struct Line {
    text: String,
    style: Style,
}
impl Line {
    pub fn styled(text: impl Into<String>, style: Style) -> Self {
        Self {
            text: text.into(),
            style,
        }
    }
}
impl<T: Into<String>> From<T> for Line {
    fn from(text: T) -> Self {
        Self::styled(text, Style::new())
    }
}
pub trait IntoLines {
    fn lines(self) -> Vec<Line>;
}
impl IntoLines for Vec<Line> {
    fn lines(self) -> Vec<Line> {
        self
    }
}
impl IntoLines for &str {
    fn lines(self) -> Vec<Line> {
        self.split('\n').map(Line::from).collect()
    }
}
impl IntoLines for String {
    fn lines(self) -> Vec<Line> {
        IntoLines::lines(self.as_str())
    }
}

pub struct Pane {
    sides: Sides,
    title: String,
    face: Style,
    edge: Style,
    label: Style,
}
impl Default for Pane {
    fn default() -> Self {
        Self {
            sides: Sides::NONE,
            title: String::new(),
            face: Style::new(),
            edge: Style::new(),
            label: Style::new(),
        }
    }
}
impl Pane {
    pub fn bordered() -> Self {
        Self::default().borders(Sides::ALL)
    }
    pub fn borders(mut self, sides: Sides) -> Self {
        self.sides = sides;
        self
    }
    pub fn style(mut self, style: Style) -> Self {
        self.face = style;
        self
    }
    pub fn title(mut self, title: impl Into<String>) -> Self {
        self.title = title.into();
        self
    }
    pub fn border_style(mut self, style: Style) -> Self {
        self.edge = style;
        self
    }
    pub fn title_style(mut self, style: Style) -> Self {
        self.label = style;
        self
    }
    fn body(&self, area: Rect) -> Rect {
        let edge = |side| u16::from(self.sides.contains(side));
        Rect::new(
            area.x + edge(Sides::LEFT),
            area.y + edge(Sides::TOP),
            area.width
                .saturating_sub(edge(Sides::LEFT) + edge(Sides::RIGHT)),
            area.height
                .saturating_sub(edge(Sides::TOP) + edge(Sides::BOTTOM)),
        )
    }
}

pub struct TextRows {
    lines: Vec<Line>,
    pane: Pane,
    style: Style,
    wrap: bool,
    offset: usize,
}
impl TextRows {
    pub fn new(text: impl IntoLines) -> Self {
        Self {
            lines: text.lines(),
            pane: Pane::default(),
            style: Style::new(),
            wrap: false,
            offset: 0,
        }
    }
    pub fn block(mut self, pane: Pane) -> Self {
        self.pane = pane;
        self
    }
    pub fn style(mut self, style: Style) -> Self {
        self.style = style;
        self
    }
    pub fn wrapped(mut self) -> Self {
        self.wrap = true;
        self
    }
    pub fn skip(mut self, rows: u16) -> Self {
        self.offset = rows.into();
        self
    }
}

pub struct Choices {
    items: Vec<TextRows>,
    pane: Pane,
    highlight: Style,
    marker: &'static str,
}
impl Choices {
    pub fn new(items: Vec<TextRows>) -> Self {
        Self {
            items,
            pane: Pane::default(),
            highlight: Style::new(),
            marker: "",
        }
    }
    pub fn block(mut self, pane: Pane) -> Self {
        self.pane = pane;
        self
    }
    pub fn highlight_style(mut self, style: Style) -> Self {
        self.highlight = style;
        self
    }
    pub fn highlight_symbol(mut self, marker: &'static str) -> Self {
        self.marker = marker;
        self
    }
    fn paint_selected(
        self,
        buffer: &Buffer,
        area: Rect,
        selection: &mut Selection,
    ) -> opentui::Result<()> {
        let body = self.pane.body(area);
        self.pane.paint(buffer, area)?;
        let mut y = body.y;
        if let Some(index) = selection.index.filter(|i| *i < self.items.len()) {
            selection.first = selection.first.min(index);
            let mut height: usize = self.items[selection.first..=index]
                .iter()
                .map(|i| i.lines.len())
                .sum();
            while height > body.height.into() && selection.first < index {
                height -= self.items[selection.first].lines.len();
                selection.first += 1;
            }
        }
        for (index, item) in self.items.into_iter().enumerate().skip(selection.first) {
            let selected = Some(index) == selection.index;
            for (n, line) in item.lines.into_iter().enumerate() {
                if y >= body.bottom() {
                    return Ok(());
                }
                let style = self.pane.face.patch(item.style).patch(line.style);
                let style = if selected {
                    style.patch(self.highlight)
                } else {
                    style
                };
                let row = Rect::new(body.x, y, body.width, 1);
                if let Some(bg) = style.bg {
                    fill(buffer, row, bg)?;
                }
                let prefix = if selection.index.is_none() {
                    String::new()
                } else if selected && n == 0 {
                    self.marker.to_owned()
                } else {
                    " ".repeat(self.marker.width())
                };
                write_row(buffer, row, &format!("{prefix}{}", line.text), style)?;
                y += 1;
            }
        }
        Ok(())
    }
}

fn fill(buffer: &Buffer, area: Rect, color: Color) -> opentui::Result<()> {
    buffer.fill(
        area.x.into(),
        area.y.into(),
        area.width.into(),
        area.height.into(),
        color,
    )
}
fn fits_prefix(text: &str, width: u16) -> usize {
    let mut cells = 0;
    for (offset, g) in text.grapheme_indices(true) {
        cells += g.width();
        if cells > usize::from(width) {
            return offset;
        }
    }
    text.len()
}
fn write_row(buffer: &Buffer, area: Rect, text: &str, style: Style) -> opentui::Result<()> {
    let end = fits_prefix(text, area.width);
    if end > 0 {
        buffer.text(area.x.into(), area.y.into(), &text[..end], style)?;
    }
    Ok(())
}

pub trait Paint {
    fn paint(&self, buffer: &Buffer, area: Rect) -> opentui::Result<()>;
}
impl Paint for Pane {
    fn paint(&self, buffer: &Buffer, area: Rect) -> opentui::Result<()> {
        if let Some(bg) = self.face.bg {
            fill(buffer, area, bg)?;
        }
        if self.sides != Sides::NONE && area.width > 0 && area.height > 0 {
            buffer.draw_box(
                area.x.into(),
                area.y.into(),
                area.width.into(),
                area.height.into(),
                &BoxSpec {
                    sides: self.sides,
                    style: BorderStyle::Rounded,
                    title: &self.title[..fits_prefix(&self.title, area.width.saturating_sub(4))],
                    title_color: self.label.fg,
                    border_color: self.edge.fg.unwrap_or(Color::DEFAULT_FOREGROUND),
                    ..Default::default()
                },
            )?;
        }
        Ok(())
    }
}
pub struct Erase;
impl Paint for Erase {
    fn paint(&self, buffer: &Buffer, area: Rect) -> opentui::Result<()> {
        fill(buffer, area, Color::DEFAULT_BACKGROUND)
    }
}

pub fn locked(
    frame: &mut Frame,
    backend: &str,
    status: &str,
    actions: &str,
    theme: crate::theme::Theme,
) {
    let area = frame.area();
    frame.paint(Pane::default().style(theme.canvas()), area);
    if area.width < 50 || area.height < 12 {
        frame.paint(
            TextRows::new("Chain\nResize to 50 × 12").style(theme.accent()),
            area,
        );
        return;
    }
    let rows = area.rows([2, area.height - 4, 2]);
    frame.paint(
        TextRows::new("◇ CHAIN  /  Locked").style(theme.accent()),
        rows[0],
    );
    frame.paint(
        TextRows::new(format!("Unlock vault\n\n{status}"))
            .wrapped()
            .style(theme.panel())
            .block(
                Pane::bordered()
                    .title(" Vault ")
                    .border_style(theme.accent()),
            ),
        rows[1],
    );
    frame.paint(
        TextRows::new(format!("{actions}\n{backend}")).style(theme.muted()),
        rows[2],
    );
}
impl Paint for TextRows {
    fn paint(&self, buffer: &Buffer, area: Rect) -> opentui::Result<()> {
        if let Some(bg) = self.style.bg {
            fill(buffer, area, bg)?;
        }
        self.pane.paint(buffer, area)?;
        let body = self.pane.body(area);
        if body.width == 0 {
            return Ok(());
        }
        let mut y = body.y;
        let mut skip = self.offset;
        for line in &self.lines {
            let mut rest = line.text.as_str();
            loop {
                if y >= body.bottom() {
                    return Ok(());
                }
                let end = fits_prefix(rest, body.width);
                if skip == 0 {
                    if end > 0 {
                        buffer.text(
                            body.x.into(),
                            y.into(),
                            &rest[..end],
                            self.pane.face.patch(self.style).patch(line.style),
                        )?;
                    }
                    y += 1;
                } else {
                    skip -= 1;
                }
                if !self.wrap || end == rest.len() || end == 0 {
                    break;
                }
                rest = &rest[end..];
            }
        }
        Ok(())
    }
}

pub struct Frame<'a> {
    pub widgets: bool,
    buffer: &'a Buffer,
    area: Rect,
    result: opentui::Result<()>,
}
impl<'a> Frame<'a> {
    pub fn new(buffer: &'a Buffer, width: u16, height: u16) -> Self {
        Self {
            widgets: false,
            buffer,
            area: Rect::new(0, 0, width, height),
            result: Ok(()),
        }
    }
    pub fn with_widgets(mut self) -> Self {
        self.widgets = true;
        self
    }
    pub fn finish(self) -> opentui::Result<()> {
        self.result
    }
    pub fn area(&self) -> Rect {
        self.area
    }
    pub fn paint(&mut self, element: impl Paint, area: Rect) {
        if self.result.is_ok() {
            self.result = element.paint(self.buffer, area);
        }
    }
    pub fn choices(&mut self, choices: Choices, area: Rect, selection: &mut Selection) {
        if self.result.is_ok() {
            self.result = choices.paint_selected(self.buffer, area, selection);
        }
    }
}
#[cfg(test)]
pub fn snapshot(width: u16, height: u16, draw: impl FnOnce(&mut Frame)) -> String {
    use opentui::native::{Context, ContextOptions, WidthMethod};
    let context = Context::new(ContextOptions::default()).unwrap();
    let buffer = Buffer::new(
        &context,
        width.max(1).into(),
        height.max(1).into(),
        WidthMethod::Unicode,
    )
    .unwrap();
    let mut frame = Frame::new(&buffer, width, height);
    draw(&mut frame);
    frame.finish().unwrap();
    buffer.capture().unwrap().text()
}

/// Wraps at the last space that fits, else between graphemes. Every grapheme
/// (including spaces) is kept, so reviewed text is never silently shortened.
pub fn wrap(text: &str, width: u16) -> Vec<String> {
    let mut lines = Vec::new();
    let mut line = String::new();
    let mut cells = 0;
    for g in text.graphemes(true) {
        let n = unicode_width::UnicodeWidthStr::width(g);
        if cells + n > usize::from(width) && !line.is_empty() {
            let split = (g != " ")
                .then(|| line.rfind(' ').map(|i| i + 1))
                .flatten()
                .filter(|i| *i < line.len());
            match split {
                Some(i) => {
                    let rest = line.split_off(i);
                    lines.push(line);
                    cells = unicode_width::UnicodeWidthStr::width(rest.as_str());
                    line = rest;
                }
                None => {
                    lines.push(line);
                    line = String::new();
                    cells = 0;
                }
            }
        }
        line.push_str(g);
        cells += n;
    }
    if !line.is_empty() {
        lines.push(line);
    }
    lines
}
