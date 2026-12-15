//! Terminal presentation; custody and owner-session state stay in the parent.
use super::*;
use opentui::style::Attributes;

impl App {
    fn review_lines(&self) -> Vec<String> {
        let width = usize::from(self.size.width.saturating_sub(8).min(62));
        let label = self
            .selected()
            .map(|r| display_safe(&r.label))
            .unwrap_or_default();
        let mut lines = Vec::new();
        let mut line = String::new();
        let mut cells = 0;
        for g in label.graphemes(true) {
            let n = unicode_width::UnicodeWidthStr::width(g);
            if cells + n > width && !line.is_empty() {
                lines.push(line);
                line = String::new();
                cells = 0;
            }
            line.push_str(g);
            cells += n;
        }
        if !line.is_empty() {
            lines.push(line);
        }
        lines
    }
    pub(super) fn review_fits(&self) -> bool {
        self.usable()
            && self.review_lines().len() + 7 <= usize::from(self.size.height.saturating_sub(2))
    }
    pub fn draw(&mut self, frame: &mut Frame) {
        self.size = frame.area();
        self.field_hits.clear();
        self.code_hits.clear();
        let theme = self.theme;
        if !self.unlocked && self.prompt.is_none() && self.usable() {
            crate::surface::locked(
                frame,
                "Apple Keychain vault",
                self.status,
                "Enter Unlock  P Mac Password  Esc Cancel  Q Quit",
                theme,
            );
            return;
        }
        frame.paint(Pane::default().style(theme.canvas()), self.size);
        if !self.usable() {
            self.hide();
            frame.paint(
                TextRows::new("Chain\nResize to 50 x 12\nCtrl-L lock • Ctrl-C quit")
                    .style(theme.accent()),
                self.size,
            );
            return;
        }
        let compact = self.size.width < 78 || self.size.height < 18;
        let header = if compact { 1 } else { 2 };
        let footer = if compact { 2 } else { 3 };
        let rows = self.size.rows([
            header,
            header,
            self.size.height - 2 * header - footer,
            footer,
        ]);
        let vault = if self.unlocked {
            display_safe(&self.name)
        } else {
            "Locked".into()
        };
        frame.paint(
            TextRows::new(format!("◇ CHAIN  /  {vault}")).style(theme.accent()),
            rows[0],
        );
        let sub = format!(
            "  /  {}",
            if frame.widgets && self.browsing() {
                String::new()
            } else if self.query.is_empty() {
                "Search items    Ctrl-F".into()
            } else {
                display_safe(&self.query)
            }
        );
        frame.paint(
            TextRows::new(sub).style(if self.searching {
                theme.accent()
            } else {
                theme.muted()
            }),
            rows[1],
        );
        self.search_area = Rect::new(5, rows[1].y, rows[1].width.saturating_sub(6), 1);
        if !self.unlocked && self.prompt.is_some() {
            self.detail_area = rows[2];
            self.draw_prompt(frame, rows[2], theme);
            frame.paint(TextRows::new(self.status).style(theme.muted()), rows[3]);
            return;
        }
        let columns = if !compact {
            let rail = 20.min(rows[2].width / 4);
            let list = 34.min(rows[2].width / 3);
            rows[2].columns([rail, list, rows[2].width - rail - list])
        } else {
            let empty = Rect::default();
            // Anything drawn in the details pane takes the single compact pane,
            // so a prompt or panel is never open but invisible.
            let details = self.draft.is_some()
                || self.linking.is_some()
                || self.prompt.is_some()
                || self.panel.is_some()
                || self.copy_menu.is_some()
                || self.change_review.is_some()
                || self.confirmation
                || !self.lines.is_empty()
                || !self.codes.is_empty()
                || self.wifi_qr.is_some()
                || self.used_recovery.is_some();
            match self.focus {
                _ if details => [empty, empty, rows[2]],
                Focus::Categories if !self.searching => [rows[2], empty, empty],
                Focus::Categories => [empty, rows[2], empty],
                Focus::Items => [empty, rows[2], empty],
                Focus::Details => [empty, empty, rows[2]],
            }
        };
        self.sidebar_area = columns[0];
        self.list_area = columns[1];
        self.detail_area = columns[2];
        self.content_area = rows[2];
        // Panels and prompts need room for their whole review. When the
        // details pane is narrow (an 80-column terminal) they cover the
        // content area instead of refusing to act.
        let overlay = if (self.panel.is_some() || self.prompt.is_some())
            && columns[2].width > 0
            && columns[2].width < 60
        {
            // Align to a pane boundary so the overlay doesn't cut through
            // the sidebar or leave the old pane's borders on either side.
            Rect::new(
                columns[1].x,
                rows[2].y,
                rows[2].width - columns[1].x,
                rows[2].height,
            )
        } else {
            columns[2]
        };
        if self.panel.is_some() || self.prompt.is_some() {
            self.detail_area = overlay;
        }
        let panel = |title: String, active: bool| {
            Pane::default()
                .borders(
                    opentui::style::Sides::TOP
                        | opentui::style::Sides::LEFT
                        | opentui::style::Sides::RIGHT
                        | opentui::style::Sides::BOTTOM,
                )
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
        if frame.widgets && self.browsing() {
            frame.paint(
                panel(
                    " Library ".into(),
                    self.focus == Focus::Categories && !self.searching,
                ),
                columns[0],
            );
            frame.paint(
                panel(
                    format!(" {} · {} ", self.section.title(), self.visible.len()),
                    self.focus == Focus::Items && !self.searching,
                ),
                columns[1],
            );
        } else {
            if columns[0].width > 0 {
                let entries: Vec<_> = SECTIONS.iter().map(|s| TextRows::new(s.title())).collect();
                self.sidebar_state.select(Some(self.section.index()));
                frame.choices(
                    Choices::new(entries)
                        .block(panel(" Library ".into(), self.focus == Focus::Categories))
                        .highlight_style(theme.selected(self.focus == Focus::Categories))
                        .highlight_symbol(" ▶ "),
                    columns[0],
                    &mut self.sidebar_state,
                );
            }
            if columns[1].width > 0 {
                let entries: Vec<_> = self
                    .visible
                    .iter()
                    .map(|i| {
                        let row = &self.rows[*i];
                        let star = if self.favorites.contains(&row.id.to_ascii_lowercase()) {
                            "★ "
                        } else {
                            ""
                        };
                        TextRows::new(vec![
                            Line::from(format!("{star}{}", display_safe(&row.label))),
                            Line::styled(browser::category_title(row.category), theme.muted()),
                        ])
                    })
                    .collect();
                frame.choices(
                    Choices::new(entries)
                        .block(panel(
                            format!(" {} · {} ", self.section.title(), self.visible.len()),
                            self.focus == Focus::Items,
                        ))
                        .highlight_style(theme.selected(self.focus == Focus::Items))
                        .highlight_symbol(" ▶ "),
                    columns[1],
                    &mut self.selection,
                );
            }
        }
        if columns[2].width > 0 {
            frame.paint(
                panel(" Item details ".into(), self.focus == Focus::Details),
                columns[2],
            );
            let inner = columns[2].inset();
            let mut content: Vec<Line> = Vec::new();
            if let Some((label, rows)) = self
                .wifi_qr
                .as_ref()
                .filter(|(_, rows)| self.qr_area(rows) == Some(columns[2]))
            {
                content.push(Line::styled(display_safe(label), theme.accent()));
                content.push(Line::styled(
                    "Wi-Fi QR · contains network password",
                    theme.accent(),
                ));
                content.push(Line::from(""));
                let symbol = opentui::style::Style::default()
                    .fg(opentui::style::Color::BLACK)
                    .bg(opentui::style::Color::BRIGHT_WHITE);
                content.extend(rows.iter().map(|r| Line::styled(r.clone(), symbol)));
            } else if let Some(used) = &self.used_recovery {
                content.push(Line::styled(display_safe(&used.item.label), theme.accent()));
                content.push(Line::styled("Recovery code · USED", theme.accent()));
                content.push(Line::from(""));
                let code_lines = crate::confirmation::wrap(&display_safe(&used.code), inner.width);
                for line in code_lines {
                    let index = content.len();
                    content.push(Line::from(line));
                    if index >= usize::from(self.scroll)
                        && index < usize::from(self.scroll) + usize::from(inner.height)
                    {
                        self.code_hits.push((
                            Rect::new(
                                inner.x,
                                inner.y + (index - usize::from(self.scroll)) as u16,
                                inner.width,
                                1,
                            ),
                            used.item.clone(),
                            "value".into(),
                            used.revision.clone(),
                        ));
                    }
                }
                content.push(Line::from(""));
                content.extend(
                    crate::confirmation::wrap(
                        "Marked used in Chain. Submit it to the service yourself.",
                        inner.width,
                    )
                    .into_iter()
                    .map(Line::from),
                );
                let remaining = self
                    .reveal_until
                    .map(|t| t.saturating_duration_since(Instant::now()).as_secs() + 1)
                    .unwrap_or(0);
                content.push(Line::styled(
                    format!("Hides in {}s · c or click to copy", remaining.min(20)),
                    theme.muted(),
                ));
            } else if !self.codes.is_empty() {
                for code in &self.codes {
                    let start = content.len();
                    content.push(Line::styled(
                        format!(
                            "{} · {}",
                            display_safe(&code.summary.label),
                            browser::field_label(&code.field)
                        ),
                        theme.accent(),
                    ));
                    content.push(Line::from(format!("Code: {}", code.code)));
                    content.push(Line::from(format!(
                        "Expires in {}s",
                        (code.expires - wall_seconds()).max(0.).ceil() as u64
                    )));
                    content.push(Line::from(""));
                    if start + 1 >= usize::from(self.scroll)
                        && start + 1 < usize::from(self.scroll + inner.height)
                    {
                        self.code_hits.push((
                            Rect::new(
                                inner.x,
                                inner.y + (start + 1) as u16 - self.scroll,
                                inner.width,
                                1,
                            ),
                            code.summary.clone(),
                            code.field.clone(),
                            code.revision.clone(),
                        ));
                    }
                }
            } else if !self.lines.is_empty() {
                content = self.lines.iter().cloned().map(Line::from).collect();
                if let Some(expires) = self.code_expires {
                    content.push(Line::styled(
                        format!(
                            "Expires in {}s",
                            (expires - wall_seconds()).max(0.).ceil() as u64
                        ),
                        theme.accent(),
                    ));
                }
            } else if let Some(row) = self.selected().filter(|r| r.category == Category::Deleted) {
                content.push(Line::styled(display_safe(&row.label), theme.accent()));
                content.push(Line::from("Recently Deleted"));
                if let Some(receipt) = self.deleted.as_ref().filter(|r| {
                    r.item.id == row.id
                        && r.item.revision == row.revision
                        && r.item.updated_at == row.updated_at
                }) {
                    content.push(Line::from(browser::category_title(
                        receipt.original_category,
                    )));
                    content.push(Line::from(format!(
                        "Deleted: {}",
                        display_safe(&receipt.deleted_at)
                    )));
                    content.push(Line::from(format!(
                        "Recovery ends: {}",
                        display_safe(&receipt.expires_at)
                    )));
                    content.push(Line::from(""));
                    content.push(Line::from(if receipt.can_restore {
                        "u restore · d permanently delete"
                    } else {
                        "Recovery expired · d permanently delete"
                    }));
                } else {
                    content.push(Line::from("Loading recovery details…"));
                }
            } else if let Some(row) = self.selected().cloned() {
                content.push(Line::styled(display_safe(&row.label), theme.accent()));
                content.push(Line::from(browser::category_title(row.category)));
                content.push(Line::styled(
                    if row.category == Category::RecoveryCode {
                        if self.recovery_is_used(&row) {
                            "Already used · r review · c copy"
                        } else {
                            "U use recovery code · r review · c copy"
                        }
                    } else {
                        "Fields hidden · c copy · r review"
                    },
                    theme.muted(),
                ));
                content.push(Line::from(""));
                if let Some(presentation) = self.presentation.as_ref().filter(|p| {
                    p.item.id == row.id
                        && p.item.revision == row.revision
                        && p.item.updated_at == row.updated_at
                }) {
                    for field in &presentation.fields {
                        let start = content.len();
                        let label = browser::field_label(&field.key);
                        content.extend(
                            crate::surface::wrap(&label, inner.width)
                                .into_iter()
                                .map(|line| Line::styled(line, theme.accent())),
                        );
                        let value = if field.concealed {
                            "••••••••".into()
                        } else {
                            display_safe(&field.value.as_deref().unwrap_or("").replace('\n', " ↵ "))
                        };
                        if value.is_empty() {
                            content.push(Line::from(""));
                        } else {
                            content.extend(
                                crate::surface::wrap(&value, inner.width)
                                    .into_iter()
                                    .map(Line::from),
                            );
                        }
                        let end = content.len();
                        let scroll = usize::from(self.scroll);
                        if field.kind != FieldType::Attachment
                            && end > scroll
                            && start < scroll + usize::from(inner.height)
                        {
                            let y = inner.y + start.saturating_sub(scroll) as u16;
                            let height = end
                                .saturating_sub(scroll)
                                .min(usize::from(inner.height))
                                .saturating_sub(start.saturating_sub(scroll))
                                as u16;
                            self.field_hits.push((
                                Rect::new(inner.x, y, inner.width, height),
                                field.key.clone(),
                                presentation.revision.clone(),
                            ));
                        }
                        content.push(Line::from(""));
                    }
                    if !presentation.tags.is_empty() {
                        content.push(Line::styled(
                            display_safe(&presentation.tags.join(" · ")),
                            theme.muted(),
                        ));
                    }
                } else {
                    content.push(Line::styled("Loading selected entry…", theme.muted()));
                }
            } else {
                // Wrapped: the details pane does not wrap (QR rows must not).
                for line in self.empty_state() {
                    if line.is_empty() {
                        content.push(Line::from(""));
                    }
                    for row in crate::confirmation::wrap(line, inner.width) {
                        content.push(Line::styled(row, theme.muted()));
                    }
                }
            }
            self.scroll = self.scroll.min(
                content
                    .len()
                    .saturating_sub(inner.height.into())
                    .min(u16::MAX.into()) as u16,
            );
            frame.paint(
                TextRows::new(content)
                    .style(theme.panel())
                    .skip(self.scroll),
                inner,
            );
            if let Some(draft) = &mut self.draft {
                frame.paint(Erase, columns[2]);
                draft.draw(frame, columns[2], theme);
            }
            if let Some((_, index)) = &self.linking {
                let mut entries = vec![TextRows::new("Unlink from login")];
                entries.extend(
                    self.rows
                        .iter()
                        .filter(|r| r.category == Category::Password)
                        .map(|r| TextRows::new(display_safe(&r.label))),
                );
                let mut selection = Selection::default();
                selection.select(Some(*index));
                frame.paint(Erase, columns[2]);
                frame.choices(
                    Choices::new(entries)
                        .block(panel(
                            " Link OTP · Enter applies · Esc cancels ".into(),
                            true,
                        ))
                        .highlight_style(theme.selected(true)),
                    columns[2],
                    &mut selection,
                );
            }
            // A QR wider than the details pane covers the content area instead.
            if let Some((label, rows)) = &self.wifi_qr {
                if let Some(area) = self.qr_area(rows).filter(|a| *a != columns[2]) {
                    let width = rows[0].chars().count() as u16 + 4;
                    let area = Rect::new(
                        area.x + area.width.saturating_sub(width) / 2,
                        area.y,
                        width.min(area.width),
                        area.height,
                    );
                    let symbol = opentui::style::Style::default()
                        .fg(opentui::style::Color::BLACK)
                        .bg(opentui::style::Color::BRIGHT_WHITE);
                    let mut lines = vec![
                        Line::styled("Contains network password", theme.accent()),
                        Line::from(""),
                    ];
                    lines.extend(rows.iter().map(|r| Line::styled(r.clone(), symbol)));
                    frame.paint(Erase, area);
                    frame.paint(
                        TextRows::new(lines)
                            .style(theme.panel())
                            .block(panel(format!(" {} ", display_safe(label)), true)),
                        area,
                    );
                }
            }
            if self.panel.is_some() {
                self.draw_panel(frame, overlay, theme);
            }
            if self.prompt.is_some() {
                self.draw_prompt(frame, overlay, theme);
            }
            if let Some(menu) = &self.copy_menu {
                let fields: Vec<_> = menu
                    .fields
                    .iter()
                    .filter(|k| menu.field_types[*k] != FieldType::Attachment)
                    .map(|k| TextRows::new(browser::field_label(k)))
                    .collect();
                let mut selected = Selection::default();
                selected.select(Some(self.copy_selection));
                self.copy_area = columns[2];
                frame.paint(Erase, columns[2]);
                frame.choices(
                    Choices::new(fields)
                        .block(panel(" Copy field · Enter ".into(), true))
                        .highlight_symbol("› ")
                        .highlight_style(theme.selected(true)),
                    columns[2],
                    &mut selected,
                );
                self.copy_offset = selected.offset();
            }
        }
        let hints = if frame.widgets && self.show_actions() {
            ""
        } else if self.help {
            "↑↓ Scroll   Esc Back   Ctrl-L Lock"
        } else if self.appearance.is_some() {
            if theme.mode() == 0 {
                "↑↓ Accent   ← → System   Enter Save   Esc Cancel"
            } else if theme.light {
                "↑↓ Accent   ← → Light   Enter Save   Esc Cancel"
            } else {
                "↑↓ Accent   ← → Dark   Enter Save   Esc Cancel"
            }
        } else if self.panel.is_some() || self.copy_menu.is_some() {
            "↑↓ Select   Enter Choose   Esc Back   Ctrl-L Lock"
        } else if self.prompt.is_some() || self.confirmation || self.change_review.is_some() {
            "Esc Cancel   Ctrl-L Lock"
        } else if self.draft.is_some() {
            "↑↓ Field   Ctrl-S Review   Esc Back   Ctrl-L Lock"
        } else if self.searching && !compact {
            "Enter Search details   ↓ Results   Esc Clear   F2 Actions"
        } else if self.searching {
            "Enter Search details   ↓ Results   Esc Clear"
        } else if self.focus == Focus::Details {
            "← Items   ↑↓ Scroll   Enter Actions   Ctrl-L Lock"
        } else if compact {
            "← → Panes   ↑↓ Select   F2 Actions   Ctrl-L Lock"
        } else if self.section == Section::Deleted {
            "← Library   ↑↓ Select   F2 Actions   Ctrl-L Lock"
        } else if self.selected().is_none() {
            "Ctrl-F Find   N New   F2 Actions   Ctrl-L Lock"
        } else if self
            .selected()
            .is_some_and(|r| r.category == Category::RecoveryCode)
        {
            "U use code  c copy  r review  e edit  F2 actions  l lock  ? help"
        } else {
            "Ctrl-F Find   N New   E Edit   C Copy   * Favorite   F2 Actions   Ctrl-L Lock"
        };
        let status = if self.appearance.is_some() {
            "Enter saves for future sessions"
        } else if self.help {
            "Esc returns to the library."
        } else if self.searching {
            "Filtering titles as you type"
        } else if self.status == super::LIBRARY_HINT && self.presentation_request.is_some() {
            "Loading item details…"
        } else if self.status == super::LIBRARY_HINT && self.focus == Focus::Details {
            "Item details"
        } else if self.status == super::LIBRARY_HINT && self.focus == Focus::Categories {
            "↑↓ Choose a category   → Browse items"
        } else {
            self.status
        };
        frame.paint(
            TextRows::new(vec![
                Line::styled(status, theme.accent()),
                Line::from(hints),
                Line::styled(
                    "Apple Keychain vault   F1 Help   , Appearance   Q Quit",
                    theme.muted(),
                ),
            ])
            .style(theme.canvas()),
            rows[3],
        );
        if self.confirmation {
            if self.review_fits() {
                let label = self.review_lines();
                let height = label.len() as u16 + 7;
                let width = self.size.width.saturating_sub(4).min(66);
                let popup = Rect::new(
                    self.size.x + (self.size.width - width) / 2,
                    self.size.y + (self.size.height - height) / 2,
                    width,
                    height,
                );
                let mut lines = vec![Line::from("Reveal this entry?"), Line::from("")];
                lines.extend(label.into_iter().map(Line::from));
                lines.extend([
                    Line::from(""),
                    Line::from("Hidden fields are visible for up to 10 seconds."),
                    Line::from("y reveal   n cancel   Esc close"),
                ]);
                frame.paint(Erase, popup);
                frame.paint(
                    TextRows::new(lines)
                        .style(theme.panel())
                        .block(panel(" CONFIRM REVEAL ".into(), true)),
                    popup,
                );
            } else {
                frame.paint(
                    TextRows::new("Resize to review the complete confirmation. Esc cancels.")
                        .style(theme.accent())
                        .wrapped(),
                    rows[2],
                );
            }
        }
        if let Some(review) = &self.change_review {
            if review.fits(self.size) {
                let lines = review.lines(self.size.width.saturating_sub(8).min(62));
                let height = lines.len() as u16 + 2;
                let width = self.size.width.saturating_sub(4).min(66);
                let area = Rect::new(
                    self.size.x + (self.size.width - width) / 2,
                    self.size.y + (self.size.height - height) / 2,
                    width,
                    height,
                );
                frame.paint(Erase, area);
                frame.paint(
                    TextRows::new(lines.into_iter().map(Line::from).collect::<Vec<_>>())
                        .style(theme.panel())
                        .block(panel(
                            if matches!(review.operation, Operation::UseRecoveryCode) {
                                " USE RECOVERY CODE ".into()
                            } else {
                                " CONFIRM CHANGE ".into()
                            },
                            true,
                        )),
                    area,
                );
            } else {
                frame.paint(Erase, rows[2]);
                frame.paint(
                    TextRows::new("Resize to review the complete confirmation. Esc cancels.")
                        .style(theme.accent())
                        .wrapped(),
                    rows[2],
                );
            }
        }
        if self.link_confirming {
            let lines = self.link_review();
            let width = self.size.width.saturating_sub(4).min(66);
            let height = (lines.len() + 2) as u16;
            if height <= self.size.height.saturating_sub(4) {
                let area = Rect::new(
                    (self.size.width - width) / 2,
                    (self.size.height - height) / 2,
                    width,
                    height,
                );
                frame.paint(Erase, area);
                frame.paint(
                    TextRows::new(lines.join("\n"))
                        .block(panel(" CONFIRM OTP LINK ".into(), true))
                        .style(theme.panel()),
                    area,
                );
            } else {
                frame.paint(Erase, rows[2]);
                frame.paint(
                    TextRows::new("Resize to review the complete link. Esc cancels.")
                        .style(theme.accent())
                        .wrapped(),
                    rows[2],
                );
            }
        }
        if self.help || self.appearance.is_some() {
            let area = rows[2];
            frame.paint(Erase, area);
            let content = if self.appearance.is_some() {
                let room = usize::from(area.height.saturating_sub(2));
                let start = (theme.preset + 1).saturating_sub(room);
                let mut lines = Vec::new();
                for (i, (name, _)) in PRESETS.iter().enumerate().skip(start).take(room) {
                    lines.push(Line::styled(
                        format!("{} {name}", if i == self.theme.preset { "›" } else { " " }),
                        if i == self.theme.preset {
                            theme.selected(true)
                        } else {
                            theme.panel()
                        },
                    ));
                }
                lines
            } else {
                // Pre-wrapped so scrolling is exact at any width.
                let width = area.width.saturating_sub(2).max(1);
                let rows: Vec<String> = HELP
                    .iter()
                    .flat_map(|line| {
                        if line.is_empty() {
                            vec![String::new()]
                        } else {
                            crate::confirmation::wrap(line, width)
                        }
                    })
                    .collect();
                let visible = usize::from(area.height.saturating_sub(2)).max(1);
                self.help_page = visible;
                self.help_max = rows.len().saturating_sub(visible);
                self.help_offset = self.help_offset.min(self.help_max);
                rows.into_iter()
                    .skip(self.help_offset)
                    .take(visible)
                    .map(Line::from)
                    .collect()
            };
            let title = if self.appearance.is_some() {
                " APPEARANCE ".to_owned()
            } else {
                format!(
                    " KEYBOARD HELP {}{}",
                    if self.help_offset > 0 { "▲ " } else { "" },
                    if self.help_offset < self.help_max {
                        "▼ more · ↑↓ scroll "
                    } else {
                        ""
                    }
                )
            };
            frame.paint(
                TextRows::new(content)
                    .style(theme.panel())
                    .block(panel(title, true)),
                area,
            );
        }
    }
}

/// Keyboard help, in reading order. Keep in step with the key handlers.
const HELP: [&str; 21] = [
    "Ctrl-P or F2 actions for the selection · F1 or ? help",
    "1…9 categories · f favorites · C codes · T trash",
    "← → panes · ↑↓ select · Enter open · Ctrl-F find · Esc back",
    "Home/End first/last item · Page Up/Down a page",
    "Enter in search also matches usernames, domains, tags",
    "Ctrl-N new · Ctrl-E edit · c copy field · click a field to copy",
    "o current/linked codes · L link or unlink OTP",
    "On a login: m adds an authenticator URI · M from a QR image",
    "U review and use a recovery code",
    "r reveal · g or R refresh",
    "d delete · T Recently Deleted · u restore",
    "Ctrl-S reviews a save · Esc goes back or reviews discard",
    "Ctrl-D or * favorite · F folder · # tags · X export attachment",
    "A agent access (n grant, c revoke a client) · Q QR",
    "v vaults (n new, r rename, D delete an empty vault)",
    "h local password check (no network)",
    "On Wi-Fi: Q shows its QR · X exports a PNG",
    ", appearance (saved)",
    "l or Ctrl-L lock · q or Ctrl-C quit",
    "",
    "↑↓ / Page Up/Down scroll this help · Esc closes",
];
