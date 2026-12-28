//! Ephemeral owner forms. Native validation and revision-checked writes remain authoritative.
use crate::surface::{Choices, Frame, Line, Pane, Rect, Selection, TextRows};
use crate::{browser::field_label, theme::Theme, ui::display_safe};
use chain_engine::{
    policy::{Category, FieldType},
    record::edit::template,
    wire::{Envelope, Record},
};
use crossterm::event::{KeyCode, KeyEvent, KeyModifiers};
use std::{
    collections::{BTreeMap, BTreeSet},
    time::{Duration, Instant},
};
use unicode_normalization::UnicodeNormalization;
use unicode_segmentation::UnicodeSegmentation;

pub struct Draft {
    pub envelope: Envelope,
    pub creating: bool,
    original: Record,
    keys: Vec<String>,
    required: BTreeSet<String>,
    selected: Selection,
    pub confirming: bool,
    pub conflicted: bool,
    pub busy: bool,
    pub message: &'static str,
    editing: bool,
    cursor: usize,
    discard: bool,
    adding: Option<String>,
    choosing_type: Option<usize>,
    generator: Option<(usize, usize)>,
    revealed: Option<(String, Instant)>,
    rejected: BTreeSet<String>,
    review_visible: bool,
    area: Rect,
    reviewed: BTreeMap<String, String>,
    wallet_review: Option<(String, usize)>,
}
pub enum Intent {
    None,
    Validate,
    Save,
    Cancel,
    ParseOtp(String),
    Generate(String, usize),
}
const TYPES: [FieldType; 4] = [
    FieldType::Plaintext,
    FieldType::Password,
    FieldType::Number,
    FieldType::Mfa,
];
impl Draft {
    pub fn create(category: Category) -> Option<Self> {
        if template(category).is_empty() {
            return None;
        }
        let envelope:Envelope=serde_json::from_value(serde_json::json!({"revision":"unsaved","item":{"schemaVersion":2,"summary":{"id":"00000000-0000-0000-0000-000000000000","label":"","category":category,"createdAt":"1970-01-01T00:00:00Z","updatedAt":"1970-01-01T00:00:00Z"},"fields":{},"tags":[]}})).ok()?;
        Self::with_mode(envelope, true)
    }
    pub fn new(envelope: Envelope) -> Option<Self> {
        Self::with_mode(envelope, false)
    }
    fn with_mode(envelope: Envelope, creating: bool) -> Option<Self> {
        if template(envelope.item.summary.category).is_empty() {
            return None;
        }
        let original = envelope.item.clone();
        let mut draft = Self {
            envelope,
            original,
            creating,
            keys: vec![],
            required: BTreeSet::new(),
            selected: Selection::default(),
            confirming: false,
            conflicted: false,
            busy: false,
            message: "",
            editing: false,
            cursor: 0,
            discard: false,
            adding: None,
            choosing_type: None,
            generator: None,
            revealed: None,
            rejected: BTreeSet::new(),
            review_visible: false,
            area: Rect::default(),
            reviewed: BTreeMap::new(),
            wallet_review: None,
        };
        for (mut key, required, default) in template(draft.envelope.item.summary.category) {
            if (key == "recoveryPhrase"
                || (key == "password" && !draft.original.fields.contains_key("password")))
                && draft.original.fields.contains_key("value")
            {
                key = "value";
            }
            if draft.envelope.item.fields.len() >= 32
                && !draft.envelope.item.fields.contains_key(key)
            {
                continue;
            }
            draft
                .envelope
                .item
                .fields
                .entry(key.into())
                .or_insert_with(|| {
                    if creating {
                        default.into()
                    } else {
                        String::new()
                    }
                });
            draft.keys.push(key.into());
            if required && (creating || draft.original.fields.contains_key(key)) {
                draft.required.insert(key.into());
            }
        }
        for key in draft.envelope.item.fields.keys() {
            if !draft.keys.contains(key) {
                draft.keys.push(key.clone());
            }
        }
        draft.selected.select(Some(0));
        if creating {
            // Type the title straight away; Esc leaves edit mode for commands.
            draft.editing = true;
        }
        Some(draft)
    }
    fn key_name(&self) -> Option<&str> {
        self.selected
            .selected()
            .and_then(|i| i.checked_sub(1))
            .and_then(|i| self.keys.get(i))
            .map(String::as_str)
    }
    fn value(&self) -> &str {
        self.key_name()
            .map(|k| self.envelope.item.fields[k].as_str())
            .unwrap_or(&self.envelope.item.summary.label)
    }
    fn value_mut(&mut self) -> &mut String {
        if let Some(key) = self.key_name().map(str::to_owned) {
            self.envelope.item.fields.get_mut(&key).unwrap()
        } else {
            &mut self.envelope.item.summary.label
        }
    }
    fn writable(&self) -> bool {
        self.key_name().is_none_or(|k| {
            self.envelope.item.field_type(k) != FieldType::Attachment
                && !(self.envelope.item.summary.category == Category::RecoveryCode && k == "state")
        })
    }
    fn multiline(&self) -> bool {
        self.key_name() == Some("notes")
            || (self.envelope.item.summary.category == Category::SecureNote
                && self.key_name() == Some("value"))
    }
    fn dirty(&self) -> bool {
        let candidate = self.candidate();
        candidate.summary.label != self.original.summary.label
            || candidate.fields != self.original.fields
            || candidate.field_types != self.original.field_types
    }
    pub fn conceal(&mut self) {
        self.review_visible = false;
        self.revealed = None;
        self.confirming = false;
        self.discard = false;
        self.wallet_review = None;
    }
    pub fn expire_reveal(&mut self, now: Instant) -> bool {
        self.revealed.take_if(|(_, until)| now >= *until).is_some()
    }
    pub fn password_change(&self, candidate: &Record) -> Option<String> {
        if self.creating || self.original.summary.category != Category::Password {
            return None;
        }
        let password = candidate.fields.get("password")?;
        let mut updated = self.original.clone();
        let previous = updated.fields.insert("password".into(), password.clone())?;
        (previous != *password && updated.replacement() == candidate.replacement())
            .then(|| password.clone())
    }
    pub fn candidate(&self) -> Record {
        let mut record = self.envelope.item.clone();
        record
            .fields
            .retain(|k, v| !v.is_empty() || self.original.fields.contains_key(k));
        record
            .field_types
            .retain(|k, _| record.fields.contains_key(k));
        if record.summary.category == Category::WalletRecovery {
            for key in ["recoveryPhrase", "mnemonicPassphrase", "privateKey"] {
                if record.fields.contains_key(key)
                    && (self.creating || self.original.fields.get(key) != record.fields.get(key))
                {
                    record.field_types.insert(key.into(), FieldType::Password);
                }
            }
            if record.fields.contains_key("privateKey")
                && !record.fields.contains_key("keyFormat")
                && (self.creating
                    || self.original.fields.get("privateKey") != record.fields.get("privateKey"))
            {
                record.fields.insert("keyFormat".into(), "opaque".into());
            }
        }
        record.schema_version =
            record
                .schema_version
                .max(if record.field_types.is_empty() { 1 } else { 2 });
        record
    }
    pub fn paste(&mut self, text: &str) {
        if self.busy
            || self.confirming
            || self.discard
            || self.wallet_review.is_some()
            || self.conflicted
            || !self.editing
            || !self.writable()
        {
            return;
        }
        if text
            .chars()
            .any(|c| c.is_control() && c != '\n' && c != '\t')
            || (self.key_name().is_none() && text.chars().any(char::is_control))
        {
            self.message = "Unsupported control character · value unchanged";
            return;
        }
        let limit = if self.key_name().is_none() {
            256
        } else {
            16384
        };
        if self.value().len() + text.len() > limit {
            self.rejected
                .insert(self.key_name().unwrap_or("").to_owned());
            self.message = "Too long · input rejected; edit this field before saving";
            return;
        }
        self.revealed = None;
        self.confirming = false;
        self.rejected
            .remove(self.key_name().unwrap_or("").to_owned().as_str());
        let cursor = self.cursor.min(self.value().len());
        self.value_mut().insert_str(cursor, text);
        self.cursor = cursor + text.len();
    }
    /// Selects the row the owner named in a validation error (`label` is the
    /// title row); a name the draft does not show leaves the selection alone.
    pub fn focus_field(&mut self, key: &str) {
        let index = if key == "label" {
            Some(0)
        } else {
            self.keys.iter().position(|k| k == key).map(|i| i + 1)
        };
        if let Some(index) = index {
            // Keep the typing mode the person was in, so a correction types into the field.
            let editing = self.editing;
            self.move_row(index);
            self.editing = editing && self.writable();
        }
    }
    fn move_row(&mut self, index: usize) {
        self.conceal();
        self.editing = false;
        self.selected.select(Some(index.min(self.keys.len())));
        self.cursor = self.value().len();
    }
    fn validate(&mut self) -> Intent {
        self.editing = false;
        self.revealed = None;
        if !self.rejected.is_empty() {
            let name = self.rejected.iter().next().unwrap();
            let row = self
                .keys
                .iter()
                .position(|k| k == name)
                .map(|i| i + 1)
                .unwrap_or(0);
            self.move_row(row);
            self.message = "Too long · rejected input must be corrected before saving";
            return Intent::None;
        }
        if self.envelope.item.summary.label.trim().is_empty() {
            self.move_row(0);
            self.message = "Title is required";
            return Intent::None;
        }
        if let Some(i) = self
            .keys
            .iter()
            .position(|k| self.required.contains(k) && self.envelope.item.fields[k].is_empty())
        {
            self.move_row(i + 1);
            self.message = "This field is required";
            return Intent::None;
        }
        if self.envelope.item.summary.category == Category::Totp {
            if let Some(value) = self
                .envelope
                .item
                .fields
                .get("value")
                .filter(|s| s.starts_with("otpauth://"))
            {
                return Intent::ParseOtp(value.clone());
            }
        }
        if self.envelope.item.summary.category == Category::WalletRecovery {
            for key in [
                "value",
                "recoveryPhrase",
                "mnemonicPassphrase",
                "privateKey",
            ] {
                if let Some(value) = self.envelope.item.fields.get(key).filter(|v| !v.is_empty()) {
                    if self.original.fields.get(key) != Some(value)
                        && self.reviewed.get(key) != Some(value)
                    {
                        self.wallet_review = Some((key.into(), 0));
                        self.message = "Review changed wallet material before saving";
                        return Intent::None;
                    }
                }
            }
        }
        Intent::Validate
    }
    pub fn validated(&mut self, id: String) {
        self.review_visible = false;
        self.busy = false;
        if self.creating {
            self.envelope.item.summary.id = id;
        }
        self.confirming = true;
        self.message = "Validated by native engine · review before save";
    }
    pub fn parsed(&mut self, record: Record) {
        self.busy = false;
        if self.envelope.item.summary.category != Category::Totp {
            return;
        }
        for (key, value) in record.fields {
            if self.keys.contains(&key) {
                self.envelope.item.fields.insert(key, value);
            }
        }
        self.message =
            "OTP profile imported · review issuer, account and settings; Ctrl-S validates";
    }
    pub fn generated(&mut self, value: String) {
        self.busy = false;
        self.generator = None;
        self.value_mut().clone_from(&value);
        self.cursor = self.value().len();
        self.message = "Generated into concealed field · validate before saving";
    }
    pub fn key(&mut self, key: KeyEvent) -> Intent {
        if self.busy {
            return Intent::None;
        }
        if self.wallet_review.is_some() {
            return self.review_key(key);
        }
        if self.discard {
            return match key.code {
                KeyCode::Enter if self.review_visible => Intent::Cancel,
                KeyCode::Esc => {
                    self.discard = false;
                    Intent::None
                }
                _ => Intent::None,
            };
        }
        if key.code == KeyCode::Esc {
            self.conceal();
            if self.adding.take().is_some()
                || self.choosing_type.take().is_some()
                || self.generator.take().is_some()
            {
                return Intent::None;
            }
            if self.editing {
                self.editing = false;
                return Intent::None;
            }
            if self.dirty() {
                self.discard = true;
                return Intent::None;
            }
            return Intent::Cancel;
        }
        if self.confirming && !self.review_visible {
            return Intent::None;
        }
        if self.confirming {
            self.confirming = false;
            return if key.code == KeyCode::Char('y') && key.modifiers.is_empty() {
                Intent::Save
            } else {
                Intent::None
            };
        }
        if self.conflicted {
            return Intent::None;
        }
        if key.modifiers.contains(KeyModifiers::CONTROL) {
            if self.adding.is_some() || self.choosing_type.is_some() || self.generator.is_some() {
                return Intent::None;
            }
            return match key.code {
                KeyCode::Char('s') => self.validate(),
                KeyCode::Char('u') if self.writable() => {
                    self.value_mut().clear();
                    self.cursor = 0;
                    self.editing = true;
                    self.rejected
                        .remove(self.key_name().unwrap_or("").to_owned().as_str());
                    self.revealed = None;
                    Intent::None
                }
                _ => Intent::None,
            };
        }
        if key
            .modifiers
            .intersects(KeyModifiers::ALT | KeyModifiers::SUPER)
        {
            return Intent::None;
        }
        if let Some(name) = &mut self.adding {
            match key.code {
                KeyCode::Char(c) if !c.is_control() && name.len() + c.len_utf8() <= 64 => {
                    name.push(c)
                }
                KeyCode::Backspace => {
                    name.pop();
                }
                KeyCode::Enter if self.review_visible => {
                    let name = name.clone();
                    if name.is_empty()
                        || self.keys.len() >= 32
                        || self.keys.iter().any(|k| k.nfc().eq(name.nfc()))
                    {
                        self.message = "Use a unique field name (up to 32 fields)";
                        return Intent::None;
                    }
                    self.envelope
                        .item
                        .fields
                        .insert(name.clone(), String::new());
                    self.envelope
                        .item
                        .field_types
                        .insert(name.clone(), FieldType::Plaintext);
                    self.keys.push(name);
                    self.adding = None;
                    self.move_row(self.keys.len());
                    self.choosing_type = Some(0);
                }
                _ => {}
            }
            return Intent::None;
        }
        if let Some(index) = self.choosing_type {
            match key.code {
                KeyCode::Down => self.choosing_type = Some((index + 1) % TYPES.len()),
                KeyCode::Up => self.choosing_type = Some((index + TYPES.len() - 1) % TYPES.len()),
                KeyCode::Enter if self.review_visible => {
                    if let Some(k) = self.key_name().map(str::to_owned) {
                        let standard = chain_engine::policy::default_field_type(
                            self.envelope.item.summary.category,
                            &k,
                        );
                        if standard.concealed() && TYPES[index] != standard {
                            self.message = "Required secret fields cannot be declassified";
                        } else {
                            self.envelope.item.field_types.insert(k, TYPES[index]);
                            self.choosing_type = None;
                        }
                    }
                }
                _ => {}
            }
            return Intent::None;
        }
        if let Some((kind, size)) = self.generator {
            match key.code {
                KeyCode::Down => {
                    self.generator =
                        Some(((kind + 1) % 3, if (kind + 1) % 3 == 0 { 24 } else { 6 }))
                }
                KeyCode::Up => {
                    self.generator =
                        Some(((kind + 2) % 3, if (kind + 2) % 3 == 0 { 24 } else { 6 }))
                }
                KeyCode::Char('+') => {
                    self.generator = Some((kind, (size + 1).min(if kind == 0 { 128 } else { 12 })))
                }
                KeyCode::Char('-') => {
                    self.generator = Some((
                        kind,
                        size.saturating_sub(1).max(if kind == 2 { 6 } else { 4 }),
                    ))
                }
                KeyCode::Enter if self.review_visible => {
                    return Intent::Generate(["password", "pin", "passphrase"][kind].into(), size)
                }
                _ => {}
            }
            return Intent::None;
        }
        let index = self.selected.selected().unwrap_or(0);
        match key.code {
            KeyCode::Tab | KeyCode::BackTab | KeyCode::Down | KeyCode::Up => {
                // Arrows stop at the edges. Tab retains the form's wraparound.
                let editing = self.editing;
                let count = self.keys.len() + 1;
                let mut next = index;
                for _ in 0..count {
                    next = match key.code {
                        KeyCode::Down if next + 1 == count => break,
                        KeyCode::Up if next == 0 => break,
                        KeyCode::Down | KeyCode::Tab => (next + 1) % count,
                        _ => (next + count - 1) % count,
                    };
                    self.move_row(next);
                    if !editing || self.writable() {
                        break;
                    }
                }
                if editing && self.writable() {
                    self.editing = true;
                    self.cursor = self.value().len();
                }
            }
            KeyCode::Enter if self.editing && self.multiline() => self.paste("\n"),
            KeyCode::Enter if self.writable() => {
                self.editing = !self.editing;
                self.cursor = self.value().len();
                self.revealed = None;
            }
            KeyCode::Left if self.editing => {
                self.cursor = self.value()[..self.cursor]
                    .grapheme_indices(true)
                    .next_back()
                    .map(|(i, _)| i)
                    .unwrap_or(0)
            }
            KeyCode::Right if self.editing => {
                self.cursor += self.value()[self.cursor..]
                    .graphemes(true)
                    .next()
                    .map(str::len)
                    .unwrap_or(0)
            }
            KeyCode::Home if self.editing => self.cursor = 0,
            KeyCode::End if self.editing => self.cursor = self.value().len(),
            KeyCode::Backspace if self.editing => {
                let before = self.value()[..self.cursor]
                    .grapheme_indices(true)
                    .next_back()
                    .map(|(i, _)| i)
                    .unwrap_or(0);
                let end = self.cursor;
                self.value_mut().replace_range(before..end, "");
                self.cursor = before;
                self.rejected
                    .remove(self.key_name().unwrap_or("").to_owned().as_str());
            }
            KeyCode::Delete if self.editing => {
                let end = self.cursor
                    + self.value()[self.cursor..]
                        .graphemes(true)
                        .next()
                        .map(str::len)
                        .unwrap_or(0);
                let start = self.cursor;
                self.value_mut().replace_range(start..end, "");
                self.rejected
                    .remove(self.key_name().unwrap_or("").to_owned().as_str());
            }
            KeyCode::Char(c) if self.editing => self.paste(&c.to_string()),
            KeyCode::Char('s') => return self.validate(),
            KeyCode::Char('a') => self.adding = Some(String::new()),
            KeyCode::Char('t') if self.key_name().is_some() && self.writable() => {
                self.choosing_type = Some(0)
            }
            KeyCode::Char('x') => {
                if let Some(k) = self.key_name().map(str::to_owned) {
                    if !self.required.contains(&k) && self.writable() {
                        self.envelope.item.fields.remove(&k);
                        self.envelope.item.field_types.remove(&k);
                        self.keys.retain(|x| x != &k);
                        self.move_row(index.saturating_sub(1));
                    }
                }
            }
            KeyCode::Char('g')
                if !matches!(
                    self.envelope.item.summary.category,
                    Category::WalletRecovery | Category::RecoveryCode
                ) && self
                    .key_name()
                    .is_some_and(|k| self.envelope.item.field_type(k) == FieldType::Password) =>
            {
                self.generator = Some((0, 24))
            }
            KeyCode::Char('r') => {
                if let Some(k) = self.key_name() {
                    let kind = self.envelope.item.field_type(k);
                    if kind == FieldType::Mfa {
                        self.message = "Seed hidden. Open Codes for the current code.";
                    } else if !self.creating
                        && self.original.summary.category == Category::RecoveryCode
                        && k == "value"
                        && self.original.fields.get("state").map(String::as_str) != Some("used")
                    {
                        self.message = "Use the recovery code from the library first.";
                    } else if self.revealed.is_some() {
                        self.revealed = None;
                    } else if kind.concealed() {
                        if self.envelope.item.summary.category == Category::WalletRecovery {
                            self.wallet_review = Some((k.into(), 0));
                        } else {
                            self.revealed =
                                Some((k.into(), Instant::now() + Duration::from_secs(20)));
                        }
                    }
                }
            }
            _ => {}
        }
        Intent::None
    }
    fn review_key(&mut self, key: KeyEvent) -> Intent {
        let (name, index) = self.wallet_review.clone().unwrap();
        if key.code == KeyCode::Esc {
            self.wallet_review = None;
            self.revealed = None;
            return Intent::None;
        }
        if key
            .modifiers
            .intersects(KeyModifiers::CONTROL | KeyModifiers::ALT | KeyModifiers::SUPER)
        {
            return Intent::None;
        }
        if !self.review_visible {
            return Intent::None;
        }
        let value = &self.envelope.item.fields[&name];
        let units: Vec<_> = if ["value", "recoveryPhrase"].contains(&name.as_str()) {
            value.split_whitespace().collect()
        } else {
            vec![value.as_str()]
        };
        if key.code == KeyCode::Char('r') {
            self.revealed = Some((name.clone(), Instant::now() + Duration::from_secs(20)));
            self.review_visible = false;
        }
        if key.code == KeyCode::Enter
            && self
                .revealed
                .as_ref()
                .is_some_and(|(k, t)| k == &name && Instant::now() < *t)
        {
            self.revealed = None;
            if index + 1 < units.len() {
                self.wallet_review = Some((name, index + 1));
            } else {
                self.reviewed.insert(name, value.clone());
                self.wallet_review = None;
                return self.validate();
            }
        }
        Intent::None
    }
    pub fn select_at(&mut self, x: u16, y: u16) {
        let inner = self.area.inset();
        if !self.busy
            && !self.confirming
            && !self.discard
            && self.wallet_review.is_none()
            && self.adding.is_none()
            && self.generator.is_none()
            && self.choosing_type.is_none()
            && inner.contains((x, y))
        {
            let i = self.selected.offset() + usize::from((y - inner.y) / 3);
            if i <= self.keys.len() {
                self.move_row(i);
            }
        }
    }
    pub fn draw(&mut self, frame: &mut Frame, area: Rect, theme: Theme) {
        let content = Rect::new(area.x, area.y, area.width, area.height.saturating_sub(4));
        self.area = content;
        let title = if self.creating {
            " New entry "
        } else {
            " Edit entry "
        };
        let block = || {
            Pane::bordered()
                .title(title)
                .title_style(theme.accent())
                .style(theme.panel())
                .border_style(theme.accent())
        };
        let modal = if self.discard {
            Some("Discard unsaved changes?\nEnter discards · Esc keeps draft".into())
        } else if let Some(name) = &self.adding {
            Some(format!(
                "New field name: {}\nEnter chooses its type · Esc cancels",
                display_safe(name)
            ))
        } else if let Some(index) = self.choosing_type {
            Some(format!(
                "Field type: {}\n↑↓ choose · Enter apply · Esc cancels",
                serde_json::to_value(TYPES[index])
                    .unwrap()
                    .as_str()
                    .unwrap()
            ))
        } else if let Some((kind, size)) = self.generator {
            Some(format!(
                "Generate {} · {} {}\n↑↓ kind · +/- size · Enter generates\nResult stays concealed",
                ["password", "PIN", "passphrase"][kind],
                size,
                if kind == 2 { "words" } else { "characters" }
            ))
        } else if let Some((key, index)) = &self.wallet_review {
            let value = &self.envelope.item.fields[key];
            let phrase = ["value", "recoveryPhrase"].contains(&key.as_str());
            let units: Vec<_> = if phrase {
                value.split_whitespace().collect()
            } else {
                vec![value.as_str()]
            };
            let revealed = self
                .revealed
                .as_ref()
                .is_some_and(|(k, t)| k == key && Instant::now() < *t);
            let format = self
                .envelope
                .item
                .fields
                .get("phraseFormat")
                .map_or("", String::as_str);
            let note = if phrase {
                let mut note = phrase_status(value, format).replace(" · checksum ", "\nchecksum ");
                if irregular_spacing(value) {
                    note.push_str(
                        "\nSpacing is stored exactly as entered, including irregular spaces",
                    );
                }
                note.push('\n');
                note.push_str(&word_grid(units.len(), *index));
                note
            } else if key == "mnemonicPassphrase" {
                "Optional passphrase, not an extra phrase word".into()
            } else {
                "Stored exactly as entered; no ownership check".into()
            };
            Some(format!(
                "Review {} · {}/{}{}\n{}\n\n{}: {}\n\nr reveals one · Enter confirms it\nEsc returns to draft",
                field_label(key),
                index + 1,
                units.len(),
                if phrase { " words" } else { "" },
                note,
                index + 1,
                if revealed {
                    display_safe(units.get(*index).copied().unwrap_or(""))
                } else {
                    "••••••••".into()
                }
            ))
        } else {
            None
        };
        self.review_visible = false;
        if let Some(text) = modal {
            let lines: Vec<_> = text
                .split('\n')
                .flat_map(|line| {
                    if line.is_empty() {
                        vec![String::new()]
                    } else {
                        crate::surface::wrap(line, content.width.saturating_sub(2))
                    }
                })
                .collect();
            self.review_visible = lines.len() <= usize::from(content.height.saturating_sub(2));
            let shown = if self.review_visible {
                lines.join("\n")
            } else {
                "Resize to review all controls. Esc cancels.".into()
            };
            frame.paint(TextRows::new(shown).block(block()), content);
        } else if self.editing
            && self.multiline()
            && self
                .key_name()
                .is_some_and(|k| !self.envelope.item.field_type(k).concealed())
        {
            let mut text = self.value().to_owned();
            text.insert(self.cursor, '▏');
            let lines: Vec<String> = text.split('\n').map(display_safe).collect();
            // Keep the caret's wrapped line inside the visible area.
            let width = content.width.saturating_sub(2).max(1);
            let caret_line = self.value()[..self.cursor].matches('\n').count();
            let rows_before: usize = lines[..caret_line]
                .iter()
                .map(|l| crate::surface::wrap(l, width).len().max(1))
                .sum::<usize>()
                + crate::surface::wrap(&lines[caret_line], width).len().max(1)
                - 1;
            let visible = usize::from(content.height.saturating_sub(2)).max(1);
            let scroll = rows_before.saturating_sub(visible - 1);
            frame.paint(
                TextRows::new(lines.join("\n"))
                    .block(block())
                    .wrapped()
                    .skip(u16::try_from(scroll).unwrap_or(u16::MAX)),
                content,
            );
        } else {
            let mut rows = Vec::new();
            for i in 0..=self.keys.len() {
                let (label, value) = if i == 0 {
                    (
                        "Title".into(),
                        display_safe(&self.envelope.item.summary.label),
                    )
                } else {
                    let key = &self.keys[i - 1];
                    let kind = self.envelope.item.field_type(key);
                    let reveal = self
                        .revealed
                        .as_ref()
                        .is_some_and(|(k, t)| k == key && Instant::now() < *t);
                    (
                        format!(
                            "{}{}",
                            field_label(key),
                            if self.required.contains(key) {
                                " *"
                            } else {
                                ""
                            }
                        ),
                        if kind == FieldType::Attachment {
                            "Attachment retained (read-only)".into()
                        } else if kind.concealed()
                            && !reveal
                            && self.envelope.item.summary.category == Category::WalletRecovery
                            && ["recoveryPhrase", "value"].contains(&key.as_str())
                            && !self.envelope.item.fields[key].is_empty()
                        {
                            format!(
                                "•••••••• · {}",
                                phrase_badge(
                                    &self.envelope.item.fields[key],
                                    self.envelope
                                        .item
                                        .fields
                                        .get("phraseFormat")
                                        .map_or("", String::as_str)
                                )
                            )
                        } else if kind.concealed() && !reveal {
                            "•••••••• (hidden)".into()
                        } else {
                            display_safe(&self.envelope.item.fields[key].replace('\n', " ↵ "))
                        },
                    )
                };
                let editing_here = self.editing && self.selected.selected() == Some(i);
                let concealed = i > 0
                    && self.envelope.item.field_type(&self.keys[i - 1]).concealed()
                    && !self
                        .revealed
                        .as_ref()
                        .is_some_and(|(k, t)| *k == self.keys[i - 1] && Instant::now() < *t);
                let shown = if editing_here && !concealed {
                    // Visible values follow the caret; concealed ones never reveal it.
                    caret_window(
                        &value_of(self, i),
                        self.cursor,
                        usize::from(content.width.saturating_sub(6)),
                    )
                } else if editing_here {
                    format!("{value} ▏")
                } else {
                    value
                };
                rows.push(TextRows::new(vec![
                    Line::styled(label, theme.accent()),
                    Line::from(shown),
                    Line::from(""),
                ]));
            }
            frame.choices(
                Choices::new(rows)
                    .block(block())
                    .highlight_style(theme.selected(true))
                    .highlight_symbol("› "),
                content,
                &mut self.selected,
            );
        }
        let help = if self.conflicted {
            "A newer version exists. Esc reviews discard; reopen the latest entry."
        } else if self.confirming {
            "Save these changes? y save · any other key returns to editing"
        } else if self.busy {
            "Checking with native engine… Ctrl-L locks"
        } else if self.editing && self.multiline() {
            "Enter newline · Esc finish\nCtrl-S review"
        } else if self.editing {
            "↑↓ Field · Enter finish\nCtrl-S review · Esc finish"
        } else {
            "A Add · T Type · X Remove\nG Generate · R Reveal\nCtrl-S Review"
        };
        if self.confirming {
            self.review_visible = crate::surface::wrap(self.message, area.width).len()
                + crate::surface::wrap(help, area.width).len()
                <= 4;
        }
        let message = if !self.message.is_empty() {
            self.message
        } else if self.creating && self.editing && self.key_name().is_none() {
            "Type a title · ↓ next field"
        } else if self.editing {
            "Changes stay in this draft"
        } else {
            "Enter edits · Esc goes back"
        };
        let mut hints = vec![Line::styled(message, theme.accent())];
        hints.extend(help.lines().map(Line::from));
        frame.paint(
            TextRows::new(hints).style(theme.canvas()).wrapped(),
            Rect::new(area.x, area.bottom().saturating_sub(4), area.width, 4),
        );
    }
}

/// Format evidence for a recovery phrase: counts and status only, never a word.
/// Uses the shared engine check; nothing is trimmed, folded or rewritten.
pub fn phrase_status(phrase: &str, format: &str) -> String {
    let words = phrase.split_whitespace().count();
    let format = if format.is_empty() { "opaque" } else { format };
    let count = format!("{words} word{}", if words == 1 { "" } else { "s" });
    let Ok(assessment) = chain_engine::record::mnemonic::assess(phrase, format) else {
        return format!("{count} · phrase format must be bip39-english or opaque");
    };
    let status = match assessment.status {
        "valid" => "BIP-39 English · checksum valid",
        "invalidChecksum" => "BIP-39 English · checksum does not match",
        "invalidWord" => "BIP-39 English · a word is not in the English list",
        "invalidCount" => "BIP-39 English uses 12, 15, 18, 21 or 24 words",
        "nonCanonical" => {
            "BIP-39 English needs lowercase words and single spaces · nothing is rewritten"
        }
        "tooLarge" => "too long",
        _ => "opaque · checksum and language unverified",
    };
    format!("{count} · {status}")
}
/// A compact form of [`phrase_status`] that fits a field row.
pub fn phrase_badge(phrase: &str, format: &str) -> String {
    let words = phrase.split_whitespace().count();
    let format = if format.is_empty() { "opaque" } else { format };
    let status = match chain_engine::record::mnemonic::assess(phrase, format).map(|a| a.status) {
        Ok("valid") => "BIP-39 ✓",
        Ok("invalidChecksum") => "BIP-39 checksum ✗",
        Ok("invalidWord") => "BIP-39 unknown word",
        Ok("invalidCount") => "BIP-39 word count ✗",
        Ok("nonCanonical") => "BIP-39 spacing/case ✗",
        Ok("tooLarge") => "too long",
        Ok(_) => "opaque, unverified",
        Err(_) => "unknown format",
    };
    format!("{words} words · {status}")
}
/// Irregular spacing is kept exactly; word-by-word review cannot show it.
fn irregular_spacing(phrase: &str) -> bool {
    phrase.split_whitespace().collect::<Vec<_>>().join(" ") != phrase
}
/// Numbered positions for review: ✓ confirmed, › current, · pending. No words.
fn word_grid(count: usize, current: usize) -> String {
    (0..count)
        .map(|i| {
            let mark = match i.cmp(&current) {
                std::cmp::Ordering::Less => "✓",
                std::cmp::Ordering::Equal => "›",
                std::cmp::Ordering::Greater => "·",
            };
            format!("{:>2}{mark}", i + 1)
        })
        .collect::<Vec<_>>()
        .chunks(6)
        .map(|row| row.join("  "))
        .collect::<Vec<_>>()
        .join("\n")
}
/// The raw value of row `i` (0 is the title).
fn value_of(draft: &Draft, i: usize) -> String {
    if i == 0 {
        draft.envelope.item.summary.label.clone()
    } else {
        // Raw bytes: the caret is a byte offset into exactly this value.
        draft.envelope.item.fields[&draft.keys[i - 1]].clone()
    }
}
/// A single-line view of `value` that always contains the caret at `cursor`
/// (a byte offset on a grapheme boundary), marking hidden text with `…`.
pub fn caret_window(value: &str, cursor: usize, width: usize) -> String {
    let cursor = cursor.min(value.len());
    let cells = |s: &str| unicode_width::UnicodeWidthStr::width(s);
    let before: Vec<String> = value[..cursor].graphemes(true).map(display_safe).collect();
    let after: Vec<String> = value[cursor..].graphemes(true).map(display_safe).collect();
    let total = before
        .iter()
        .chain(after.iter())
        .map(|g| cells(g))
        .sum::<usize>()
        + 1;
    if total <= width || width < 8 {
        return format!("{}▏{}", before.concat(), after.concat());
    }
    // Room for the caret and both ellipses; prefer context after the caret.
    let budget = width.saturating_sub(3);
    let mut left = Vec::new();
    let mut used = 0;
    for g in before.iter().rev() {
        let n = cells(g);
        if used + n > budget.saturating_sub(budget / 3) {
            break;
        }
        used += n;
        left.push(g.as_str());
    }
    left.reverse();
    let mut right = String::new();
    for g in &after {
        let n = cells(g);
        if used + n > budget {
            break;
        }
        used += n;
        right.push_str(g);
    }
    let trimmed_left = left.len() < before.len();
    let trimmed_right = right.len() < after.concat().len();
    format!(
        "{}{}▏{}{}",
        if trimmed_left { "…" } else { "" },
        left.concat(),
        right,
        if trimmed_right { "…" } else { "" }
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    fn key(d: &mut Draft, code: KeyCode) -> Intent {
        d.key(KeyEvent::new(code, KeyModifiers::NONE))
    }
    fn replace(d: &mut Draft, value: &str) {
        d.key(KeyEvent::new(KeyCode::Char('u'), KeyModifiers::CONTROL));
        d.paste(value);
    }
    fn render(d: &mut Draft, width: u16, height: u16) -> String {
        crate::surface::snapshot(width, height, |f| d.draw(f, f.area(), Theme::new()))
    }
    fn login() -> Draft {
        let mut d = Draft::create(Category::Password).unwrap();
        replace(&mut d, "Synthetic");
        d.move_row(2);
        replace(&mut d, "synthetic-secret");
        d
    }
    #[test]
    fn caret_window_keeps_the_caret_visible_in_long_values() {
        let value = "abcdefghijklmnopqrstuvwxyz0123456789";
        assert_eq!(caret_window("short", 2, 40), "sh▏ort");
        let start = caret_window(value, 0, 16);
        assert!(start.starts_with('▏') && start.ends_with('…'));
        let end = caret_window(value, value.len(), 16);
        assert!(end.starts_with('…') && end.ends_with("789▏"));
        let middle = caret_window(value, 18, 16);
        assert!(middle.starts_with('…') && middle.ends_with('…') && middle.contains("qr▏st"));
        for cursor in [0, 5, 18, 36] {
            assert!(
                unicode_width::UnicodeWidthStr::width(caret_window(value, cursor, 16).as_str())
                    <= 16
            );
        }
        let wide = "👩🏽‍💻".repeat(20);
        let window = caret_window(&wide, wide.len(), 16);
        assert!(
            unicode_width::UnicodeWidthStr::width(window.as_str()) <= 16 && window.ends_with('▏')
        );
    }
    #[test]
    fn long_notes_scroll_to_keep_the_caret_visible() {
        let mut d = Draft::create(Category::SecureNote).unwrap();
        d.move_row(1);
        replace(
            &mut d,
            &(0..40)
                .map(|i| format!("synthetic line {i}"))
                .collect::<Vec<_>>()
                .join("\n"),
        );
        key(&mut d, KeyCode::Enter);
        key(&mut d, KeyCode::End);
        let screen = render(&mut d, 60, 20);
        assert!(
            screen.contains("synthetic line 39"),
            "caret line is visible"
        );
        assert!(
            !screen.contains("synthetic line 0 "),
            "earlier lines scroll away"
        );
    }
    #[test]
    fn category_forms_keep_optional_values_out_of_new_records() {
        for category in [
            Category::Password,
            Category::ApiKey,
            Category::SecureNote,
            Category::CreditCard,
            Category::WalletRecovery,
            Category::Totp,
            Category::Wifi,
            Category::RecoveryCode,
        ] {
            let d = Draft::create(category).unwrap();
            assert!(d.creating);
            assert!(d.candidate().fields.values().all(|v| !v.is_empty()));
        }
        assert!(Draft::create(Category::Passkey).is_none());
        assert!(Draft::create(Category::Deleted).is_none());
    }
    #[test]
    fn legacy_fields_do_not_acquire_new_requirements_or_defaults_on_edit() {
        for category in [Category::Password, Category::Totp, Category::WalletRecovery] {
            let mut record = Draft::create(category).unwrap().candidate();
            record.summary.label = "Synthetic legacy".into();
            record.fields = BTreeMap::from([("value".into(), "synthetic-opaque-value".into())]);
            record.field_types.clear();
            let mut d = Draft::new(Envelope {
                item: record.clone(),
                revision: "legacy".into(),
            })
            .unwrap();
            assert!(!d.dirty());
            assert_eq!(d.candidate().fields, record.fields);
            replace(&mut d, "Renamed");
            assert!(matches!(d.validate(), Intent::Validate));
            assert_eq!(d.candidate().fields, record.fields);
            assert_eq!(d.candidate().field_types, record.field_types);
        }
    }
    #[test]
    fn exact_unicode_and_multiline_bytes_survive_editing_and_caret_deletion() {
        let mut d = Draft::create(Category::SecureNote).unwrap();
        d.move_row(1);
        replace(&mut d, "first\n cafe\u{301}\t👩🏽‍💻");
        key(&mut d, KeyCode::Backspace);
        assert_eq!(d.value(), "first\n cafe\u{301}\t");
        key(&mut d, KeyCode::Home);
        d.paste("前");
        assert_eq!(d.candidate().fields["value"], "前first\n cafe\u{301}\t");
        assert!(render(&mut d, 60, 20).contains("first"));
    }
    #[test]
    fn rejected_paste_cannot_be_cleared_by_editing_a_different_field() {
        let mut d = login();
        d.paste(&"x".repeat(16385));
        d.move_row(0);
        replace(&mut d, "Other title");
        assert!(matches!(d.validate(), Intent::None));
        assert_eq!(d.key_name(), Some("password"));
        assert_eq!(d.value(), "synthetic-secret");
        replace(&mut d, "corrected");
        assert!(matches!(d.validate(), Intent::Validate));
    }
    #[test]
    fn save_and_discard_require_visible_explicit_confirmation_and_reject_paste() {
        let mut d = login();
        assert!(matches!(d.validate(), Intent::Validate));
        d.validated("00000000-0000-0000-0000-000000000100".into());
        assert!(matches!(key(&mut d, KeyCode::Char('y')), Intent::None));
        render(&mut d, 60, 20);
        d.paste("y\n");
        assert_eq!(d.value(), "synthetic-secret");
        assert!(matches!(key(&mut d, KeyCode::Char('y')), Intent::Save));
        key(&mut d, KeyCode::Esc);
        assert!(d.discard);
        render(&mut d, 50, 5);
        assert!(matches!(key(&mut d, KeyCode::Enter), Intent::None));
        render(&mut d, 60, 20);
        assert!(matches!(key(&mut d, KeyCode::Enter), Intent::Cancel));
    }
    #[test]
    fn protected_custom_notes_never_use_the_plaintext_multiline_editor() {
        let mut d = login();
        d.move_row(4);
        d.envelope
            .item
            .field_types
            .insert("notes".into(), FieldType::Password);
        replace(&mut d, "synthetic-protected-notes\nsecond line");
        assert!(!render(&mut d, 60, 20).contains("synthetic-protected-notes"));
    }
    #[test]
    fn existing_metadata_empty_fields_attachments_and_identity_are_preserved() {
        let mut record = login().candidate();
        record.fields.insert("custom".into(), String::new());
        record.fields.insert(
            "attachment".into(),
            "opaque-native-attachment-reference".into(),
        );
        record
            .field_types
            .insert("attachment".into(), FieldType::Attachment);
        record
            .metadata
            .insert("future".into(), serde_json::json!({"opaque":[true,1]}));
        record.tags = vec!["retain".into()];
        let mut d = Draft::new(Envelope {
            item: record.clone(),
            revision: "original".into(),
        })
        .unwrap();
        replace(&mut d, "New label");
        let saved = d.candidate();
        assert_eq!(saved.fields, record.fields);
        assert_eq!(saved.tags, record.tags);
        assert_eq!(saved.metadata, record.metadata);
        assert_eq!(saved.summary.id, record.summary.id);
        assert_eq!(d.envelope.revision, "original");
    }
    #[test]
    fn wallet_review_is_per_word_and_never_normalizes_or_generates_material() {
        let mut d = Draft::create(Category::WalletRecovery).unwrap();
        replace(&mut d, "Synthetic wallet");
        d.move_row(1);
        replace(&mut d, "  alpha\tbe\u{301}ta\n gamma ");
        key(&mut d, KeyCode::Esc);
        key(&mut d, KeyCode::Char('g'));
        assert!(d.generator.is_none());
        assert!(matches!(d.validate(), Intent::None));
        render(&mut d, 60, 5);
        assert!(matches!(key(&mut d, KeyCode::Char('r')), Intent::None));
        assert!(d.revealed.is_none());
        for _ in 0..3 {
            render(&mut d, 60, 20);
            key(&mut d, KeyCode::Char('r'));
            render(&mut d, 60, 20);
            key(&mut d, KeyCode::Enter);
        }
        assert_eq!(
            d.candidate().fields["recoveryPhrase"],
            "  alpha\tbe\u{301}ta\n gamma "
        );
        assert!(matches!(d.validate(), Intent::Validate));
    }
    #[test]
    fn new_entries_take_typed_text_and_tab_keeps_editing() {
        let mut d = Draft::create(Category::Wifi).unwrap();
        let typing = |d: &mut Draft, text: &str| {
            for c in text.chars() {
                key(d, KeyCode::Char(c));
            }
        };
        typing(&mut d, "Home Wi-Fi");
        assert_eq!(d.envelope.item.summary.label, "Home Wi-Fi");
        assert!(
            d.choosing_type.is_none() && d.adding.is_none(),
            "letters are text, not commands"
        );
        key(&mut d, KeyCode::Tab);
        typing(&mut d, "Synthetic Net");
        assert_eq!(d.envelope.item.fields["ssid"], "Synthetic Net");
        key(&mut d, KeyCode::BackTab);
        typing(&mut d, "!");
        assert_eq!(d.envelope.item.summary.label, "Home Wi-Fi!");
        key(&mut d, KeyCode::Esc);
        assert!(!d.editing, "Esc leaves edit mode");
        key(&mut d, KeyCode::Char('a'));
        assert!(d.adding.is_some(), "single-key commands work after Esc");
        let mut existing = Draft::create(Category::Password).unwrap();
        existing.creating = false;
        existing.editing = false;
        key(&mut existing, KeyCode::Char('a'));
        assert!(
            existing.adding.is_some(),
            "an existing entry starts outside edit mode"
        );
    }
    // Public BIP-39 test vectors only (never real wallet material).
    const VALID: &str = "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about";
    #[test]
    fn phrase_status_reports_format_evidence_without_words() {
        assert_eq!(
            phrase_status(VALID, ""),
            "12 words · opaque · checksum and language unverified"
        );
        assert_eq!(
            phrase_status(VALID, "opaque"),
            "12 words · opaque · checksum and language unverified"
        );
        assert_eq!(
            phrase_status(VALID, "bip39-english"),
            "12 words · BIP-39 English · checksum valid"
        );
        let checksum = VALID.replace("about", "abandon");
        assert!(phrase_status(&checksum, "bip39-english").ends_with("checksum does not match"));
        let word = VALID.replace("about", "aboutx");
        assert!(phrase_status(&word, "bip39-english").ends_with("not in the English list"));
        assert!(phrase_status("abandon about", "bip39-english").contains("12, 15, 18, 21 or 24"));
        for spaced in [
            format!("{VALID} "),
            VALID.replacen(' ', "  ", 1),
            VALID.to_uppercase(),
        ] {
            let status = phrase_status(&spaced, "bip39-english");
            assert!(status.contains("nothing is rewritten"), "{status}");
            assert!(!status.contains("abandon") && !status.contains("ABANDON"));
        }
        assert!(phrase_status(VALID, "bip39-french").contains("must be bip39-english or opaque"));
        assert_eq!(
            phrase_status("one", ""),
            "1 word · opaque · checksum and language unverified"
        );
        assert!(irregular_spacing(&format!(" {VALID}")) && !irregular_spacing(VALID));
        assert_eq!(phrase_badge(VALID, "bip39-english"), "12 words · BIP-39 ✓");
        assert_eq!(phrase_badge(VALID, ""), "12 words · opaque, unverified");
        assert_eq!(phrase_badge(VALID, "x"), "12 words · unknown format");
        assert_eq!(word_grid(8, 2), " 1✓   2✓   3›   4·   5·   6·\n 7·   8·");
    }
    #[test]
    fn wallet_rows_show_status_but_conceal_words_and_format_is_explicit() {
        let mut d = Draft::create(Category::WalletRecovery).unwrap();
        assert_eq!(d.keys[1], "phraseFormat", "format follows the phrase");
        replace(&mut d, "Synthetic wallet");
        d.move_row(1);
        replace(&mut d, VALID);
        key(&mut d, KeyCode::Esc);
        d.move_row(2);
        replace(&mut d, "bip39-english");
        key(&mut d, KeyCode::Esc);
        let screen = render(&mut d, 100, 30);
        assert!(
            screen.contains("•••••••• · 12 words · BIP-39 ✓"),
            "{screen}"
        );
        assert!(screen.contains("not a 25th word"));
        assert!(!screen.contains("abandon"));
        assert_eq!(d.candidate().fields["recoveryPhrase"], VALID);
        assert_eq!(d.candidate().fields["phraseFormat"], "bip39-english");
        // Review shows the numbered grid and status, still without any word.
        d.wallet_review = Some(("recoveryPhrase".into(), 0));
        let screen = render(&mut d, 100, 30);
        assert!(
            screen.contains(" 1›") && screen.contains("checksum valid"),
            "{screen}"
        );
        assert!(!screen.contains("abandon"));
    }
}
