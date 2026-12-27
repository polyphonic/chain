use super::{kdbx, prompt, Store, Uuid};
use crate::{
    editor::{Draft, Intent},
    theme::Theme,
    workspace::lifecycle,
};
use chain_engine::{
    policy::Category,
    record::{self, Interchange},
    wire::{Envelope, Record},
};
use crossterm::{
    event::{self, Event, KeyCode, KeyEventKind, KeyModifiers},
    execute,
};
use std::{
    io,
    time::{Duration, Instant, SystemTime},
};

pub(super) enum NewItem {
    Record(Interchange),
    File(kdbx::FileImport),
}

impl NewItem {
    pub(super) fn import(private_key: bool) -> io::Result<Self> {
        let source = prompt(if private_key {
            "Private OpenPGP or OpenSSH file path (up to 16 MiB, original stays in place): "
        } else {
            "File path to store (up to 16 MiB, original stays in place): "
        })?;
        let title = prompt("Title: ")?;
        let file = if private_key {
            kdbx::key_record(&source, &title)?
        } else {
            kdbx::file_record(std::path::Path::new(&source), &title)?
        };
        Ok(Self::File(file))
    }

    pub(super) fn save(
        self,
        store: &mut Store,
        vault: Uuid,
        session: kdbx::Session,
    ) -> io::Result<Uuid> {
        match self {
            Self::Record(record) => super::create_record(store, vault, session, &record),
            Self::File(file) => store.create_file(vault, session, file),
        }
    }
}

pub(super) fn create() -> io::Result<Option<NewItem>> {
    enum Kind {
        Record(Category),
        File,
        Key,
    }
    let mut kinds = crate::workspace::categories(true)
        .into_iter()
        .map(Kind::Record)
        .collect::<Vec<_>>();
    if cfg!(windows) {
        kinds.extend([Kind::File, Kind::Key]);
    }
    let rows = kinds
        .iter()
        .map(|kind| match kind {
            Kind::Record(c) => (crate::browser::category_title(*c).into(), String::new()),
            Kind::File => (
                "Import a file".into(),
                "Keep a copy in this vault · up to 16 MiB".into(),
            ),
            Kind::Key => (
                "Import a private key backup".into(),
                "OpenPGP or OpenSSH · up to 16 MiB".into(),
            ),
        })
        .collect::<Vec<_>>();
    let Some(index) = crate::workspace::menu("New item", &rows, 0)? else {
        return Ok(None);
    };
    let category = match kinds[index] {
        Kind::File => return NewItem::import(false).map(Some),
        Kind::Key => return NewItem::import(true).map(Some),
        Kind::Record(category) => category,
    };
    if category == Category::Passkey {
        return super::records::passkey().map(NewItem::Record).map(Some);
    }
    let draft =
        Draft::create(category).ok_or_else(|| io::Error::other("Choose a supported item type"))?;
    Ok(edit(draft)?.map(NewItem::Record))
}

pub(super) fn existing(item: &record::Item) -> io::Result<Draft> {
    let encoded = zeroize::Zeroizing::new(item.encode());
    let item: Record =
        serde_json::from_str(&encoded).map_err(|_| io::Error::other("Cannot edit this record"))?;
    let revision = item
        .summary
        .revision
        .clone()
        .unwrap_or_else(|| "legacy".into());
    Draft::new(Envelope { item, revision })
        .ok_or_else(|| io::Error::other("This record has no editable form"))
}

fn candidate(draft: &Draft) -> io::Result<Interchange> {
    let encoded = zeroize::Zeroizing::new(draft.candidate().replacement().to_string());
    Interchange::decode(encoded.as_bytes())
        .and_then(|record| record.normalized())
        .map_err(|_| io::Error::other("Check the item fields and required values"))
}

pub(super) fn edit(mut draft: Draft) -> io::Result<Option<Interchange>> {
    let theme = Theme::load();
    let stop = super::TerminalInterrupt::new()?;
    let mut terminal = crate::terminal::Session::new(theme.depth)?;
    execute!(
        io::stdout(),
        event::EnableBracketedPaste,
        event::EnableMouseCapture,
        event::EnableFocusChange
    )?;
    let mut activity = Instant::now();
    let idle = crate::theme::idle_timeout();
    let mut tick = SystemTime::now();
    let began = Instant::now();
    loop {
        if stop.interrupted() {
            return Err(lifecycle::exit());
        }
        if !tick.elapsed().is_ok_and(|d| d < Duration::from_secs(2))
            || activity.elapsed() >= idle
            || began.elapsed() >= Duration::from_secs(3600)
        {
            return Err(lifecycle::relock());
        }
        tick = SystemTime::now();
        let mut size = (0, 0);
        terminal.draw(|frame| {
            let area = frame.area();
            size = (area.width, area.height);
            if area.width < 50 || area.height < 12 {
                draft.conceal();
                frame.paint(crate::surface::TextRows::new("Resize to 50 × 12"), area);
            } else {
                draft.draw(frame, area, theme);
            }
        })?;
        if !event::poll(Duration::from_millis(50))? {
            continue;
        }
        let input = event::read()?;
        if !tick.elapsed().is_ok_and(|d| d < Duration::from_secs(2)) {
            return Err(lifecycle::relock());
        }
        activity = Instant::now();
        match input {
            Event::FocusLost | Event::Resize(_, _) => return Err(lifecycle::relock()),
            Event::Key(key)
                if key.kind != KeyEventKind::Release
                    && key.modifiers.contains(KeyModifiers::CONTROL)
                    && matches!(key.code, KeyCode::Char('c' | 'l' | 'z')) =>
            {
                return Err(if key.code == KeyCode::Char('c') {
                    lifecycle::exit()
                } else {
                    lifecycle::relock()
                });
            }
            _ if size.0 < 50 || size.1 < 12 || crossterm::terminal::size()? != size => continue,
            Event::Paste(text) => draft.paste(&text),
            Event::Mouse(m) if m.kind == event::MouseEventKind::Down(event::MouseButton::Left) => {
                draft.select_at(m.column, m.row)
            }
            Event::Key(key) if key.kind != KeyEventKind::Release => match draft.key(key) {
                Intent::None => (),
                Intent::Cancel => return Ok(None),
                Intent::Save => return candidate(&draft).map(Some),
                Intent::Validate => match candidate(&draft) {
                    Ok(_) => draft.validated(uuid::Uuid::new_v4().to_string()),
                    Err(_) => draft.message = "Check the item fields and required values",
                },
                Intent::Generate(kind, n) => {
                    use chain_engine::generate;
                    let generated = match kind.as_str() {
                        "pin" => generate::pin(n as i64),
                        "passphrase" => generate::passphrase(n as i64, "-"),
                        _ => generate::password(n as i64, true, true),
                    };
                    match generated {
                        Ok(v) => draft.generated(v),
                        Err(_) => draft.message = "Check generator settings",
                    }
                }
                Intent::ParseOtp(uri) => match record::totp_from_uri(&uri) {
                    Ok(p) => {
                        let mut parsed = draft.candidate();
                        parsed.fields = [
                            ("value", p.secret),
                            ("algorithm", p.algorithm.into()),
                            ("digits", p.digits.to_string()),
                            ("period", p.period.to_string()),
                            ("issuer", p.issuer),
                            ("account", p.account),
                        ]
                        .into_iter()
                        .map(|(k, v)| (k.into(), v))
                        .collect();
                        draft.parsed(parsed);
                    }
                    Err(_) => draft.message = "Enter a supported otpauth://totp URI",
                },
            },
            _ => (),
        }
    }
}
