//! Short-lived owner forms. Only the masked display ever enters the widget tree
//! for secret inputs; raw values have no selection, undo history or clipboard.
use super::{fits, heading, lifecycle, terminal};
use crate::ui::display_safe;
use opentui::{
    input::{KeyCode, KeyEventKind, Modifiers},
    prelude::*,
};
use std::{
    cell::{Cell, RefCell},
    io,
    rc::Rc,
    time::{Duration, Instant, SystemTime},
};
use zeroize::Zeroizing;

pub enum Entrance {
    Unlock,
    Tools,
    Back,
}

pub fn entrance(status: &str) -> io::Result<Entrance> {
    use opentui::widget::FrameBuffer;
    let app = terminal()?;
    let (w, h) = app.size();
    let canvas = FrameBuffer::new(&app, w, h);
    let status = status.to_owned();
    let draw = move |canvas: &FrameBuffer, w: u16, h: u16| {
        canvas
            .width(u32::from(w))
            .height(u32::from(h))
            .draw(|buffer| {
                if w == 0 || h == 0 {
                    return Ok(());
                }
                if buffer.size() != (w.into(), h.into()) {
                    buffer.resize(w.into(), h.into())?;
                }
                let mut frame = crate::surface::Frame::new(buffer, w, h);
                crate::surface::locked(
                    &mut frame,
                    "KeePass vault",
                    &status,
                    if cfg!(windows) {
                        "Enter Unlock   F2 Vault tools   Esc Back   Q Exit"
                    } else {
                        "Enter Unlock   F2 Vault tools   Esc Back   Q Quit"
                    },
                    crate::theme::Theme::load(),
                );
                frame.finish()
            });
    };
    app.root().add(&canvas);
    draw(&canvas, w, h);
    app.on_resize(move |_, w, h| draw(&canvas, w, h));
    let result = Rc::new(Cell::new(Entrance::Back));
    app.on_key_capture({
        let result = result.clone();
        move |cx, key| {
            if key.matches("enter") && fits() {
                result.set(Entrance::Unlock);
            } else if key.matches("f2") && fits() {
                result.set(Entrance::Tools);
            } else if !key.matches("escape") && !key.matches("q") && !key.matches("ctrl+c") {
                return;
            }
            cx.stop_propagation();
            cx.quit();
        }
    });
    lifecycle::run(app)?;
    Ok(result.replace(Entrance::Back))
}

fn guarded(app: &App, lifetime: Duration) -> impl Fn() -> bool + Clone + 'static {
    #[cfg(windows)]
    let lifetime = lifetime.min(crate::theme::idle_timeout());
    let active = Rc::new(Cell::new(true));
    let last_tick = Rc::new(Cell::new(SystemTime::now()));
    let deadline = Instant::now() + lifetime;
    let valid = {
        let (active, last_tick) = (active.clone(), last_tick.clone());
        move || {
            active.get()
                && Instant::now() < deadline
                && last_tick
                    .get()
                    .elapsed()
                    .is_ok_and(|d| d < Duration::from_secs(2))
        }
    };
    app.on_terminal_focus({
        let active = active.clone();
        move |cx, focused| {
            if !focused {
                active.set(false);
                cx.quit();
            }
        }
    });
    app.on_resize({
        let active = active.clone();
        move |cx, _, _| {
            active.set(false);
            cx.quit();
        }
    });
    app.set_interval(Duration::from_millis(100), {
        let valid = valid.clone();
        move |cx| {
            if !valid() {
                active.set(false);
                cx.quit();
            }
            last_tick.set(SystemTime::now());
        }
    });
    valid
}

pub fn input(label: &str, hidden: bool) -> io::Result<Zeroizing<String>> {
    read_input(label, hidden, None).map(|(value, _)| value)
}

pub fn startup_password(title: &str) -> io::Result<(Zeroizing<String>, bool)> {
    read_input("Master password (hidden): ", true, Some(title))
}

fn complete_path(line: &mut String) -> String {
    use std::path::Path;
    if let Some(rest) = line.strip_prefix("~/") {
        if let Some(home) = std::env::var_os("HOME") {
            *line = std::path::PathBuf::from(home)
                .join(rest)
                .display()
                .to_string();
        }
    }
    if line.is_empty() {
        *line = std::env::current_dir()
            .map(|p| format!("{}/", p.display()))
            .unwrap_or_default();
    }
    let (dir, prefix) = line
        .rsplit_once('/')
        .map_or(("./", line.as_str()), |(d, p)| (&line[..d.len() + 1], p));
    let Ok(entries) = Path::new(dir).read_dir() else {
        return "Folder unavailable".into();
    };
    let mut names: Vec<_> = entries
        .flatten()
        .filter_map(|entry| {
            let mut name = entry.file_name().into_string().ok()?;
            if !name.starts_with(prefix)
                || (!prefix.starts_with('.') && name.starts_with('.'))
                || display_safe(&name) != name
            {
                return None;
            }
            if entry.file_type().ok()?.is_dir() {
                name.push('/');
            }
            Some(name)
        })
        .take(12)
        .collect();
    names.sort();
    if names.len() == 1 {
        line.push_str(&names[0][prefix.len()..]);
        return String::new();
    }
    if names.is_empty() {
        "No matches".into()
    } else {
        names.join("   ")
    }
}

fn read_input(
    label: &str,
    hidden: bool,
    vault: Option<&str>,
) -> io::Result<(Zeroizing<String>, bool)> {
    let app = terminal()?;
    let valid = guarded(&app, Duration::from_secs(300));
    let value = Rc::new(RefCell::new(Zeroizing::new(String::new())));
    let submitted = Rc::new(Cell::new(false));
    let exit = Rc::new(Cell::new(false));
    let text = Text::new(&app, "").selectable(false);
    let key_file = Rc::new(Cell::new(false));
    let path_input = !hidden && label.to_lowercase().contains("path");
    let startup = vault.is_some();
    let help = Text::new(
        &app,
        if startup {
            "F3  Include key file"
        } else if path_input {
            "Tab  Complete path"
        } else {
            ""
        },
    )
    .selectable(false);
    let label = display_safe(label);
    let palette = app.theme();
    let prompt = View::new(&app)
        .padding_x(2)
        .padding_y(1)
        .bg(palette.surface)
        .child(&Text::new(
            &app,
            vec![label.clone().fg(palette.accent).bold()],
        ))
        .child(&text)
        .child(&help);
    let (width, height) = app.size();
    let inset = if label.len() < 42 {
        width.saturating_sub(68) / 2
    } else {
        1
    };
    app.root().add(
        &View::new(&app)
            .grow(1.)
            .padding_x(inset)
            .padding_edge(Edge::Top, height.saturating_sub(14) / 3)
            .child(&heading(&app, vault.unwrap_or("Vault")))
            .child(&prompt)
            .child(&Text::new(
                &app,
                "Enter Continue   Esc Cancel   Ctrl-L Lock",
            )),
    );
    let update = {
        let value = value.clone();
        move || {
            let current = value.borrow();
            text.set_text(if hidden {
                if current.is_empty() {
                    "▏".into()
                } else {
                    "••••••••▏".into()
                }
            } else {
                format!("{}▏", display_safe(&current))
            });
        }
    };
    update();
    let append = {
        let (value, update) = (value.clone(), update.clone());
        move |s: &str| -> bool {
            let mut line = value.borrow_mut();
            if line.len() + s.len() > 8192 || s.chars().any(char::is_control) {
                return false;
            }
            line.push_str(s);
            drop(line);
            update();
            true
        }
    };
    let invalid = Rc::new(Cell::new(false));
    app.on_paste({
        let (append, invalid) = (append.clone(), invalid.clone());
        let confirm = label.starts_with("Type ") || label.contains("[y/N]");
        move |cx, paste| {
            if !confirm && !append(paste) {
                invalid.set(true);
                cx.quit();
            }
            cx.stop_propagation();
        }
    });
    app.on_key_capture({
        let key_file = key_file.clone();
        let (value, submitted, exit, invalid, valid) = (
            value.clone(),
            submitted.clone(),
            exit.clone(),
            invalid.clone(),
            valid.clone(),
        );
        move |cx, key| {
            if key.kind == KeyEventKind::Release {
                return;
            }
            if key.matches("ctrl+c") {
                exit.set(true);
                cx.quit();
            } else if !valid()
                || key.matches("escape")
                || key.matches("ctrl+l")
                || key.matches("ctrl+z")
            {
                cx.quit();
            } else if key.matches("f3") && startup {
                key_file.set(!key_file.get());
                help.set_text(if key_file.get() {
                    "F3  ✓ Key file required"
                } else {
                    "F3  Include key file"
                });
            } else if key.matches("tab") && path_input {
                help.set_text(complete_path(&mut value.borrow_mut()));
                update();
            } else if key.matches("enter") && fits() {
                submitted.set(true);
                cx.quit();
            } else if key.matches("backspace") {
                value.borrow_mut().pop();
                update();
            } else if let KeyCode::Char(c) = key.code {
                if (key.modifiers.without_locks() & !Modifiers::SHIFT).is_empty()
                    && !append(c.encode_utf8(&mut [0; 4]))
                {
                    invalid.set(true);
                    cx.quit();
                }
            }
            cx.stop_propagation();
            cx.prevent_default();
        }
    });
    lifecycle::run(app)?;
    if exit.get() {
        return Err(lifecycle::exit());
    }
    if invalid.get() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "Invalid or oversized input; nothing submitted",
        ));
    }
    if !submitted.get() || !valid() {
        return Err(lifecycle::relock());
    }
    let result = std::mem::take(&mut *value.borrow_mut());
    Ok((result, key_file.get()))
}

pub fn message(title: &str, body: &str, reveal: bool) -> io::Result<()> {
    timed_message(
        title,
        body,
        reveal,
        Duration::from_secs(if reveal { 20 } else { 300 }),
    )
}
pub fn timed_message(title: &str, body: &str, reveal: bool, lifetime: Duration) -> io::Result<()> {
    let app = terminal()?;
    let valid = guarded(&app, lifetime);
    let body = body
        .split('\n')
        .map(display_safe)
        .collect::<Vec<_>>()
        .join("\n");
    let text = Text::new(&app, body).selectable(false);
    let scroll = ScrollBox::new(&app).grow(1.).child(&text);
    app.root()
        .add(&heading(&app, title))
        .add(&scroll)
        .add(&Text::new(
            &app,
            if reveal {
                "Any key hides   •   Clears automatically"
            } else {
                "↑↓ Scroll   Enter Continue   Esc Cancel"
            },
        ));
    let accepted = Rc::new(Cell::new(false));
    let quit = Rc::new(Cell::new(false));
    app.on_key_capture({
        let (accepted, quit) = (accepted.clone(), quit.clone());
        move |cx, key| {
            if key.kind == KeyEventKind::Release {
                return;
            }
            if key.matches("ctrl+c") {
                quit.set(true);
            } else if reveal || key.matches("enter") {
                accepted.set(true);
            } else if !key.matches("escape") && !key.matches("ctrl+l") {
                return;
            }
            cx.stop_propagation();
            cx.quit();
        }
    });
    if reveal {
        app.on_mouse(|cx, _| cx.quit());
        app.on_paste(|cx, _| cx.quit());
    }
    scroll.focus();
    lifecycle::run(app)?;
    if quit.get() {
        return Err(lifecycle::exit());
    }
    if !valid() || !accepted.get() {
        return Err(lifecycle::relock());
    }
    Ok(())
}
