//! A command finder in the shell's scrollback. It can print a manual page,
//! never run an operation, access a vault or construct a shell command.
use crate::theme::{Depth, Theme};
use crate::workspace::lifecycle;
use chain_engine::cli::{
    catalog::{Command, Edition},
    help::{Page, View as HelpView},
};
use opentui::{native::MouseTracking, prelude::*, split::SplitFooter};
use std::{
    cell::{Cell, RefCell},
    ffi::OsString,
    io::{self, IsTerminal, Write},
    rc::Rc,
};

pub fn discover(args: &[OsString]) -> io::Result<bool> {
    let mac = !cfg!(windows) && args.len() == 1 && args[0] == "--mac-command-menu";
    let edition = if mac { Edition::Mac } else { Edition::Portable };
    let interactive = io::stdin().is_terminal()
        && io::stdout().is_terminal()
        && std::env::var("TERM").as_deref() != Ok("dumb");
    let words = if mac {
        vec!["menu".into()]
    } else {
        let Some(words) = args
            .iter()
            .map(|s| s.to_str().map(str::to_owned))
            .collect::<Option<Vec<_>>>()
        else {
            return Ok(false);
        };
        words
    };
    let Some(mut page) = edition
        .help(&words, interactive)
        .map_err(|_| io::Error::other("Unknown command. Try chain help --all."))?
    else {
        return Ok(false);
    };
    if page.view == HelpView::Menu {
        let Some(command) = picker(edition)? else {
            return Ok(true);
        };
        page = Page {
            topic: command.name.into(),
            view: HelpView::Guide,
        };
    }
    let tty = io::stdout().is_terminal();
    let width = if tty {
        crossterm::terminal::size().map_or(80, |s| usize::from(s.0))
    } else {
        80
    };
    let color = tty && Depth::detect(|k| std::env::var(k).ok()) != Depth::None;
    io::stdout().write_all(edition.render(&page, width, color).as_bytes())?;
    Ok(true)
}

// Search vocabulary only. These phrases are never accepted as executable aliases.
fn tasks(edition: Edition, name: &str) -> &'static str {
    match name {
        "tui" => "open browse library vault keepass kdbx demo",
        "search" => "find item login password api key",
        "item create" => "new add save item record secret api key",
        "item inspect" => "show details metadata",
        "item get" => "get read show reveal password api key value field",
        "item edit" => "change update replace",
        "login add" => "new add save password login account username",
        "login list" => "saved passwords",
        "vault list" => "select switch choose change vaults multi-vault multivault uuid",
        "vault create" => "new vault",
        "folder create" => "new project folder",
        "mcp" => "connect agent server tools --db chain_list chain_read chain_audit",
        "agent config" => "setup configure client opencode hermes claude cursor vscode",
        "agent monitor" => "review agent activity receipts",
        "grant list" => "agent permissions access",
        "grant revoke" => "remove access",
        "trash restore" => "undo delete recover item",
        "db recycle-bin restore" | "windows restore" if edition == Edition::Portable => {
            "undo delete recover item recycle bin"
        }
        "totp import" => "add 2fa one time code",
        "backup" => "back up encrypt vault",
        "doctor" => "fix troubleshoot diagnostics",
        _ => "",
    }
}

fn matches(edition: Edition, query: &str) -> Vec<&'static Command> {
    let query = query.trim().to_ascii_lowercase();
    let query = query.strip_prefix("chain ").unwrap_or(&query);
    let mut found = Vec::new();
    for (group, cmd) in edition.commands() {
        if matches!(cmd.name, "menu" | "help")
            || (query.is_empty()
                && (cmd.name.starts_with("record ") || cmd.name.starts_with("secret ")))
        {
            continue;
        }
        let contains_all = |text: &str| query.split_whitespace().all(|word| text.contains(word));
        let score = if cmd.name == query || cmd.shortcut == Some(query) {
            0
        } else if cmd.name.starts_with(query) {
            1
        } else if contains_all(tasks(edition, cmd.name)) || contains_all(cmd.name) {
            2
        } else if contains_all(
            &format!(
                "{} {} {} {} {} {}",
                cmd.name,
                cmd.shortcut.unwrap_or(""),
                tasks(edition, cmd.name),
                group,
                cmd.summary,
                cmd.arguments
            )
            .to_ascii_lowercase(),
        ) {
            3
        } else {
            continue;
        };
        found.push((score, cmd));
    }
    found.sort_by_key(|&(score, _)| score);
    found.into_iter().map(|(_, cmd)| cmd).collect()
}

// The catalog is ASCII. Keep the end of a long option from looking complete
// when the terminal cannot fit its arguments. Enter always prints the full text.
fn clipped(text: String, width: u16) -> String {
    if text.len() <= usize::from(width) {
        return text;
    }
    let prefix: String = text
        .chars()
        .take(usize::from(width.saturating_sub(1)))
        .collect();
    format!("{}…", prefix.trim_end())
}

fn synopsis(cmd: &Command, width: u16) -> String {
    let usage = cmd.usage();
    let limit = width.saturating_sub(2);
    if usage.len() > usize::from(limit) && !cmd.example.is_empty() {
        clipped(cmd.example.to_owned(), limit)
    } else {
        clipped(usage, limit)
    }
}

fn picker(edition: Edition) -> io::Result<Option<&'static Command>> {
    let mut options = AppOptions {
        exit_on_ctrl_c: false,
        copy_on_select: false,
        suspend_on_ctrl_z: false,
        ..Default::default()
    };
    options.host.split_footer = Some(11);
    options.host.terminal.mouse = MouseTracking::Off;
    let app = App::new(options.with_theme(Theme::load().widgets()))
        .map_err(|_| io::Error::other("Cannot open the command menu. Try chain help --all."))?;
    let footer = SplitFooter::of(app.session()).expect("split footer configured");
    #[cfg(unix)]
    lifecycle::bind_suspend(&app);
    let palette = app.theme();
    let title = Text::new(&app, "").height(1).bold().fg(palette.accent);
    let query = Input::new(&app)
        .height(1)
        .max_length(80)
        .placeholder("Type a command or task...");
    let list = Select::new(&app)
        .grow(1.)
        .wrap_selection(false)
        .show_description(false)
        .show_indicator(true)
        .show_scroll_indicator(true)
        .selected_colors(palette.highlight_fg, palette.highlight_bg);
    let preview = Text::new(&app, "").height(1).fg(palette.foreground);
    let keys = Text::new(&app, "").height(1).fg(palette.muted);
    app.root()
        .padding_x(1)
        .add(&title)
        .add(&query)
        .add(&list)
        .add(&preview)
        .add(&keys);
    let visible = Rc::new(RefCell::new(Vec::<&Command>::new()));
    let choice = Rc::new(Cell::new(None));
    let update = {
        let (list, visible, preview) = (list.clone(), visible.clone(), preview.clone());
        move |q: &str, width: u16, selected: usize| {
            let rows = matches(edition, q);
            title.set_text(format!("Chain  /  Commands  ({})", rows.len()));
            keys.set_text(if width < 35 {
                "Enter Help   Esc Close"
            } else if width < 48 {
                "↑↓ Move   Enter Help   Esc Close"
            } else {
                "↑↓ Select    Enter Show help    Esc Close"
            });
            list.options(rows.iter().map(|cmd| {
                let text = if width < 50 {
                    format!("chain {}", cmd.name)
                } else {
                    format!("chain {:<21} {}", cmd.name, cmd.summary)
                };
                clipped(text, width.saturating_sub(7))
            }))
            .select(selected);
            preview.set_text(rows.get(list.selected()).map_or_else(
                || "No matches. Try fewer words.".into(),
                |cmd| synopsis(cmd, width),
            ));
            visible.replace(rows);
        }
    };
    update("", app.size().0, 0);
    let update = Rc::new(update);
    query.on_change({
        let update = update.clone();
        move |cx, q| update(q, cx.app().size().0, 0)
    });
    app.on_resize({
        let (list, query) = (list.clone(), query.clone());
        move |_, width, _| update(&query.value(), width, list.selected())
    });
    list.on_change({
        let visible = visible.clone();
        move |cx, index, _| {
            if let Some(cmd) = visible.borrow().get(index) {
                preview.set_text(synopsis(cmd, cx.app().size().0));
            }
        }
    });
    app.on_key_capture({
        let choice = choice.clone();
        move |cx, key| {
            if key.matches("up") {
                list.perform(SelectAction::MoveUp);
            } else if key.matches("down") {
                list.perform(SelectAction::MoveDown);
            } else if key.matches("pageup") {
                list.perform(SelectAction::PageUp);
            } else if key.matches("pagedown") {
                list.perform(SelectAction::PageDown);
            } else if key.matches("escape") || key.matches("ctrl+c") || key.matches("enter") {
                if key.matches("enter") {
                    let Some(cmd) = visible.borrow().get(list.selected()).copied() else {
                        return;
                    };
                    choice.set(Some(cmd));
                }
                if let Err(error) = footer.leave() {
                    cx.fail(error);
                }
                cx.quit();
            } else {
                return;
            }
            cx.stop_propagation();
            cx.prevent_default();
        }
    });
    query.focus();
    match lifecycle::run(app) {
        Ok(()) => Ok(choice.get()),
        Err(error) if lifecycle::interrupted(&error) => {
            lifecycle::after_lock(error)?;
            Ok(None)
        }
        Err(error) => Err(error),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn task_search_ranks_common_intents_before_incidental_matches() {
        for (query, name) in [
            ("add password", "login add"),
            ("new item", "item create"),
            ("find", "search"),
            ("get value", "item get"),
            ("switch vault", "vault list"),
            ("connect agent", "mcp"),
            ("setup hermes", "agent config"),
            ("agent receipts", "agent monitor"),
            ("agent access", "agent access"),
            ("agent permissions", "grant list"),
            ("undo delete", "trash restore"),
            ("chain LIST", "item list"),
            ("--db", "mcp"),
        ] {
            assert_eq!(matches(Edition::Mac, query)[0].name, name, "{query}");
        }
        assert!(matches(Edition::Portable, "add password").is_empty());
        #[cfg(windows)]
        assert_eq!(
            matches(Edition::Portable, "undo delete")[0].name,
            "db recycle-bin restore"
        );
    }
}
