//! The home screen owns only registration metadata. Never unlock on selection,
//! mouse hover, or as a consequence of setting the startup preference.
use super::{Location, Store};
use crate::{
    theme::{Theme, PRESETS},
    ui::display_safe,
    workspace::{self, lifecycle},
};
use opentui::prelude::*;
use std::{
    cell::{Cell, RefCell},
    io,
    rc::Rc,
};

struct Tile {
    tab: usize,
    command: String,
    title: String,
    subtitle: String,
    note: String,
    id: Option<uuid::Uuid>,
}

fn tiles(store: &Store, apple: bool, mac_default: Option<uuid::Uuid>) -> Vec<Tile> {
    let mut rows = vec![];
    let aliases = super::aliases::display(store).unwrap_or_default();
    for (i, e) in store.catalog.entries.iter().enumerate() {
        let backend = match e.location {
            Location::Kdbx { .. } => "KeePass",
            Location::AppleKeychain { .. } => "Apple Keychain",
        };
        let suffix = match (
            Some(e.id) == store.catalog.startup,
            Some(e.id) == mac_default,
        ) {
            (true, true) => "  ·  Terminal and Mac default",
            (true, false) => "  ·  Terminal default",
            (false, true) => "  ·  Mac default",
            _ => "",
        };
        rows.push(Tile {
            tab: 0,
            command: (i + 1).to_string(),
            title: display_safe(&e.name),
            subtitle: match aliases.get(&super::aliases::key(e)) {
                Some(alias) => format!("{backend}{suffix}  ·  Alias: {alias}"),
                None => format!("{backend}{suffix}"),
            },
            note: display_safe(&e.location_label()),
            id: Some(e.id),
        });
    }
    let mut add = |tab, command: &str, title: &str, subtitle: &str, note: &str| {
        rows.push(Tile {
            tab,
            command: command.into(),
            title: title.into(),
            subtitle: subtitle.into(),
            note: note.into(),
            id: None,
        })
    };
    if apple {
        add(1,"i","Create in iCloud Drive","KeePass  ·  Recommended","Save an encrypted .kdbx in the Chain folder. Files up to 16 MiB each, 128 MiB per vault.");
        add(1,"a","Add Apple Keychain vault","Use Touch ID or Mac password","Sync eligible items through iCloud Keychain. Files and keys up to 16 KiB each. Apple Passwords stays separate.");
    }
    add(
        1,
        "o",
        "Open a KeePass file",
        "Register an existing .kdbx",
        "Choose a vault on this device or in a synced folder. Chain remembers its location.",
    );
    #[cfg(any(target_os = "macos", windows))]
    add(2, "general", "General", "Security  ·  Clipboard", "Choose when an idle library locks. Copied secrets clear after 30 seconds or sooner when a code expires.");
    #[cfg(all(unix, not(target_os = "macos")))]
    add(2, "general", "General", "Security", "Choose when an idle library locks.");
    add(
        2,
        "appearance",
        "Appearance",
        "18K  ·  999",
        "Choose a theme and a system, light or dark appearance.",
    );
    add(
        2,
        "vaults",
        "Vaults",
        "Startup  ·  Locations",
        "Manage the opening vault, refresh the list or locate a moved file.",
    );
    if apple {
        add(2,"autofill","AutoFill","macOS settings","Open AutoFill & Passwords in System Settings. The Chain provider requires the full app.");
        add(2,"openpgp","OpenPGP signing","GnuPG  ·  Git","Find a signing key, link it to a Keychain vault on this Mac or sign staged changes. GnuPG keeps the private key.");
    }
    add(2,"import","Import","Transfer  ·  Recovery","Copy between vaults or restore a backup. To import a CSV, open the destination vault and press F2.");
    add(
        2,
        "agents",
        "Agents",
        "Permissions and sharing",
        "Open the intended vault first. Use F2 to review access or open a sharing window.",
    );
    if !apple {
        add(
            1,
            "c",
            "Create a KeePass vault",
            "Local or synced folder",
            "Protect the file with your master password. Files up to 16 MiB each, 128 MiB per vault.",
        );
    } else {
        add(
            1,
            "c",
            "Create a KeePass vault by path",
            "Advanced  ·  Local or synced folder",
            "Enter a destination or open the picker. Files up to 16 MiB each, 128 MiB per vault.",
        );
    }
    // Keep vault maintenance discoverable through the global search.
    add(
        3,
        "l",
        "Locate a moved file",
        "Vaults",
        "Reconnect a registered vault.",
    );
    add(
        3,
        "r",
        "Restore an encrypted copy",
        "Import",
        "Create a separate vault.",
    );
    add(
        3,
        "x",
        "Copy between vaults",
        "Import",
        "Choose the source and destination.",
    );
    if apple {
        add(
            3,
            "d",
            "Refresh Apple vaults",
            "Vaults",
            "Include removed registrations.",
        );
    }
    rows
}

pub(super) fn preferences(action: String, apple: bool) -> io::Result<Option<String>> {
    let (title, choices) = match action.as_str() {
        #[cfg(any(unix, windows))]
        "general" => {
            let times = crate::theme::IDLE_CHOICES;
            let current = crate::theme::idle_timeout().as_secs();
            let rows: Vec<_> = times
                .iter()
                .map(|&n| {
                    (
                        if n == 3600 {
                            "1 hour".into()
                        } else {
                            format!("{} min", n / 60)
                        },
                        if current == n {
                            "Current".into()
                        } else {
                            String::new()
                        },
                    )
                })
                .collect();
            if let Some(i) = workspace::menu(
                "General · Lock after inactivity",
                &rows,
                times.iter().position(|&n| n == current).unwrap_or(2),
            )? {
                if !crate::theme::set_idle_timeout(times[i]) {
                    return Err(io::Error::other("Could not save the lock time"));
                }
            }
            return Ok(None);
        }
        "vaults" => {
            let mut actions = vec![("default", "Opening vault"), ("l", "Locate a moved file")];
            if apple {
                actions.push(("d", "Refresh Apple vaults"));
            }
            ("Vaults", actions)
        }
        "import" => (
            "Import",
            vec![
                ("x", "Copy between vaults"),
                ("r", "Restore an encrypted copy"),
            ],
        ),
        #[cfg(target_os = "macos")]
        "autofill" => {
            std::process::Command::new("/usr/bin/open")
                .arg("x-apple.systempreferences:com.apple.Passwords-Settings.extension")
                .status()?;
            return Ok(None);
        }
        "agents" => {
            workspace::dialog::message("Agents", "Run chain vault list to find the alias. Use chain agent config --db ALIAS --agent NAME --client CLIENT to preview the MCP settings. Open the vault and press F2 for Agent permissions and Open agent sharing window. Locking closes the session.", false)?;
            return Ok(None);
        }
        _ => return Ok(Some(action)),
    };
    let rows = choices
        .iter()
        .map(|(_, label)| (label.to_string(), String::new()))
        .collect::<Vec<_>>();
    Ok(workspace::menu(title, &rows, 0)?.map(|i| choices[i].0.to_string()))
}

pub(super) fn choose(
    store: &Store,
    helper: bool,
    files: &[(String, String)],
    mac_default: Option<uuid::Uuid>,
) -> io::Result<String> {
    let app = workspace::terminal()?;
    let palette = app.theme();
    let mut rows = tiles(store, helper && cfg!(target_os = "macos"), mac_default);
    for (i, (name, path)) in files.iter().enumerate() {
        rows.push(Tile {
            tab: 0,
            command: format!("native:{i}"),
            title: display_safe(name),
            subtitle: "KeePass · From Chain on Mac".into(),
            note: display_safe(path),
            id: None,
        });
    }
    let rows = Rc::new(rows);
    let start = usize::from(store.catalog.entries.is_empty() && files.is_empty());
    let selected = store.catalog.selected;
    let default = store.catalog.startup;
    let tabs = TabSelect::new(&app)
        .options(["My vaults", "Add vault", "Settings"])
        .tab_width(15)
        .show_description(false)
        .show_underline(true)
        .select(start);
    let input = Input::new(&app)
        .max_length(128)
        .height(1)
        .placeholder(" /  Find a vault or action");
    let list = Select::new(&app)
        .grow(1.)
        .wrap_selection(false)
        .description_colors(palette.muted, palette.highlight_fg)
        .show_scroll_indicator(true);
    let title = Text::new(&app, "").selectable(false);
    let note = Text::new(&app, "").selectable(false);
    let hint = Text::new(&app, "").height(1);
    let logo = Text::new(
        &app,
        vec!["⣠⣾⣿⣿⠟⣡⣶⣄\n⣿⡿⠟⠁⠈⠻⡿⢋\n⣡⣾⣦⡀⢀⣴⣾⣿\n⠙⠿⢋⣴⣿⣿⡿⠋"
            .fg(palette.accent)
            .bold()],
    );
    let detail = View::new(&app)
        .grow(1.)
        .basis(0)
        .padding(2)
        .gap(1)
        .bg(palette.surface)
        .child(&logo)
        .child(&title)
        .child(&ScrollBox::new(&app).grow(1.).child(&note));
    let main = View::new(&app)
        .row()
        .gap(2)
        .grow(1.)
        .child(&View::new(&app).grow(1.).basis(0).child(&list))
        .child(&detail);
    let page = View::new(&app)
        .grow(1.)
        .padding_x(2)
        .child(&Text::new(
            &app,
            vec![
                "Chain".bold().fg(palette.accent),
                format!("   {} registered", store.catalog.entries.len()).fg(palette.muted),
            ],
        ))
        .child(&tabs)
        .child(&input)
        .child(&main)
        .child(&hint)
        .child(&Text::new(&app, "↑↓ Select   Enter Open   Tab Switch   Esc Back").height(1));
    let small = Text::new(
        &app,
        if cfg!(windows) {
            "Resize to 50 × 12   ·   Q Exit"
        } else {
            "Resize to 50 × 12   ·   Q Quit"
        },
    );
    app.root().add(&page).add(&small);
    let resize_list = list.clone();
    let layout = move |w, h| {
        let ok = w >= 50 && h >= 12;
        page.visible(ok);
        small.visible(!ok);
        detail.visible(w >= 78 && h >= 17);
        logo.visible(h >= 22);
        resize_list.show_description(h >= 17);
    };
    let (w, h) = app.size();
    layout(w, h);
    app.on_resize(move |_, w, h| layout(w, h));
    let indexes = Rc::new(RefCell::new(Vec::<usize>::new()));
    let inspect = {
        let (indexes, rows) = (indexes.clone(), rows.clone());
        move |index: usize| {
            let visible = indexes.borrow();
            let Some(tile) = visible.get(index).map(|&i| &rows[i]) else {
                title.set_text("No vaults here");
                note.set_text("Choose Add vault to create or open a vault.");
                hint.set_text("Tab  Add vault    /  Search");
                return;
            };
            title.set_text(vec![tile.title.clone().bold().fg(palette.accent)]);
            note.set_text(format!("{}\n\n{}", tile.subtitle, tile.note));
            hint.set_text(if let Some(id) = tile.id {
                if Some(id) == default {
                    "D Clear default   R Remove from list"
                } else {
                    "D Set default   R Remove from list"
                }
            } else {
                "← → Tabs   / Search   , Settings"
            });
        }
    };
    let refresh = {
        let (indexes, rows, list, inspect) =
            (indexes.clone(), rows.clone(), list.clone(), inspect.clone());
        move |tab: usize, query: &str| {
            let q = query.to_lowercase();
            let mut visible = indexes.borrow_mut();
            *visible = (0..rows.len())
                .filter(|&i| {
                    if q.is_empty() {
                        rows[i].tab == tab
                    } else {
                        rows[i].title.to_lowercase().contains(&q)
                    }
                })
                .collect();
            let initial = visible
                .iter()
                .position(|&i| q.is_empty() && rows[i].id.is_some() && rows[i].id == selected)
                .unwrap_or(0);
            list.options(
                visible
                    .iter()
                    .map(|&i| (rows[i].title.clone(), rows[i].subtitle.clone())),
            )
            .select(initial);
            drop(visible);
            inspect(initial);
        }
    };
    refresh(start, "");
    list.on_change(move |_, i, _| inspect(i));
    input.on_change({
        let (tabs, refresh) = (tabs.clone(), refresh.clone());
        move |_, q| refresh(tabs.selected(), q)
    });
    tabs.on_change({
        let (input, list, refresh) = (input.clone(), list.clone(), refresh.clone());
        move |_, i, _| {
            input.set_value("");
            refresh(i, "");
            list.focus();
        }
    });
    let result = Rc::new(RefCell::new("q".to_string()));
    let activate = {
        let result = result.clone();
        move |cx: &mut Cx, index: usize, verb: &str| {
            if cx.app().is_quitting()
                || !workspace::fits()
                || crossterm::terminal::size().ok() != Some(cx.app().size())
            {
                return;
            }
            let Some(&i) = indexes.borrow().get(index) else {
                return;
            };
            let tile = &rows[i];
            let command = if verb.is_empty() {
                tile.command.clone()
            } else if let Some(id) = tile.id {
                format!("{verb}:{id}")
            } else {
                return;
            };
            *result.borrow_mut() = command;
            cx.quit();
        }
    };
    list.on_select({
        let activate = activate.clone();
        move |cx, i, _| activate(cx, i, "")
    });
    list.focus();
    app.on_key_capture({
        move |cx, key| {
            if key.matches("ctrl+c") || key.matches("ctrl+l") {
                cx.quit();
            } else if key.matches("escape") && (!input.value().is_empty() || input.is_focused()) {
                input.set_value("");
                refresh(tabs.selected(), "");
                list.focus();
            } else if key.matches("escape") {
                cx.quit();
            } else if input.is_focused() {
                if key.matches("enter") || key.matches("down") {
                    list.focus();
                } else {
                    return;
                }
            } else if key.matches("tab")
                || key.matches("right")
                || key.matches("left")
                || key.matches("shift+tab")
            {
                let next = (tabs.selected()
                    + if key.matches("left") || key.matches("shift+tab") {
                        2
                    } else {
                        1
                    })
                    % 3;
                tabs.select(next);
                input.set_value("");
                refresh(next, "");
                list.focus();
            } else if key.matches("/") || key.matches("ctrl+f") {
                input.focus();
            } else if key.matches("d") {
                activate(cx, list.selected(), "default");
            } else if key.matches("r") {
                activate(cx, list.selected(), "remove");
            } else if key.matches(",") {
                tabs.select(2);
                input.set_value("");
                refresh(2, "");
                list.focus();
            } else if key.matches("q") {
                cx.quit();
            } else {
                return;
            }
            cx.prevent_default();
            cx.stop_propagation();
        }
    });
    lifecycle::run(app)?;
    Ok(result.take())
}

pub(super) fn appearance() -> io::Result<()> {
    let app = workspace::terminal()?;
    let saved = Theme::load();
    let metal = TabSelect::new(&app)
        .options(PRESETS.map(|(name, _)| name))
        .show_description(false)
        .tab_width(15)
        .select(saved.preset);
    let mode = TabSelect::new(&app)
        .options(["System", "Light", "Dark"])
        .show_description(false)
        .tab_width(14)
        .select(saved.mode());
    let preview = Text::new(&app, "");
    let paint = {
        let preview = preview.clone();
        move |accent, mode| {
            let mut current = saved;
            current.preset = accent;
            current.set_mode(mode);
            let palette = current.widgets();
            preview.set_text(vec![
                format!("  ◆  {}   ", PRESETS[current.preset].0)
                    .fg(palette.accent)
                    .bg(palette.surface)
                    .bold(),
                "  Selected item  "
                    .fg(palette.highlight_fg)
                    .bg(palette.highlight_bg),
            ]);
        }
    };
    paint(saved.preset, saved.mode());
    metal.on_change({
        let mode = mode.clone();
        let paint = paint.clone();
        move |_, i, _| paint(i, mode.selected())
    });
    mode.on_change({
        let metal = metal.clone();
        move |_, i, _| paint(metal.selected(), i)
    });
    app.root()
        .add(&workspace::heading(&app, "Appearance"))
        .add(
            &View::new(&app)
                .grow(1.)
                .padding_x(2)
                .child(&Text::new(&app, "Theme"))
                .child(&metal)
                .child(&Text::new(&app, "Appearance"))
                .child(&mode)
                .child(&preview),
        )
        .add(&Text::new(
            &app,
            " Tab Row   ← → Choose   Enter Save   Esc Back",
        ));
    let save = Rc::new(Cell::new(false));
    metal.focus();
    app.on_key_capture({
        let (metal, mode, save) = (metal.clone(), mode.clone(), save.clone());
        move |cx, key| {
            if key.matches("tab") || key.matches("up") || key.matches("down") {
                if metal.is_focused() {
                    mode.focus();
                } else {
                    metal.focus();
                }
            } else if key.matches("enter") && workspace::fits() {
                save.set(true);
                cx.quit();
            } else if key.matches("escape") || key.matches("ctrl+c") {
                cx.quit();
            } else {
                return;
            }
            cx.prevent_default();
            cx.stop_propagation();
        }
    });
    lifecycle::run(app)?;
    if save.get() {
        let mut theme = saved;
        theme.preset = metal.selected();
        theme.set_mode(mode.selected());
        if !theme.save() {
            return Err(io::Error::other("Could not save appearance"));
        }
    }
    Ok(())
}
