//! Rust vault terminal, portable CLI and scoped KDBX MCP transport.
#[cfg_attr(not(unix), allow(dead_code))]
mod browser;
mod commands;
#[cfg(unix)]
mod confirmation;
#[cfg_attr(not(unix), allow(dead_code))]
mod editor;
#[cfg(unix)]
mod live;
mod surface;
mod terminal;
#[cfg_attr(not(unix), allow(dead_code))]
mod theme;
mod ui;
mod vaults;
mod workspace;
use crossterm::{
    event::{self, EnableBracketedPaste, EnableFocusChange, EnableMouseCapture},
    execute,
};
use std::{
    io::{self, IsTerminal, Write},
    sync::{
        atomic::{AtomicBool, Ordering},
        Arc,
    },
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};

enum Mode {
    Demo,
    #[cfg(unix)]
    /// The configuration, and whether `--vault` chose the vault explicitly.
    Owner(chain_owner_client::Config, bool),
}
fn file_workspace<T: Default>(mut open: impl FnMut() -> io::Result<T>) -> io::Result<T> {
    loop {
        match open() {
            Err(error) if workspace::lifecycle::interrupted(&error) => {
                if workspace::lifecycle::after_lock(error)? {
                    return Ok(T::default());
                }
            }
            result => return result,
        }
    }
}
fn run() -> io::Result<()> {
    let mut args: Vec<_> = std::env::args_os().skip(1).collect();
    #[cfg(windows)]
    if std::env::var_os("CHAIN_GIT_SIGN").is_some() {
        return vaults::command::git_helper(&args);
    }
    #[cfg(windows)]
    if std::env::var_os("CHAIN_SSH_PROMPT").is_some() {
        return vaults::command::ssh_prompt(&args);
    }
    if args.len() == 1 && (args[0] == "--version" || args[0] == "-V") {
        print!("{}", chain_engine::cli::VERSION);
        return Ok(());
    }
    if commands::discover(&args)? {
        return Ok(());
    }
    #[cfg(windows)]
    if args.starts_with(&["git".into(), "commit".into()]) {
        return vaults::command::commit(&args[2..]);
    }
    #[cfg(windows)]
    if args.first().is_some_and(|word| word == "git") {
        return vaults::command::git_agent(&args[1..]);
    }
    #[cfg(windows)]
    if args.first().is_some_and(|word| word == "agent") {
        return vaults::agent::command(&args[1..]);
    }
    #[cfg(windows)]
    if args.starts_with(&["key".into(), "discover".into()]) {
        return vaults::command::discover(&args[2..]);
    }
    #[cfg(windows)]
    if args.first().is_some_and(|a| a == "key")
        && args.get(1).is_some_and(|a| {
            a == "link"
                || a == "unlink"
                || (a == "list" && args[2..].iter().any(|s| s == "--links"))
        })
    {
        return vaults::command::signer(&args[1..]);
    }
    #[cfg(windows)]
    if args.starts_with(&["key".into(), "sign".into()]) {
        return vaults::command::sign(&args[2..]);
    }
    #[cfg(windows)]
    if args.starts_with(&["key".into(), "aws-process".into()]) {
        return vaults::command::aws_process(&args[2..]);
    }
    #[cfg(windows)]
    if args.starts_with(&["key".into(), "ssh-add".into()]) {
        return vaults::command::ssh_add(&args[2..]);
    }
    if args.first().is_some_and(|word| word == "vault") {
        return vaults::aliases::command(&args);
    }
    if args
        .first()
        .is_some_and(|word| word == "agent" || word == "mcp")
    {
        return vaults::sharing::launch(&args);
    }
    if let Some(file) = args
        .iter()
        .map(|arg| arg.to_str().map(String::from))
        .collect::<Option<Vec<_>>>()
        .and_then(|argv| chain_engine::cli::kdbx::file_args(&argv))
    {
        return vaults::command::run(
            &file
                .into_iter()
                .map(std::ffi::OsString::from)
                .collect::<Vec<_>>(),
        );
    }
    if args.first().is_some_and(|word| word == "generate") {
        return vaults::command::generate(&args[1..]);
    }
    if args.len() >= 2
        && args[0] == "engine"
        && args[1] == "self-test"
        && (args.len() == 2 || (args.len() == 3 && args[2] == "--require-rust"))
    {
        if !chain_engine::self_test() {
            return Err(io::Error::other("Engine self-test failed"));
        }
        println!(
            r#"{{"engine":"rust","abi":{},"operation":"totp","vectors":18,"passed":true}}"#,
            chain_engine::ABI_VERSION
        );
        return Ok(());
    }
    let startup = args.is_empty() || args.first().is_some_and(|s| s == "--startup");
    if args.first().is_some_and(|s| s == "tui") {
        args.remove(0);
        if args.first().is_some_and(|s| s == "--db") {
            let selector = args
                .get(1)
                .filter(|_| args.len() == 2)
                .and_then(|s| s.to_str())
                .ok_or_else(|| io::Error::other("Usage: chain tui --db UUID|ALIAS"))?;
            if !file_workspace(|| vaults::registered(selector))? {
                return Ok(());
            }
            args = vec!["--vaults".into()];
        }
    }
    if args.first().is_some_and(|a| a == "--kdbx") && args.len() == 2 {
        if !file_workspace(|| vaults::explicit(std::path::Path::new(&args[1])))? {
            return Ok(());
        }
        args = vec!["--vaults".into()];
    }
    // File managers launch the selected application with a single document path.
    if let [file] = &args[..] {
        let path = std::path::Path::new(file);
        if path
            .extension()
            .is_some_and(|ext| ext.eq_ignore_ascii_case("kdbx"))
        {
            if !file_workspace(|| vaults::explicit(path))? {
                return Ok(());
            }
            args = vec!["--vaults".into()];
        }
    }
    if args.is_empty() {
        args.push(if startup { "--startup" } else { "--vaults" }.into());
    }
    if !io::stdin().is_terminal() || !io::stdout().is_terminal() {
        return Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "chain: terminalRequired; Chain requires an interactive terminal",
        ));
    }
    let stop = Arc::new(AtomicBool::new(false));
    #[cfg(unix)]
    for signal in [
        signal_hook::consts::SIGTERM,
        signal_hook::consts::SIGHUP,
        signal_hook::consts::SIGINT,
        signal_hook::consts::SIGQUIT,
    ] {
        signal_hook::flag::register(signal, Arc::clone(&stop))?;
    }
    // Suspension (kill -TSTP, or a job-control stop) restores the terminal
    // first, so the shell is usable, and locks any owner session.
    #[cfg(unix)]
    let suspend = Arc::new(AtomicBool::new(false));
    #[cfg(unix)]
    signal_hook::flag::register(signal_hook::consts::SIGTSTP, Arc::clone(&suspend))?;
    loop {
        let manager = args[0] == "--vaults" || args[0] == "--startup";
        let selected = if manager {
            let Some(selected) = file_workspace(|| {
                let selected = vaults::run(&args);
                args[0] = "--vaults".into();
                selected
            })?
            else {
                return Ok(());
            };
            selected
        } else {
            args.clone()
        };
        #[cfg(unix)]
        let mut auto_unlock = manager && selected.first().is_some_and(|v| v == "--auto-unlock");
        #[cfg(unix)]
        let selected = &selected[usize::from(auto_unlock)..];
        #[cfg(not(unix))]
        let selected = selected.as_slice();
        let config = configuration(selected)?;
        // Install cleanup before initialization, including partially successful setup.
        let depth = theme::Depth::detect(|key| std::env::var(key).ok());
        let start_terminal = || -> io::Result<terminal::Session> {
            let session = terminal::Session::new(depth)?;
            execute!(
                io::stdout(),
                EnableBracketedPaste,
                EnableMouseCapture,
                EnableFocusChange
            )?;
            Ok(session)
        };
        let mut session = start_terminal()?;
        let demo = matches!(config, Mode::Demo)
            .then(|| std::rc::Rc::new(std::cell::RefCell::new(ui::App::demo())));
        #[cfg(unix)]
        let mut owner = match config {
            Mode::Demo => None,
            Mode::Owner(config, explicit) => {
                // The helper refuses a data folder others can read; repair our own.
                theme::secure_data_folder();
                let mut app = live::App::new(config);
                if !explicit {
                    app.use_remembered_vault();
                }
                if auto_unlock {
                    app.start(false);
                }
                Some(std::rc::Rc::new(std::cell::RefCell::new(app)))
            }
        };
        let reopen_manager = loop {
            // The upstream dev-tty reader returns on terminal errors instead of
            // spinning inside its Mio read loop. Check hangup before any new draw.
            if stop.load(Ordering::Relaxed)
                || !io::stdin().is_terminal()
                || !io::stdout().is_terminal()
            {
                break false;
            }
            #[cfg(unix)]
            if suspend.swap(false, Ordering::Relaxed) {
                if let Some(app) = &demo {
                    app.borrow_mut().lock();
                }
                if let Some(app) = &mut owner {
                    app.borrow_mut()
                        .lock("Locked while suspended. Enter to unlock.");
                }
                terminal::suspend()?;
                session.invalidate();
            }
            if let Some(app) = &demo {
                if app.borrow().unlocked() {
                    drop(session);
                    let quit = workspace::session::run(app.clone()).or_else(|error| {
                        app.borrow_mut().lock();
                        workspace::lifecycle::after_lock(error)
                    })?;
                    if quit {
                        return Ok(());
                    }
                    session = start_terminal()?;
                }
            }
            #[cfg(unix)]
            if let Some(app) = &mut owner {
                let now = Instant::now();
                let mut live = app.borrow_mut();
                live.tick(now);
                live.poll(now);
                if auto_unlock {
                    if let Some(error) = live.startup_error() {
                        drop(live);
                        drop(session);
                        drop(owner.take());
                        use chain_owner_client::Failure;
                        if error != Failure::Cancelled.message()
                            && error != Failure::Locked.message()
                        {
                            file_workspace(|| workspace::dialog::message("Unlock", error, false))?;
                        }
                        break true;
                    }
                }
                if live.take_library_request() {
                    auto_unlock = false;
                    drop(live);
                    drop(session);
                    let quit = workspace::session::run(app.clone()).or_else(|error| {
                        app.borrow_mut().lock("Vault locked. Enter to unlock.");
                        workspace::lifecycle::after_lock(error)
                    })?;
                    if app.borrow().manager_requested {
                        break true;
                    }
                    if quit {
                        return Ok(());
                    }
                    session = start_terminal()?;
                }
            }
            let seconds = SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap_or_default()
                .as_secs();
            session.draw(|frame| {
                if let Some(app) = &demo {
                    app.borrow_mut().draw(frame, seconds);
                }
                #[cfg(unix)]
                if let Some(app) = &mut owner {
                    app.borrow_mut().draw(frame);
                }
            })?;
            if stop.load(Ordering::Relaxed) {
                break false;
            }
            // One bounded event loop. Countdown/reveal expiry never reads storage.
            if event::poll(Duration::from_millis(50))? {
                let event = event::read()?;
                let quit = if let Some(app) = &demo {
                    app.borrow_mut().event(event, Instant::now())
                } else {
                    #[cfg(unix)]
                    {
                        owner
                            .as_mut()
                            .expect("selected mode")
                            .borrow_mut()
                            .event(event, Instant::now())
                    }
                    #[cfg(not(unix))]
                    {
                        unreachable!("only demo mode is supported on this platform")
                    }
                };
                if quit {
                    #[cfg(unix)]
                    if owner
                        .as_ref()
                        .is_some_and(|app| app.borrow().manager_requested)
                    {
                        break true;
                    }
                    break false;
                }
            }
        };
        if reopen_manager {
            if !manager {
                args = vec!["--vaults".into()];
            }
            continue;
        }
        #[cfg(unix)]
        if let Some(app) = &mut owner {
            app.borrow_mut().lock("Closed.");
        }
        return Ok(());
    }
}
fn configuration(args: &[std::ffi::OsString]) -> io::Result<Mode> {
    let invalid = || {
        io::Error::new(
            io::ErrorKind::InvalidInput,
            if cfg!(windows) {
                "Usage: chain-tui.exe tui [--demo | --kdbx FILE]. See chain-tui.exe help --all."
            } else if cfg!(target_os = "linux") {
                "Unknown command. Try chain help --all or chain tui --demo."
            } else {
                "Usage: chain-tui --demo OR --live --helper /absolute/path/to/signed/chain [--vault UUID|ALIAS]"
            },
        )
    };
    if args.len() == 1 && args[0] == "--demo" {
        return Ok(Mode::Demo);
    }
    if cfg!(target_os = "linux")
        || !matches!(args.len(), 3 | 5 | 7)
        || args[0] != "--live"
        || args[1] != "--helper"
    {
        return Err(invalid());
    }
    #[cfg(not(unix))]
    return Err(io::Error::new(
        io::ErrorKind::Unsupported,
        "Native owner integration is not available on this platform",
    ));
    #[cfg(unix)]
    {
        let vault = if args.len() >= 5 {
            if args[3] != "--vault" {
                return Err(invalid());
            }
            args[4].to_str().ok_or_else(invalid)?.to_owned()
        } else {
            "00000000-0000-0000-0000-000000000002".into()
        };
        let config = chain_owner_client::Config {
            helper: args[2].clone().into(),
            vault,
            create: if args.len() == 7 && args[5] == "--create-vault" {
                Some(args[6].to_str().ok_or_else(invalid)?.to_owned())
            } else if args.len() == 7 {
                return Err(invalid());
            } else {
                None
            },
        };
        // Creation takes a freshly allocated ID. Never reinterpret an existing
        // alias as a request to initialize a missing Keychain vault.
        #[cfg(target_os = "macos")]
        let config = if config.create.is_none() && !chain_engine::wire::valid_uuid(&config.vault) {
            let helper = config.helper.canonicalize()?;
            if !config.helper.is_absolute() {
                return Err(invalid());
            }
            chain_owner_client::Config {
                vault: vaults::aliases::keychain(&helper, &config.vault)?,
                helper,
                create: None,
            }
        } else {
            config
        };
        config.validate().map_err(|_| invalid())?;
        Ok(Mode::Owner(config, args.len() >= 5))
    }
}
fn main() -> std::process::ExitCode {
    match run() {
        Ok(()) => std::process::ExitCode::SUCCESS,
        Err(error) => {
            let _ = writeln!(io::stderr(), "{error}");
            std::process::ExitCode::FAILURE
        }
    }
}
