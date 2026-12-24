use opentui::prelude::App;
use std::io;

#[derive(Debug)]
#[cfg_attr(not(unix), allow(dead_code))]
enum Interrupt {
    Exit,
    Suspend,
    Relock,
}

impl std::fmt::Display for Interrupt {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("Terminal interrupted")
    }
}
impl std::error::Error for Interrupt {}

pub fn interrupted(error: &io::Error) -> bool {
    error.get_ref().is_some_and(|e| e.is::<Interrupt>())
}
pub fn relock() -> io::Error {
    io::Error::new(io::ErrorKind::Interrupted, Interrupt::Relock)
}
pub fn exit() -> io::Error {
    io::Error::new(io::ErrorKind::Interrupted, Interrupt::Exit)
}

/// Called only after the renderer closed and the caller dropped its unlocked state.
pub fn after_lock(error: io::Error) -> io::Result<bool> {
    match error.get_ref().and_then(|e| e.downcast_ref::<Interrupt>()) {
        Some(Interrupt::Exit) => Ok(true),
        Some(Interrupt::Suspend) => {
            #[cfg(unix)]
            signal_hook::low_level::raise(libc::SIGSTOP)?;
            Ok(false)
        }
        Some(Interrupt::Relock) => Ok(false),
        None => Err(error),
    }
}

struct AlternateScreen;

impl Drop for AlternateScreen {
    fn drop(&mut self) {
        let _ = crossterm::execute!(io::stdout(), crossterm::terminal::LeaveAlternateScreen);
    }
}

// Terminal.app prints unsupported capability queries as text. OpenTUI uses
// the cursor report from that same line to place the split footer below it.
// Give setup its own row, even if the previous command omitted a newline.
fn reserve_probe_line(app: &App) -> io::Result<()> {
    use crossterm::terminal::{DisableLineWrap, EnableLineWrap};
    struct RestoreWrap;
    impl Drop for RestoreWrap {
        fn drop(&mut self) {
            let _ = crossterm::execute!(io::stdout(), EnableLineWrap);
        }
    }
    let wrap = RestoreWrap;
    crossterm::execute!(
        io::stdout(),
        crossterm::style::Print("\r\n"),
        DisableLineWrap
    )?;
    // After setup and before the first frame, erase just the reserved line.
    app.set_timeout(std::time::Duration::ZERO, move |cx| {
        drop(wrap);
        if let Err(error) = cx.app().session().write(b"\r\x1b[2K") {
            cx.fail(error);
        }
    });
    Ok(())
}

pub fn run(app: App) -> io::Result<()> {
    #[cfg(unix)]
    let signals = unix::Signals::attach(&app)?;
    let host = &app.options().host;
    if host.split_footer.is_some()
        && std::env::var("TERM_PROGRAM").as_deref() == Ok("Apple_Terminal")
    {
        reserve_probe_line(&app)?;
    }
    // Only full-screen views on Terminal.app need an early switch. Never
    // clear the command menu's scrollback or nest two alternate screens.
    let _screen = if !host.terminal.alternate_screen && host.split_footer.is_none() {
        let guard = AlternateScreen;
        crossterm::execute!(io::stdout(), crossterm::terminal::EnterAlternateScreen)?;
        let mut previous = app.size();
        app.on_resize(move |cx, w, h| {
            // Terminal.app can leave the old margin visible after reflow.
            // Queue the erase before OpenTUI's full repaint, in output order.
            if w < previous.0 || h < previous.1 {
                if let Err(error) = cx.app().session().write(b"\x1b[2J") {
                    cx.fail(error);
                }
            }
            previous = (w, h);
        });
        Some(guard)
    } else {
        None
    };
    let result = app.run().map_err(|_| io::Error::other("Terminal closed"));
    #[cfg(unix)]
    signals.finish()?;
    result
}

#[cfg(unix)]
pub fn bind_suspend(app: &App) {
    app.on_key_capture(|cx, key| {
        if key.matches("ctrl+z") {
            unix::request_suspend();
            cx.stop_propagation();
            cx.prevent_default();
            cx.quit();
        }
    });
}

#[cfg(unix)]
mod unix {
    use super::{io, App, Interrupt};
    use std::{
        mem::MaybeUninit,
        ptr,
        sync::atomic::{AtomicU8, Ordering},
        time::Duration,
    };

    // OpenTUI 0.9 handles job control inside its host. An owner must drop its
    // session before stopping, and a termination must exit the whole program.
    const SIGNALS: [i32; 6] = [
        libc::SIGCONT,
        libc::SIGTSTP,
        libc::SIGINT,
        libc::SIGTERM,
        libc::SIGHUP,
        libc::SIGQUIT,
    ];
    static PENDING: AtomicU8 = AtomicU8::new(0);
    pub(super) fn request_suspend() {
        notify(libc::SIGTSTP);
    }
    extern "C" fn notify(signal: i32) {
        let priority = match signal {
            libc::SIGCONT => 1,
            libc::SIGTSTP => 2,
            _ => 3,
        };
        PENDING.fetch_max(priority, Ordering::Relaxed);
    }

    pub(super) struct Signals(Vec<(i32, libc::sigaction)>);
    impl Signals {
        pub(super) fn attach(app: &App) -> io::Result<Self> {
            let mut saved = Self(Vec::new());
            PENDING.store(0, Ordering::Relaxed);
            for signal in SIGNALS {
                let mut previous = MaybeUninit::uninit();
                // A null action queries the current disposition without changing it.
                if unsafe { libc::sigaction(signal, ptr::null(), previous.as_mut_ptr()) } != 0 {
                    return Err(io::Error::last_os_error());
                }
                saved.0.push((signal, unsafe { previous.assume_init() }));
            }
            // Host::attach installs its handlers inside App::run. This timer
            // runs after setup, before the first frame or user-input dispatch.
            app.set_timeout(Duration::ZERO, |cx| {
                let mut action: libc::sigaction = unsafe { std::mem::zeroed() };
                action.sa_sigaction = notify as *const () as usize;
                unsafe { libc::sigemptyset(&mut action.sa_mask) };
                for signal in SIGNALS {
                    if unsafe { libc::sigaction(signal, &action, ptr::null_mut()) } != 0 {
                        cx.app().fail(io::Error::last_os_error());
                        return;
                    }
                }
            });
            app.set_interval(Duration::from_millis(50), |cx| {
                if PENDING.load(Ordering::Relaxed) != 0 {
                    cx.quit();
                }
            });
            Ok(saved)
        }

        pub(super) fn finish(self) -> io::Result<()> {
            drop(self);
            let reason = match PENDING.swap(0, Ordering::Relaxed) {
                1 => Interrupt::Relock,
                2 => Interrupt::Suspend,
                3 => Interrupt::Exit,
                _ => return Ok(()),
            };
            // Discard any selection made in the same input batch as a signal.
            Err(io::Error::new(io::ErrorKind::Interrupted, reason))
        }
    }
    impl Drop for Signals {
        fn drop(&mut self) {
            for (signal, action) in &self.0 {
                unsafe { libc::sigaction(*signal, action, ptr::null_mut()) };
            }
        }
    }
}
