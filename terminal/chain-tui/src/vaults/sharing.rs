//! A short-lived, owner-opened field broker. Request traffic has no path to the
//! owner protocol. The stdio client receives neither the database nor its key.
mod output;
#[cfg(windows)]
pub(super) use output::Output as PipeOutput;
mod stdio;
#[cfg(windows)]
pub(crate) use stdio::serve_git;
#[cfg(all(test, windows))]
mod windows_tests;

use chain_engine::mcp::{self, Step};
use chain_vault::{
    access::{ReadApproval, Share},
    display,
};
use crossterm::{
    event::{self, Event, KeyCode, KeyEventKind},
    terminal,
};
use interprocess::local_socket::{prelude::*, ListenerNonblockingMode, ListenerOptions, Name};
use std::{
    io::{self, Read, Write},
    thread,
    time::{Duration, Instant},
};
use uuid::Uuid;
use zeroize::Zeroizing;

const TICK: Duration = Duration::from_millis(12);

pub(crate) fn launch(args: &[std::ffi::OsString]) -> io::Result<()> {
    let invalid = || io::Error::other("Use chain help mcp or chain help agent config.");
    let words = args
        .iter()
        .map(|arg| arg.to_str().map(str::to_owned))
        .collect::<Option<Vec<_>>>()
        .ok_or_else(invalid)?;
    let request = chain_engine::cli::launcher::FileLauncher::parse(words).map_err(|_| invalid())?;
    let vault = super::aliases::resolve(&request.selector, request.client.is_some())?;
    if request.client.is_none() {
        return stdio::serve_stdio(vault, &request.agent, request.no_prompt);
    }
    let executable = std::env::current_exe()?;
    let config = request
        .config(executable.to_str().ok_or_else(invalid)?, &vault.to_string())
        .map_err(|_| invalid())?;
    writeln!(io::stdout().lock(), "{config:#}")
}

#[cfg(target_os = "macos")]
pub(super) fn agent_policy() -> io::Result<chain_vault::access::MacAgentPolicy> {
    use std::process::{Command, Stdio};
    let start = || {
        let helper = chain_vault::catalog::bundled_apple_helper(&std::env::current_exe()?)?
            .ok_or_else(denied)?;
        let child = Command::new(helper)
            .arg("--mac-keepass-policy")
            .env_clear()
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .spawn()?;
        chain_vault::access::MacAgentPolicy::new(child)
    };
    start().map_err(|_| io::Error::new(io::ErrorKind::PermissionDenied, "Access denied"))
}

fn denied() -> io::Error {
    io::Error::new(
        io::ErrorKind::PermissionDenied,
        "Sharing window unavailable",
    )
}

fn endpoint(channel: Uuid, agent: &str) -> io::Result<Name<'static>> {
    if !chain_engine::policy::valid_agent(agent.as_bytes()) {
        return Err(denied());
    }
    let key = format!("{channel}/{agent}");
    let digest = chain_vault::digest(key.as_bytes());
    #[cfg(unix)]
    {
        use std::os::unix::fs::{DirBuilderExt, MetadataExt};
        // SAFETY: geteuid has no preconditions.
        let uid = unsafe { libc::geteuid() };
        let directory = std::path::PathBuf::from(format!("/tmp/chain-mcp-{uid}"));
        match std::fs::DirBuilder::new().mode(0o700).create(&directory) {
            Ok(()) => (),
            Err(e) if e.kind() == io::ErrorKind::AlreadyExists => (),
            Err(e) => return Err(e),
        }
        let meta = std::fs::symlink_metadata(&directory)?;
        if !meta.is_dir() || meta.uid() != uid || meta.mode() & 0o077 != 0 {
            return Err(denied());
        }
        directory
            .join(&digest[..32])
            .to_fs_name::<interprocess::local_socket::GenericFilePath>()
    }
    #[cfg(windows)]
    {
        format!("chain-field-{}", &digest[..32])
            .to_ns_name::<interprocess::local_socket::GenericNamespaced>()
    }
}

fn peer(stream: &LocalSocketStream) -> io::Result<()> {
    #[cfg(unix)]
    {
        // SAFETY: geteuid has no preconditions.
        if stream.peer_creds()?.euid() != Some(unsafe { libc::geteuid() }) {
            return Err(denied());
        }
    }
    #[cfg(windows)]
    {
        chain_vault::access::verify_local_peer(stream.peer_creds()?.pid().ok_or_else(denied)?)?;
    }
    Ok(())
}

fn wait_io<T>(
    mut operation: impl FnMut() -> io::Result<T>,
    alive: &mut impl FnMut() -> io::Result<()>,
) -> io::Result<T> {
    loop {
        alive()?;
        match operation() {
            Err(e)
                if e.kind() == io::ErrorKind::WouldBlock
                    || e.kind() == io::ErrorKind::Interrupted =>
            {
                thread::sleep(TICK)
            }
            result => return result,
        }
    }
}

pub(crate) fn read_available(
    stream: &mut LocalSocketStream,
    buffer: &mut [u8],
) -> io::Result<usize> {
    #[cfg(windows)]
    {
        use std::os::windows::io::{AsHandle, AsRawHandle};
        use std::ptr::null_mut;
        use windows_sys::Win32::System::Pipes::PeekNamedPipe;
        // PIPE_NOWAIT reports ERROR_NO_DATA on an empty connected pipe.
        // Rust can map that to BrokenPipe and the stream wrapper to EOF.
        // Check availability first; this connection has only one reader.
        let LocalSocketStream::NamedPipe(pipe) = &*stream;
        let mut available = 0;
        // SAFETY: the stream owns the handle. Only the count is requested.
        if unsafe {
            PeekNamedPipe(
                pipe.inner().as_handle().as_raw_handle(),
                null_mut(),
                0,
                null_mut(),
                &mut available,
                null_mut(),
            )
        } == 0
        {
            return Err(io::Error::last_os_error());
        }
        if available == 0 {
            return Err(io::ErrorKind::WouldBlock.into());
        }
    }
    stream.read(buffer)
}

pub(super) fn receive(
    stream: &mut LocalSocketStream,
    mut bytes: &mut [u8],
    alive: &mut impl FnMut() -> io::Result<()>,
) -> io::Result<()> {
    while !bytes.is_empty() {
        let n = wait_io(|| read_available(stream, bytes), alive)?;
        if n == 0 {
            return Err(io::ErrorKind::UnexpectedEof.into());
        }
        bytes = &mut bytes[n..];
    }
    Ok(())
}
pub(super) fn send(
    stream: &mut LocalSocketStream,
    mut bytes: &[u8],
    alive: &mut impl FnMut() -> io::Result<()>,
) -> io::Result<()> {
    while !bytes.is_empty() {
        // interprocess requests a 512-byte buffer in each direction.
        // A larger nonblocking write can stall even on an empty pipe.
        #[cfg(windows)]
        let chunk = &bytes[..bytes.len().min(512)];
        #[cfg(not(windows))]
        let chunk = bytes;
        let n = wait_io(
            || match stream.write(chunk) {
                // A full PIPE_NOWAIT byte pipe can succeed with no progress.
                // Retry through wait_io so the deadline and disclosure checks
                // still apply while the other end drains a large reply.
                #[cfg(windows)]
                Ok(0) => Err(io::ErrorKind::WouldBlock.into()),
                result => result,
            },
            alive,
        )?;
        if n == 0 {
            return Err(io::ErrorKind::WriteZero.into());
        }
        bytes = &bytes[n..];
    }
    Ok(())
}
fn packet(
    stream: &mut LocalSocketStream,
    alive: &mut impl FnMut() -> io::Result<()>,
) -> io::Result<Zeroizing<Vec<u8>>> {
    let mut length = [0; 4];
    receive(stream, &mut length, alive)?;
    let n = u32::from_be_bytes(length) as usize;
    if n > mcp::MAXIMUM_REQUEST_BYTES + 1 {
        return Err(denied());
    }
    let mut value = Zeroizing::new(vec![0; n]);
    receive(stream, &mut value, alive)?;
    Ok(value)
}
fn send_packet(
    stream: &mut LocalSocketStream,
    bytes: &[u8],
    alive: &mut impl FnMut() -> io::Result<()>,
) -> io::Result<()> {
    send(
        stream,
        &(u32::try_from(bytes.len()).map_err(|_| denied())?).to_be_bytes(),
        alive,
    )?;
    send(stream, bytes, alive)
}

struct Window<'a> {
    confirm: &'a dyn Fn() -> bool,
    stop: &'a super::TerminalInterrupt,
    end: Instant,
    closed: bool,
    #[cfg(windows)]
    size: (u16, u16),
    screen: crate::terminal::Session,
    command: String,
}
impl Window<'_> {
    fn paint(&mut self, title: &str, body: &str) -> io::Result<bool> {
        use crate::surface::{Pane, TextRows};
        use unicode_width::UnicodeWidthStr;
        let mut fits = false;
        self.screen.draw(|frame| {
            let area = frame.area();
            let width = usize::from(area.width.saturating_sub(2)).max(1);
            // Reserve an extra row at wraps for a double-width final grapheme.
            let rows: usize = body
                .lines()
                .map(|s| s.width().div_ceil(width.saturating_sub(1).max(1)).max(1))
                .sum();
            fits = area.width >= 50 && rows + 2 <= usize::from(area.height);
            let theme = crate::theme::Theme::load();
            frame.paint(
                TextRows::new(if fits {
                    body
                } else {
                    "Resize to view the full sharing request."
                })
                .wrapped()
                .style(theme.panel())
                .block(Pane::bordered().title(title).border_style(theme.accent())),
                area,
            );
        })?;
        Ok(fits)
    }
    fn show_command(&mut self) -> io::Result<()> {
        self.paint(" Agent sharing ", &self.command.clone())
            .map(drop)
    }
}

trait Consent {
    fn active(&mut self) -> io::Result<()>;
    fn approve(&mut self, request: ReadApproval<'_>, stream: &mut LocalSocketStream) -> bool;
}

impl Consent for Window<'_> {
    fn active(&mut self) -> io::Result<()> {
        if self.closed || self.stop.interrupted() || Instant::now() >= self.end {
            self.closed = true;
            return Err(denied());
        }
        if event::poll(Duration::from_millis(1))? {
            match event::read()? {
                // ConPTY repeats the existing size on entry to the alternate screen.
                #[cfg(windows)]
                Event::Resize(w, h) if self.size == (w, h) && terminal::size()? == self.size => (),
                Event::FocusLost | Event::Key(_) | Event::Resize(_, _) | Event::Paste(_) => {
                    self.closed = true;
                    return Err(denied());
                }
                _ => (),
            }
        }
        Ok(())
    }
    fn approve(&mut self, request: ReadApproval<'_>, stream: &mut LocalSocketStream) -> bool {
        let body = format!("{} requests {} from {} ({}).\nRevision {} · grant {}\nPress y for device approval, any other key to deny.",display(request.agent),display(request.field),display(request.label),request.item,display(request.revision),request.grant);
        let size = terminal::size().ok();
        if size.is_none() || !self.paint(" Review field access ", &body).unwrap_or(false) {
            return false;
        }
        let until = self.end.min(Instant::now() + Duration::from_secs(30));
        while Instant::now() < until && !self.stop.interrupted() {
            // During approval the client sends no bytes. A disconnect or extra
            // frame cancels the prompt and cannot authorize a subsequent read.
            if !matches!(read_available(stream, &mut [0]), Err(e) if e.kind()==io::ErrorKind::WouldBlock)
            {
                return false;
            }
            match event::poll(TICK) {
                Ok(true) => match event::read() {
                    Ok(Event::Key(k)) if k.kind != KeyEventKind::Release => {
                        return k.code == KeyCode::Char('y')
                            && k.modifiers.is_empty()
                            && terminal::size().ok() == size
                            && (self.confirm)()
                            && Instant::now() < until
                    }
                    Ok(Event::FocusLost | Event::Resize(_, _) | Event::Paste(_)) | Err(_) => {
                        self.closed = true;
                        return false;
                    }
                    _ => (),
                },
                Ok(false) => (),
                Err(_) => return false,
            }
        }
        false
    }
}
pub(super) fn window(
    vault: Uuid,
    agent: &str,
    share: Share,
    confirm: impl Fn() -> bool,
) -> io::Result<()> {
    let _exclusive = share.lock_window()?;
    serve_window(vault, agent, share, confirm)
}

fn listen(channel: Uuid, agent: &str) -> io::Result<LocalSocketListener> {
    let options = ListenerOptions::new()
        .name(endpoint(channel, agent)?)
        .nonblocking(ListenerNonblockingMode::Both);
    #[cfg(unix)]
    let options = {
        // An unclean process exit can leave the socket pathname behind.
        // Never displace a live listener. The per-window lock serializes starts.
        match LocalSocketStream::connect(endpoint(channel, agent)?) {
            Ok(_) => {
                return Err(io::Error::new(
                    io::ErrorKind::AddrInUse,
                    "This agent already has a sharing window",
                ))
            }
            Err(e) if e.kind() == io::ErrorKind::ConnectionRefused => options.try_overwrite(true),
            Err(e) if e.kind() == io::ErrorKind::NotFound => options,
            Err(e) => return Err(e),
        }
    };
    #[cfg(windows)]
    let options = {
        use interprocess::os::windows::{
            local_socket::ListenerOptionsExt, security_descriptor::SecurityDescriptor,
        };
        options.security_descriptor(SecurityDescriptor::deserialize(widestring::u16cstr!(
            "D:P(D;;GA;;;NU)(A;;GA;;;OW)"
        ))?)
    };
    options.create_sync()
}

fn broker_state(agent: &str) -> io::Result<mcp::State> {
    let mut state = mcp::State::new(agent, 0.).map_err(|_| denied())?;
    state.initialized = true;
    state.ready = true;
    Ok(state)
}

fn serve_window(
    channel: Uuid,
    agent: &str,
    mut share: Share,
    confirm: impl Fn() -> bool,
) -> io::Result<()> {
    let listener = listen(channel, agent)?;
    let selector = format!("--db {channel}");
    let binary = if cfg!(windows) {
        "chain-tui.exe"
    } else {
        "chain"
    };
    let command = format!("Sharing with {} for up to five minutes. Any key or focus loss locks the window.\nMCP command: {binary} mcp {selector} --agent {}",display(agent),display(agent));
    let stop = super::TerminalInterrupt::new()?;
    let screen = crate::terminal::Session::new(crate::theme::Theme::load().depth)?;
    crossterm::execute!(
        io::stdout(),
        event::EnableFocusChange,
        event::EnableBracketedPaste
    )?;
    let mut window = Window {
        confirm: &confirm,
        stop: &stop,
        end: Instant::now() + Duration::from_secs(300),
        closed: false,
        #[cfg(windows)]
        size: terminal::size()?,
        screen,
        command,
    };
    window.show_command()?;
    let mut state = broker_state(agent)?;
    let started = Instant::now();
    while window.active().is_ok() {
        match listener.accept() {
            Ok(mut stream) if peer(&stream).is_ok() => {
                // A disconnected or rejected request ends only its own connection.
                let _ = request(&mut stream, &mut share, &mut state, started, &mut window);
                if !window.closed {
                    window.show_command()?;
                }
            }
            Ok(_) => (),
            Err(e) if e.kind() == io::ErrorKind::WouldBlock => thread::sleep(TICK),
            Err(e) => return Err(e),
        }
    }
    Ok(())
}

fn request(
    stream: &mut LocalSocketStream,
    share: &mut Share,
    state: &mut mcp::State,
    started: Instant,
    window: &mut dyn Consent,
) -> io::Result<()> {
    let deadline = Instant::now() + Duration::from_secs(45);
    let bounded = |w: &mut dyn Consent| {
        if Instant::now() < deadline {
            w.active()
        } else {
            Err(denied())
        }
    };
    let bytes = packet(stream, &mut || bounded(window))?;
    let unattended = bytes.strip_prefix(b"\0");
    let Step::Tool {
        id,
        name,
        arguments,
    } = mcp::handle(state, unattended.unwrap_or(&bytes))
    else {
        return Err(denied());
    };
    let result = mcp::start_tool(state, &name, &arguments, started.elapsed().as_secs_f64())
        .and_then(|call| {
            share.answer(&id, &call, |r| {
                unattended.is_none() && window.approve(r, stream)
            })
        });
    let pending = match result {
        Ok(value) => value,
        Err(code) => {
            send(stream, b"E", &mut || bounded(window))?;
            return send_packet(stream, mcp::tool_error(&id, code).as_bytes(), &mut || {
                bounded(window)
            });
        }
    };
    let finish = (|| {
        let mut alive = || {
            bounded(window)?;
            share.validate(&pending).map_err(|_| denied())
        };
        send(stream, b"P", &mut alive)?;
        let response = &pending.response;
        send_packet(stream, response.as_bytes(), &mut alive)?;
        loop {
            let mut control = [0];
            receive(stream, &mut control, &mut || bounded(window))?;
            match control[0] {
                b'.' => return Ok(()),
                b'?' => match share.validate(&pending) {
                    Ok(()) => send(stream, b"Y", &mut || bounded(window))?,
                    Err(_) => {
                        send(stream, b"N", &mut || bounded(window))?;
                        return Err(denied());
                    }
                },
                _ => return Err(denied()),
            }
        }
    })();
    if finish.is_err() {
        share.reject(&pending)?;
    }
    finish
}

fn connect(channel: Uuid, agent: &str) -> io::Result<LocalSocketStream> {
    let stream = LocalSocketStream::connect(endpoint(channel, agent)?)?;
    peer(&stream)?;
    stream.set_nonblocking(true)?;
    Ok(stream)
}
