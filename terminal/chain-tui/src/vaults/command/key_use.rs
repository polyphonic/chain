//! Owner-only key use. An AWS client can own stdin, stdout and stderr.
//! Read the owner's approval and factors only from the attached console.
use super::*;
use crate::vaults::sharing::PipeOutput;
mod git;
mod policy;
pub(crate) use policy::agent_access;
mod peer;
mod signers;
mod ssh;
pub(crate) use git::{commit, git_agent, git_helper};
pub(crate) use signers::{sign_link, signer};
pub(crate) use ssh::{ssh_add, ssh_prompt};
use std::{
    fs::{File, OpenOptions},
    os::windows::io::AsRawHandle,
    path::{Component, Prefix},
    time::{Duration, Instant},
};
use windows_sys::Win32::{
    Foundation::{WAIT_OBJECT_0, WAIT_TIMEOUT},
    System::{
        Console::{
            PeekConsoleInputW, ReadConsoleInputW, WriteConsoleW, FOCUS_EVENT, INPUT_RECORD,
            KEY_EVENT,
        },
        Threading::WaitForMultipleObjects,
    },
};

fn denied() -> io::Error {
    io::Error::other("Chain could not supply this profile. Use a terminal, a saved AWS backup and a credential_process pipe.")
}

struct Console {
    input: File,
    output: File,
    deadline: Instant,
}

impl Console {
    fn open() -> io::Result<Self> {
        Ok(Self {
            input: File::open(r"\\.\CONIN$")?,
            output: OpenOptions::new().write(true).open(r"\\.\CONOUT$")?,
            deadline: Instant::now() + Duration::from_secs(60),
        })
    }

    fn show(&self, text: &str) -> io::Result<()> {
        let wide = text.encode_utf16().collect::<Vec<_>>();
        let mut n = 0;
        // SAFETY: the console and UTF-16 buffer remain live for the call.
        if unsafe {
            WriteConsoleW(
                self.output.as_raw_handle(),
                wide.as_ptr(),
                wide.len() as u32,
                &mut n,
                std::ptr::null(),
            )
        } == 0
            || n as usize != wide.len()
        {
            return Err(denied());
        }
        Ok(())
    }

    // Do not accept approval already pasted along with the unlock factors.
    // Leave the terminal's input mode and other readers' events alone.
    fn require_fresh_input(&self) -> io::Result<()> {
        let mut pending = [INPUT_RECORD::default(); 64];
        let mut n = 0;
        // SAFETY: the buffer holds 64 input records. Only inspect the union
        // for keyboard events and only within the returned count.
        unsafe {
            if PeekConsoleInputW(
                self.input.as_raw_handle(),
                pending.as_mut_ptr(),
                pending.len() as u32,
                &mut n,
            ) == 0
                || n as usize >= pending.len()
                || pending[..n as usize].iter().any(|event| {
                    (u32::from(event.EventType) == FOCUS_EVENT
                        && event.Event.FocusEvent.bSetFocus == 0)
                        || u32::from(event.EventType) == KEY_EVENT
                            && event.Event.KeyEvent.bKeyDown != 0
                            && event.Event.KeyEvent.uChar.UnicodeChar != 0
                })
            {
                return Err(denied());
            }
        }
        Ok(())
    }

    // Input records bypass line editing, console history and echo. No global
    // console mode changes survive cancellation, Ctrl+C or a parent exit.
    fn hidden(&self, label: &str) -> io::Result<Zeroizing<String>> {
        self.hidden_while(label, &[])
    }

    fn hidden_while(
        &self,
        label: &str,
        owners: &[std::os::windows::io::OwnedHandle],
    ) -> io::Result<Zeroizing<String>> {
        self.hidden_checked(label, owners, || true)
    }

    fn hidden_checked(
        &self,
        label: &str,
        owners: &[std::os::windows::io::OwnedHandle],
        current: impl Fn() -> bool,
    ) -> io::Result<Zeroizing<String>> {
        self.show(label)?;
        let input = self.input.as_raw_handle();
        let mut handles = owners
            .iter()
            .map(AsRawHandle::as_raw_handle)
            .collect::<Vec<_>>();
        handles.push(input);
        let mut units = Zeroizing::new(Vec::<u16>::with_capacity(4096));
        loop {
            if !current() {
                return Err(denied());
            }
            let left = self
                .deadline
                .saturating_duration_since(Instant::now())
                .as_millis();
            let mut event = INPUT_RECORD::default();
            let mut count = 0;
            // SAFETY: input is the live console handle, with room for one
            // record. Check the discriminant before reading either union.
            let key = unsafe {
                if left == 0 {
                    return Err(denied());
                }
                let wake = WaitForMultipleObjects(
                    handles.len() as u32,
                    handles.as_ptr(),
                    0,
                    left.min(100) as u32,
                );
                if wake == WAIT_TIMEOUT {
                    continue;
                }
                if wake != WAIT_OBJECT_0 + owners.len() as u32
                    || ReadConsoleInputW(input, &mut event, 1, &mut count) == 0
                    || count != 1
                {
                    return Err(denied());
                }
                match u32::from(event.EventType) {
                    FOCUS_EVENT if event.Event.FocusEvent.bSetFocus == 0 => return Err(denied()),
                    KEY_EVENT if event.Event.KeyEvent.bKeyDown != 0 => event.Event.KeyEvent,
                    _ => continue,
                }
            };
            // SAFETY: ReadConsoleInputW supplied a Unicode key event.
            let ch = unsafe { key.uChar.UnicodeChar };
            for _ in 0..key.wRepeatCount {
                match ch {
                    0 => (),
                    8 => {
                        if matches!(units.pop(), Some(0xdc00..=0xdfff)) {
                            units.pop();
                        }
                    }
                    13 => {
                        self.show("\r\n")?;
                        return String::from_utf16(&units)
                            .map(Zeroizing::new)
                            .map_err(|_| denied());
                    }
                    1..=31 | 127 => return Err(denied()),
                    _ if units.len() < 4096 => units.push(ch),
                    _ => return Err(denied()),
                }
            }
        }
    }
}

fn local(raw: &str) -> bool {
    let file = Path::new(raw);
    file.is_absolute()
        && matches!(file.components().next(), Some(Component::Prefix(p)) if matches!(p.kind(), Prefix::Disk(_)))
        && !file.components().any(|p| matches!(p, Component::ParentDir))
        && !raw[2..].contains(':')
        && chain_vault::display(raw) == raw
}

fn perform(args: &[OsString]) -> io::Result<()> {
    let args = words(args)?;
    let parts: Vec<_> = args.iter().map(String::as_str).collect();
    let (id, profile, raw) = match parts.as_slice() {
        [id, "--profile", profile, "--file", raw] | [id, "--file", raw, "--profile", profile] => {
            (*id, *profile, *raw)
        }
        _ => return Err(denied()),
    };
    let id = Uuid::parse_str(id).map_err(|_| denied())?;
    if id.is_nil()
        || !local(raw)
        || !(1..=128).contains(&profile.len())
        || !profile
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"_.-".contains(&b))
    {
        return Err(denied());
    }
    // Refuse redirected files and console output before an unlock prompt.
    let mut pipe = PipeOutput::open()?;
    let console = Console::open()?;
    let file = path(raw)?;
    console.show(&format!("\r\nChain: supply AWS credentials to the requesting program\r\nVault: {raw}\r\nItem: {id}\r\nProfile: {profile}\r\nPress Esc to cancel. Input is hidden.\r\n"))?;
    let backup = unlock(&console, file, id)?;
    if !backup
        .access
        .aws_profiles(&backup.session, id, &backup.revision)?
        .iter()
        .any(|s| s == profile)
    {
        return Err(denied());
    }
    approve(
        &console,
        &backup,
        &format!("The requesting program can keep the credentials for {profile}."),
    )?;
    let response = backup
        .access
        .aws_process(&backup.session, id, &backup.revision, profile)?;
    let mut bytes = response.as_slice();
    while !bytes.is_empty() {
        if Instant::now() >= console.deadline {
            return Err(denied());
        }
        match pipe.write(&bytes[..bytes.len().min(4096)]) {
            Ok(n) => bytes = &bytes[n..],
            Err(e) if e.kind() == io::ErrorKind::WouldBlock => {
                std::thread::sleep(Duration::from_millis(10))
            }
            Err(e) => return Err(e),
        }
    }
    Ok(())
}

struct Backup {
    session: kdbx::Session,
    access: chain_vault::access::Access,
    label: String,
    revision: String,
}

fn owner(
    console: &Console,
    file: PathBuf,
) -> io::Result<(chain_vault::access::Access, kdbx::Session)> {
    let key = console_factors(console)?;
    let mut store = Store::open(&catalog::default_directory()?)?;
    let (vault, session) = open(&mut store, file, key)?;
    let access = store.access(vault, &session)?;
    Ok((access, session))
}

fn console_factors(console: &Console) -> io::Result<kdbx::DatabaseKey> {
    let password = console.hidden("Master password: ")?;
    let factor = console.hidden(if password.is_empty() {
        "Key file path (required): "
    } else {
        "Key file path, or Enter for none: "
    })?;
    if !factor.is_empty() && !local(&factor) {
        return Err(denied());
    }
    kdbx::unlock_key(
        &password,
        (!factor.is_empty()).then(|| Path::new(factor.as_str())),
    )
}

fn unlock(console: &Console, file: PathBuf, id: Uuid) -> io::Result<Backup> {
    let (access, session) = owner(console, file)?;
    let (label, revision) = access.owner_metadata(&session, Some(id), || {
        let item = session.record(id)?;
        Ok((
            chain_vault::display(&item.summary.label),
            item.summary.revision_token(),
        ))
    })?;
    Ok(Backup {
        session,
        access,
        label,
        revision,
    })
}

fn approve(console: &Console, backup: &Backup, message: &str) -> io::Result<()> {
    console.show(&format!("Backup: {}\r\n{message}\r\n", backup.label))?;
    confirm(console)
}

fn confirm(console: &Console) -> io::Result<()> {
    console.require_fresh_input()?;
    if console.hidden("Type ALLOW to continue: ")?.as_str() != "ALLOW"
        || Instant::now() >= console.deadline
    {
        return Err(denied());
    }
    Ok(())
}

pub(crate) fn aws_process(args: &[OsString]) -> io::Result<()> {
    // The requesting client may log stderr. Omit paths, names, provider
    // messages and all details about why a particular request was denied.
    perform(args).map_err(|_| denied())
}
