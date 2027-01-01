//! Git for Windows provides the time-limited OpenSSH agent protocol.
//! Never substitute the Windows service or retry without the lifetime.
use super::*;
mod prompt;
pub(crate) use prompt::ssh_prompt;
use std::{
    fs,
    os::windows::{
        ffi::OsStringExt,
        fs::{MetadataExt, OpenOptionsExt},
    },
    process::{Command, Stdio},
};
use windows_sys::Win32::{
    Storage::FileSystem::{
        GetDriveTypeW, FILE_ATTRIBUTE_REPARSE_POINT, FILE_FLAG_OPEN_REPARSE_POINT, FILE_SHARE_READ,
    },
    System::{SystemInformation::GetSystemWindowsDirectoryW, WindowsProgramming::DRIVE_FIXED},
};

const BIN: &str = r"C:\Program Files\Git\usr\bin";

fn unavailable() -> io::Error {
    io::Error::other("Could not load the SSH key. Use a terminal, Git for Windows and a trusted private SSH_AUTH_SOCK. Check the agent before retrying.")
}

fn socket(raw: &str) -> io::Result<PathBuf> {
    // Accept the paths commonly inherited from Git Bash as well as DOS
    // paths. Resolve them before review and pass only the reviewed DOS path.
    let path = if let Some(suffix) = raw.strip_prefix("/tmp/") {
        if !suffix.starts_with("ssh-") || suffix.contains(['\\', ':']) {
            return Err(unavailable());
        }
        std::env::temp_dir().join(suffix)
    } else if raw.starts_with('/')
        && raw.as_bytes().get(1).is_some_and(u8::is_ascii_alphabetic)
        && raw.as_bytes().get(2) == Some(&b'/')
    {
        PathBuf::from(format!("{}:{}", &raw[1..2], &raw[2..]))
    } else {
        PathBuf::from(raw)
    };
    let path = path.to_str().ok_or_else(unavailable)?;
    if !local(path) || path.contains(['\u{2028}', '\u{2029}']) {
        return Err(unavailable());
    }
    let root = [path.as_bytes()[0] as u16, b':' as u16, b'\\' as u16, 0];
    // SAFETY: local() required a drive letter. Pass the terminated drive root.
    if unsafe { GetDriveTypeW(root.as_ptr()) } != DRIVE_FIXED {
        return Err(unavailable());
    }
    Ok(path.replace('\\', "/").into())
}

fn program() -> io::Result<Command> {
    let mut root = [0; 32768];
    // SAFETY: the API expects the buffer length in UTF-16 code units.
    let n = unsafe { GetSystemWindowsDirectoryW(root.as_mut_ptr(), root.len() as u32) } as usize;
    if n == 0 || n >= root.len() {
        return Err(unavailable());
    }
    let system = OsString::from_wide(&root[..n]);
    if !Path::new(&system).starts_with(r"C:\") {
        return Err(unavailable());
    }
    let bin = Path::new(BIN);
    for dir in bin.ancestors().collect::<Vec<_>>().into_iter().rev() {
        let meta = fs::symlink_metadata(dir)?;
        if !meta.is_dir() || meta.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT != 0 {
            return Err(unavailable());
        }
    }
    for name in ["ssh-add.exe", "msys-2.0.dll"] {
        let meta = fs::symlink_metadata(bin.join(name))?;
        if !meta.is_file() || meta.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT != 0 {
            return Err(unavailable());
        }
    }
    let mut command = Command::new(bin.join("ssh-add.exe"));
    command
        .current_dir(bin)
        .env_clear()
        .env("SystemRoot", system)
        .env("PATH", bin)
        .args(["-q", "-t", "900", "-"])
        .stdin(Stdio::piped())
        .stdout(Stdio::null())
        .stderr(Stdio::null());
    Ok(command)
}

// Git for Windows represents a local stream socket with a private MSYS
// descriptor. Its shape rejects ordinary files; the owner must still trust
// the agent. Do not show or persist the descriptor's connection secret.
fn pin_socket(socket: &kdbx::KeySelection) -> io::Result<File> {
    if !(32..=128).contains(&socket.size()) {
        return Err(unavailable());
    }
    let mut pin = OpenOptions::new()
        .read(true)
        .share_mode(FILE_SHARE_READ)
        .custom_flags(FILE_FLAG_OPEN_REPARSE_POINT)
        .open(socket.path())?;
    chain_windows::private_file(&pin)?;
    if !socket.is_current() {
        return Err(unavailable());
    }
    let mut data = Zeroizing::new(vec![0; socket.size() as usize]);
    pin.read_exact(&mut data)?;
    let (port, token) = std::str::from_utf8(&data)
        .ok()
        .and_then(|s| s.strip_prefix("!<socket >"))
        .and_then(|s| s.split_once(" s "))
        .ok_or_else(unavailable)?;
    let parts: Vec<_> = token
        .strip_suffix('\0')
        .unwrap_or(token)
        .split('-')
        .collect();
    if !port.bytes().all(|b| b.is_ascii_digit())
        || port.parse::<u16>().unwrap_or(0) == 0
        || parts.len() != 4
        || parts
            .iter()
            .any(|p| p.len() != 8 || !p.bytes().all(|b| b.is_ascii_hexdigit()))
    {
        return Err(unavailable());
    }
    Ok(pin)
}

fn load(
    socket: &kdbx::KeySelection,
    key: &[u8],
    deadline: Instant,
    mut program: Command,
    prompt: interprocess::local_socket::Listener,
) -> io::Result<()> {
    let mut prompt = Some(prompt);
    if !socket.is_current() || Instant::now() >= deadline {
        return Err(unavailable());
    }
    let mut child = program.env("SSH_AUTH_SOCK", socket.path()).spawn()?;
    // A passphrase prompt or a nonresponsive agent must not hold the
    // unlocked session open indefinitely. Never log OpenSSH diagnostics.
    std::thread::scope(|scope| {
        let mut input = child.stdin.take().ok_or_else(unavailable)?;
        let writer = scope.spawn(move || input.write_all(key));
        let success = loop {
            match child.try_wait() {
                Ok(Some(status)) => break status.success(),
                Ok(None) if Instant::now() < deadline => {
                    if let Some(listener) = &prompt {
                        match prompt::permit(listener, child.id(), deadline) {
                            Ok(true) => prompt = None,
                            Ok(false) => (),
                            Err(_) => {
                                let _ = child.kill();
                                let _ = child.wait();
                                break false;
                            }
                        }
                    }
                    std::thread::sleep(Duration::from_millis(20))
                }
                _ => {
                    let _ = child.kill();
                    let _ = child.wait();
                    break false;
                }
            }
        };
        writer.join().map_err(|_| unavailable())??;
        if !success {
            return Err(unavailable());
        }
        Ok(())
    })
}

fn perform(args: &[OsString]) -> io::Result<()> {
    let args = words(args)?;
    let [id, flag, raw] = args.as_slice() else {
        return Err(unavailable());
    };
    let id = Uuid::parse_str(id).map_err(|_| unavailable())?;
    if flag != "--file"
        || id.is_nil()
        || !local(raw)
        || !io::stdin().is_terminal()
        || !io::stdout().is_terminal()
    {
        return Err(unavailable());
    }
    let file = path(raw)?;
    let console = Console::open()?;
    let mut command = program()?;
    let prompt = prompt::prepare(&mut command)?;
    let path = socket(&std::env::var("SSH_AUTH_SOCK").map_err(|_| unavailable())?)?;
    let endpoint = kdbx::KeySelection::inspect(&path)?;
    drop(pin_socket(&endpoint)?);
    console.show(&format!("\r\nChain: add an SSH key for 15 minutes\r\nVault: {raw}\r\nItem: {id}\r\nPress Esc to cancel. Input is hidden.\r\n"))?;
    let backup = unlock(&console, file, id)?;
    backup
        .access
        .review_ssh_add(&backup.session, id, &backup.revision)?;
    approve(&console, &backup, &format!(
        "Git for Windows agent: {}\r\nOnly approve a socket you trust. The agent receives the key.\r\nLocking Chain will not unload it. The agent must enforce the 15-minute limit.",
        path.display()
    ))?;
    // Reopen the exact reviewed descriptor and prevent writes or replacement
    // through the handoff, before recording an approved attachment read.
    let _pin = pin_socket(&endpoint)?;
    let key = backup
        .access
        .ssh_add(&backup.session, id, &backup.revision)?;
    drop(backup);
    load(&endpoint, &key, console.deadline, command, prompt)?;
    console.show("SSH key added for 15 minutes.\r\n")
}

pub(crate) fn ssh_add(args: &[OsString]) -> io::Result<()> {
    perform(args).map_err(|_| unavailable())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn local_agent_paths_only() {
        for candidate in [
            r"C:\example\agent.12",
            "/c/example/agent.12",
            "C:/example/agent.12",
        ] {
            assert_eq!(
                socket(candidate)
                    .unwrap()
                    .to_str()
                    .unwrap()
                    .to_ascii_lowercase(),
                "c:/example/agent.12"
            );
        }
        for candidate in [
            "",
            "agent",
            r"\\.\pipe\openssh-ssh-agent",
            r"\\server\share\agent",
            "/tmp/ssh-test/../agent",
            "/tmp/ssh-test/foo:bar",
            "C:/a/../b",
            "C:/test\nagent",
        ] {
            assert!(socket(candidate).is_err());
        }
    }
}
