//! With stdin redirected, MSYS can echo a passphrase in ConPTY. Use a
//! single hidden prompt in the original console. The private control pipe
//! carries only the approved ssh-add PID, never the key or passphrase.
use super::peer::{companion, live, process};
use super::*;
use interprocess::{
    local_socket::{prelude::*, GenericNamespaced, ListenerNonblockingMode, ListenerOptions, Name},
    os::windows::{local_socket::ListenerOptionsExt, security_descriptor::SecurityDescriptor},
};
use windows_sys::Win32::System::Pipes::GetNamedPipeServerProcessId;

fn endpoint(id: Uuid) -> io::Result<Name<'static>> {
    format!("chain-ssh-{id}").to_ns_name::<GenericNamespaced>()
}

pub(super) fn prepare(program: &mut Command) -> io::Result<LocalSocketListener> {
    let id = Uuid::new_v4();
    let exe = std::env::current_exe()?;
    let raw = exe.to_str().ok_or_else(unavailable)?;
    // The helper starts with a clean environment. Never search the caller's
    // PATH for the terminal runtime or try the MSYS terminal as a fallback.
    let runtime = fs::symlink_metadata(exe.with_file_name("opentui.dll"))?;
    if !local(raw)
        || !runtime.is_file()
        || runtime.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT != 0
    {
        return Err(unavailable());
    }
    program
        .env("SSH_ASKPASS_REQUIRE", "force")
        .env("SSH_ASKPASS", raw.replace('\\', "/"))
        .env("CHAIN_SSH_PROMPT", id.to_string());
    ListenerOptions::new()
        .name(endpoint(id)?)
        .nonblocking(ListenerNonblockingMode::Both)
        .security_descriptor(SecurityDescriptor::deserialize(widestring::u16cstr!(
            "D:P(D;;GA;;;NU)(A;;GA;;;OW)"
        ))?)
        .create_sync()
}

pub(super) fn permit(
    listener: &LocalSocketListener,
    pid: u32,
    deadline: Instant,
) -> io::Result<bool> {
    let mut stream = match listener.accept() {
        Err(e) if e.kind() == io::ErrorKind::WouldBlock => return Ok(false),
        other => other?,
    };
    let _peer = companion(&stream)?;
    if Instant::now() >= deadline {
        return Err(unavailable());
    }
    stream.write_all(&pid.to_le_bytes())?;
    Ok(true)
}

// The helper cannot request an unlock, open a vault or send input to the
// control pipe. Only the already running ssh-add may receive its answer.
pub(crate) fn ssh_prompt(args: &[OsString]) -> io::Result<()> {
    if !matches!(args, [arg] if arg == "Enter passphrase for (stdin): ") {
        return Err(unavailable());
    }
    let mut pid = 0;
    let stdout = io::stdout();
    // SAFETY: stdout is borrowed for this query, pid is writable.
    if unsafe { GetNamedPipeServerProcessId(stdout.as_raw_handle(), &mut pid) } == 0 {
        return Err(unavailable());
    }
    let receiver = process(pid, &Path::new(BIN).join("ssh-add.exe"))?;
    let id = std::env::var("CHAIN_SSH_PROMPT")
        .ok()
        .and_then(|s| Uuid::parse_str(&s).ok())
        .ok_or_else(unavailable)?;
    let mut stream = LocalSocketStream::connect(endpoint(id)?)?;
    let host = companion(&stream)?;
    let mut approved = [0; 4];
    stream.read_exact(&mut approved)?;
    if approved != pid.to_le_bytes() {
        return Err(unavailable());
    }
    let owners = [host, receiver];
    let console = Console::open()?;
    console.require_fresh_input()?;
    let answer = console.hidden_while(
        "Enter passphrase for the approved SSH key (hidden): ",
        &owners,
    )?;
    if answer.is_empty() || answer.len() > 1023 || !owners.iter().all(live) {
        return Err(unavailable());
    }
    let mut line = Zeroizing::new([0u8; 1024]);
    line[..answer.len()].copy_from_slice(answer.as_bytes());
    line[answer.len()] = b'\n';
    let mut pipe = PipeOutput::open()?;
    if pipe.write(&line[..=answer.len()])? != answer.len() + 1 {
        return Err(unavailable());
    }
    Ok(())
}
