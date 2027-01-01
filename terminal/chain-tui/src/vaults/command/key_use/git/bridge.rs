use super::*;
use crate::vaults::sharing::{receive, send};
use interprocess::{
    local_socket::{prelude::*, GenericNamespaced, ListenerNonblockingMode, ListenerOptions, Name},
    os::windows::{local_socket::ListenerOptionsExt, security_descriptor::SecurityDescriptor},
};
use std::{os::windows::io::OwnedHandle, thread};
use windows_sys::Win32::System::Pipes::GetNamedPipeServerProcessId;

fn endpoint(id: Uuid) -> io::Result<Name<'static>> {
    format!("chain-commit-{id}").to_ns_name::<GenericNamespaced>()
}

fn check(value: bool) -> io::Result<()> {
    if value {
        Ok(())
    } else {
        Err(failed())
    }
}

pub(super) fn write(
    stream: &mut LocalSocketStream,
    bytes: &[u8],
    alive: &mut impl FnMut() -> io::Result<()>,
) -> io::Result<()> {
    send(
        stream,
        &u32::try_from(bytes.len())
            .map_err(|_| failed())?
            .to_le_bytes(),
        alive,
    )?;
    send(stream, bytes, alive)
}

pub(super) fn read(
    stream: &mut LocalSocketStream,
    limit: usize,
    alive: &mut impl FnMut() -> io::Result<()>,
) -> io::Result<Vec<u8>> {
    let mut len = [0; 4];
    receive(stream, &mut len, alive)?;
    let n = u32::from_le_bytes(len) as usize;
    check((1..=limit).contains(&n))?;
    let mut data = vec![0; n];
    receive(stream, &mut data, alive)?;
    Ok(data)
}

pub(super) fn sign(
    repo: &Repository,
    message: &str,
    fingerprint: &str,
    current: &impl Fn() -> bool,
    approve: impl FnOnce(&[u8], &dyn Fn() -> bool) -> io::Result<Signature>,
) -> io::Result<(Vec<u8>, Signature)> {
    let id = Uuid::new_v4();
    let listener = ListenerOptions::new()
        .name(endpoint(id)?)
        .nonblocking(ListenerNonblockingMode::Both)
        .security_descriptor(SecurityDescriptor::deserialize(widestring::u16cstr!(
            "D:P(D;;GA;;;NU)(A;;GA;;;OW)"
        ))?)
        .create_sync()?;
    check(current())?;
    let mut cmd = repo.command();
    cmd.env("CHAIN_GIT_SIGN", id.to_string()).args([
        "-c",
        "gpg.format=openpgp",
        "-c",
        &format!("gpg.program={}", repo.helper),
        "-c",
        &format!("gpg.openpgp.program={}", repo.helper),
        "commit",
        "--quiet",
        &format!("-S{fingerprint}"),
        "-m",
        message,
    ]);
    let mut task = repository::Running::start(&mut cmd)?;
    let git = peer::process(task.child.id(), &repo.program)?;
    let mut stream = loop {
        check(current() && peer::live(&git))?;
        match listener.accept() {
            Ok(stream) => break stream,
            Err(e) if e.kind() == io::ErrorKind::WouldBlock => {
                thread::sleep(Duration::from_millis(10))
            }
            Err(e) => return Err(e),
        }
    };
    drop(listener);
    let helper = peer::companion(&stream)?;
    let live = || peer::live(&git) && peer::live(&helper);
    let mut alive = || check(current() && live());
    let mut pid = [0; 4];
    receive(&mut stream, &mut pid, &mut alive)?;
    check(u32::from_le_bytes(pid) == task.child.id())?;
    check(read(&mut stream, 64, &mut alive)? == fingerprint.as_bytes())?;
    let payload = read(&mut stream, 4096, &mut alive)?;
    let signature = approve(&payload, &live)?;
    write(&mut stream, &signature.armor, &mut alive)?;
    write(&mut stream, signature.status.as_bytes(), &mut alive)?;
    while current() {
        if let Some(result) = task.child.try_wait()? {
            check(result.success())?;
            return Ok((payload, signature));
        }
        thread::sleep(Duration::from_millis(10));
    }
    Err(failed())
}

fn server(pipe: &impl AsRawHandle) -> io::Result<u32> {
    let mut pid = 0;
    // SAFETY: the standard handle is borrowed, and pid is writable.
    check(unsafe { GetNamedPipeServerProcessId(pipe.as_raw_handle(), &mut pid) } != 0)?;
    Ok(pid)
}

fn receiver(pid: u32) -> io::Result<OwnedHandle> {
    for name in [
        r"C:\Program Files\Git\ucrt64\bin\git.exe",
        r"C:\Program Files\Git\mingw64\bin\git.exe",
    ] {
        if let Ok(handle) = peer::process(pid, Path::new(name)) {
            return Ok(handle);
        }
    }
    Err(failed())
}

// This process has no owner factors. Its client socket must connect to a
// running copy of this executable. The launching Git owns all three pipes.
pub(super) fn relay(args: &[OsString]) -> io::Result<()> {
    let [status, flags, fp] = args else {
        return Err(failed());
    };
    let fp = fp.to_str().ok_or_else(failed)?;
    check(
        status == "--status-fd=2"
            && flags == "-bsau"
            && matches!(fp.len(), 40 | 64)
            && fp
                .bytes()
                .all(|b| b.is_ascii_hexdigit() && !b.is_ascii_lowercase()),
    )?;
    let pid = server(&io::stdout())?;
    check(pid == server(&io::stdin())? && pid == server(&io::stderr())?)?;
    let git = receiver(pid)?;
    let id = std::env::var("CHAIN_GIT_SIGN")
        .ok()
        .and_then(|s| Uuid::parse_str(&s).ok())
        .ok_or_else(failed)?;
    let mut stream = LocalSocketStream::connect(endpoint(id)?)?;
    let host = peer::companion(&stream)?;
    stream.set_nonblocking(true)?;
    let deadline = Instant::now() + Duration::from_secs(60);
    let mut alive = || check(Instant::now() < deadline && peer::live(&git) && peer::live(&host));
    let mut data = Vec::new();
    io::stdin().take(4097).read_to_end(&mut data)?;
    check((1..=4096).contains(&data.len()))?;
    send(&mut stream, &pid.to_le_bytes(), &mut alive)?;
    write(&mut stream, fp.as_bytes(), &mut alive)?;
    write(&mut stream, &data, &mut alive)?;
    let armor = read(&mut stream, 65536, &mut alive)?;
    let status = read(&mut stream, 256, &mut alive)?;
    alive()?;
    io::stderr().write_all(&status)?;
    io::stdout().write_all(&armor)
}
