//! Owner-selected local Gpg4win profiles. Discovery reads a public listing;
//! opening a vault or reading a saved signer never starts a program.
use serde::{Deserialize, Serialize};
use std::{
    ffi::OsString,
    fs::{self, File, OpenOptions},
    io::{self, Read, Write},
    os::windows::{
        ffi::OsStringExt,
        fs::{MetadataExt, OpenOptionsExt},
        io::AsRawHandle,
        process::CommandExt,
    },
    path::{Component, Path, PathBuf, Prefix},
    process::{Command, Stdio},
    ptr,
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};
use windows_sys::Win32::{
    Foundation::ERROR_BROKEN_PIPE,
    Storage::FileSystem::{
        FileIdInfo, GetDriveTypeW, GetFileInformationByHandleEx, FILE_ATTRIBUTE_REPARSE_POINT,
        FILE_FLAG_BACKUP_SEMANTICS, FILE_FLAG_OPEN_REPARSE_POINT, FILE_ID_INFO,
        FILE_READ_ATTRIBUTES, FILE_SHARE_READ, FILE_SHARE_WRITE, READ_CONTROL,
    },
    System::{
        Pipes::PeekNamedPipe, SystemInformation::GetSystemWindowsDirectoryW,
        Threading::CREATE_NO_WINDOW, WindowsProgramming::DRIVE_FIXED,
    },
};

mod inventory;
mod signing;
pub(crate) use signing::signature;
pub use signing::{DetachedReview, Signature};

const BIN: &str = r"C:\Program Files\GnuPG\bin";
const PINENTRY: &str = r"C:\Program Files\Gpg4win\bin";

#[derive(Serialize, Deserialize, Clone, PartialEq, Eq)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct Source {
    provider: String,
    program: PathBuf,
    pub home: PathBuf,
    #[serde(rename = "directoryID")]
    directory_id: String,
    #[serde(rename = "executableID")]
    executable_id: String,
}

#[derive(Serialize)]
pub struct Key {
    pub primary: String,
    pub fingerprint: String,
    pub identity: String,
    pub expires: Option<u64>,
    pub status: &'static str,
}

#[derive(Serialize)]
pub struct Inventory {
    pub source: Source,
    pub keys: Vec<Key>,
}

fn failure() -> io::Error {
    io::Error::other("Check the signed Gpg4win installation and choose an existing, private GnuPG home on a local drive.")
}

fn safe(s: &str) -> bool {
    !chain_engine::record::text::has_control(s) && !s.contains(['\u{2028}', '\u{2029}'])
}

impl Source {
    // Purely structural. Viewing a saved link must not probe its home, a
    // drive letter or a program path, including after an uninstall.
    pub(crate) fn valid(&self) -> bool {
        fn hex(s: &str, len: usize) -> bool {
            s.len() == len
                && s.bytes()
                    .all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase())
        }
        self.provider == "gpg4win"
            && self.program.as_os_str() == Path::new(BIN).join("gpg.exe").as_os_str()
            && drive(&self.home).is_ok()
            && hex(&self.executable_id, 64)
            && self
                .directory_id
                .split_once(':')
                .is_some_and(|(volume, file)| hex(volume, 16) && hex(file, 32))
    }
}

fn drive(path: &Path) -> io::Result<u8> {
    let Some(Component::Prefix(p)) = path.components().next() else {
        return Err(failure());
    };
    let Prefix::Disk(letter) = p.kind() else {
        return Err(failure());
    };
    let s = path.to_str().ok_or_else(failure)?;
    if !path.is_absolute()
        || path.parent().is_none()
        || s.len() > 4096
        || !safe(s)
        || s[2..].contains([':', '"', '*', '?', '<', '>', '|'])
        || s[3..]
            .split(['\\', '/'])
            .any(|c| c.is_empty() || c.ends_with([' ', '.']))
    {
        return Err(failure());
    }
    Ok(letter)
}

fn local(path: &Path) -> io::Result<()> {
    let root = [u16::from(drive(path)?), b':' as u16, b'\\' as u16, 0];
    // SAFETY: the drive root is NUL-terminated. Do this before any path probe.
    if unsafe { GetDriveTypeW(root.as_ptr()) } != DRIVE_FIXED {
        return Err(failure());
    }
    Ok(())
}

fn identifier(file: &File) -> io::Result<String> {
    let mut id = FILE_ID_INFO::default();
    // SAFETY: FileIdInfo writes the documented sized buffer for this handle.
    if unsafe {
        GetFileInformationByHandleEx(
            file.as_raw_handle(),
            FileIdInfo,
            ptr::addr_of_mut!(id).cast(),
            size_of::<FILE_ID_INFO>() as u32,
        )
    } == 0
    {
        return Err(failure());
    }
    Ok(format!(
        "{:016x}:{}",
        id.VolumeSerialNumber,
        chain_engine::hex_lower(&id.FileId.Identifier)
    ))
}

fn directory(path: &Path) -> io::Result<File> {
    let file = OpenOptions::new()
        .access_mode(FILE_READ_ATTRIBUTES | READ_CONTROL)
        .share_mode(FILE_SHARE_READ | FILE_SHARE_WRITE)
        .custom_flags(FILE_FLAG_OPEN_REPARSE_POINT | FILE_FLAG_BACKUP_SEMANTICS)
        .open(path)?;
    let meta = file.metadata()?;
    if !meta.is_dir() || meta.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT != 0 {
        return Err(failure());
    }
    Ok(file)
}

// Hold directories against rename, starting at the root. Never resolve
// through a junction and then check the final path.
fn directories(path: &Path, machine: bool) -> io::Result<Vec<File>> {
    local(path)?;
    let mut dirs = Vec::new();
    for part in path.ancestors().collect::<Vec<_>>().into_iter().rev() {
        let dir = directory(part)?;
        if machine && part.parent().is_some() {
            chain_windows::machine_installation(&dir)?;
        }
        dirs.push(dir);
    }
    if !machine {
        chain_windows::private_file(dirs.last().ok_or_else(failure)?)?;
    }
    Ok(dirs)
}

// Inspect names, attributes and permissions only. GnuPG owns its keybox,
// private key files, trust database and locks.
fn check_profile(home: &Path) -> io::Result<()> {
    let mut count = 0;
    let mut ring = false;
    let mut dirs = vec![home.to_owned()];
    while let Some(dir) = dirs.pop() {
        let handle = directory(&dir)?;
        chain_windows::private_file(&handle)?;
        for item in fs::read_dir(&dir)? {
            count += 1;
            if count > 8192 {
                return Err(failure());
            }
            let item = item?;
            let path = item.path();
            let meta = item.metadata()?;
            if meta.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT != 0 {
                return Err(failure());
            }
            if meta.is_dir() {
                if dir == home
                    && ["private-keys-v1.d", "public-keys.d"]
                        .iter()
                        .any(|s| item.file_name().eq_ignore_ascii_case(s))
                {
                    dirs.push(path);
                }
                continue;
            }
            let file = OpenOptions::new()
                .access_mode(FILE_READ_ATTRIBUTES | READ_CONTROL)
                .custom_flags(FILE_FLAG_OPEN_REPARSE_POINT)
                .open(&path)?;
            chain_windows::private_file(&file)?;
            let attrs = file.metadata()?;
            if !attrs.is_file() {
                return Err(failure());
            }
            if attrs.len() != 0
                && [r"pubring.kbx", r"pubring.gpg", r"public-keys.d\pubring.db"]
                    .iter()
                    .any(|name| {
                        home.join(name)
                            .as_os_str()
                            .eq_ignore_ascii_case(path.as_os_str())
                    })
            {
                ring = true;
            }
        }
    }
    if !ring {
        return Err(failure());
    }
    Ok(())
}

struct Installation {
    windows: OsString,
    executable_id: String,
    // Deny replacement through the last process call.
    _pins: Vec<File>,
}

impl Installation {
    fn open() -> io::Result<Self> {
        let mut buf = [0; 32768];
        // SAFETY: the buffer length counts UTF-16 code units.
        let n = unsafe { GetSystemWindowsDirectoryW(buf.as_mut_ptr(), buf.len() as u32) } as usize;
        if n == 0 || n >= buf.len() {
            return Err(failure());
        }
        let windows = OsString::from_wide(&buf[..n]);
        if !Path::new(&windows).starts_with(r"C:\") {
            return Err(failure());
        }
        let mut pins = Vec::new();
        let mut ids = String::new();
        for (dir, programs) in [
            (
                BIN,
                &[
                    "gpg.exe",
                    "gpgconf.exe",
                    "gpg-agent.exe",
                    "keyboxd.exe",
                    "pinentry-basic.exe",
                ][..],
            ),
            (PINENTRY, &["pinentry.exe"][..]),
        ] {
            pins.extend(directories(Path::new(dir), true)?);
            for name in programs {
                let path = Path::new(dir).join(name);
                let file = OpenOptions::new()
                    .read(true)
                    .share_mode(FILE_SHARE_READ)
                    .custom_flags(FILE_FLAG_OPEN_REPARSE_POINT)
                    .open(&path)?;
                let meta = file.metadata()?;
                if !meta.is_file() || meta.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT != 0 {
                    return Err(failure());
                }
                chain_windows::machine_installation(&file)?;
                chain_windows::signed_program(&file, &path, "g10 Code GmbH")?;
                ids.push_str(&format!(
                    "{}:{}:{};",
                    identifier(&file)?,
                    meta.len(),
                    meta.last_write_time()
                ));
                pins.push(file);
            }
        }
        Ok(Self {
            windows,
            executable_id: crate::digest(ids.as_bytes()),
            _pins: pins,
        })
    }

    fn command(&self, name: &str, home: Option<&Path>) -> Command {
        let mut cmd = Command::new(Path::new(BIN).join(name));
        cmd.env_clear()
            .env("SystemRoot", &self.windows)
            .env("PATH", BIN)
            .current_dir(BIN)
            .creation_flags(CREATE_NO_WINDOW)
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::null());
        if let Some(path) = home {
            cmd.env("GNUPGHOME", path).arg("--homedir").arg(path);
        }
        cmd
    }
}

// There is exactly one reader per pipe. Never wait for a full buffer or an
// EOF held open by another process.
fn drain(
    pipe: &mut (impl Read + AsRawHandle),
    data: &mut Vec<u8>,
    limit: usize,
) -> io::Result<bool> {
    let mut available = 0;
    // SAFETY: the pipe and byte count remain live. No data buffer is requested.
    if unsafe {
        PeekNamedPipe(
            pipe.as_raw_handle(),
            ptr::null_mut(),
            0,
            ptr::null_mut(),
            &mut available,
            ptr::null_mut(),
        )
    } == 0
        && io::Error::last_os_error().raw_os_error() != Some(ERROR_BROKEN_PIPE as i32)
    {
        return Err(failure());
    }
    let mut buf = [0; 16384];
    let n = buf.len().min(available as usize);
    if n == 0 {
        return Ok(false);
    }
    if data.len() + n > limit {
        return Err(failure());
    }
    pipe.read_exact(&mut buf[..n])?;
    data.extend_from_slice(&buf[..n]);
    Ok(true)
}

fn collect(cmd: &mut Command, limit: usize, current: &impl Fn() -> bool) -> io::Result<Vec<u8>> {
    run(cmd, limit, None, current).map(|(out, _)| out)
}

fn run(
    cmd: &mut Command,
    limit: usize,
    payload: Option<&[u8]>,
    current: &impl Fn() -> bool,
) -> io::Result<(Vec<u8>, Vec<u8>)> {
    let start = Instant::now();
    if !current() {
        return Err(failure());
    }
    if payload.is_some() {
        cmd.stdin(Stdio::piped()).stderr(Stdio::piped());
    }
    let mut child = cmd.spawn()?;
    std::thread::scope(|scope| {
        let writer = payload.map(|bytes| {
            let input = child.stdin.take();
            scope.spawn(move || input.ok_or_else(failure)?.write_all(bytes))
        });
        let result = (|| {
            let mut pipe = child.stdout.take().ok_or_else(failure)?;
            let (mut data, mut status) = (Vec::new(), Vec::new());
            let mut done = false;
            loop {
                if !current() || start.elapsed() >= Duration::from_secs(30) {
                    return Err(failure());
                }
                let mut read = drain(&mut pipe, &mut data, limit)?;
                if let Some(errors) = &mut child.stderr {
                    read |= drain(errors, &mut status, 65536)?;
                }
                if read {
                    continue;
                } else if done {
                    return Ok((data, status));
                } else if let Some(exit) = child.try_wait()? {
                    if !exit.success() {
                        return Err(failure());
                    }
                    done = true;
                } else {
                    std::thread::sleep(Duration::from_millis(10));
                }
            }
        })();
        if result.is_err() {
            let _ = child.kill();
            let _ = child.wait();
        }
        if let Some(writer) = writer {
            writer.join().map_err(|_| failure())??;
        }
        result
    })
}

struct Profile {
    inventory: Inventory,
    install: Installation,
    _pins: Vec<File>,
}

/// Resolve only on an explicit discovery action. Ignore the caller's PATH,
/// and let gpgconf resolve the default when no home was specified.
pub fn discover(home: Option<&Path>, current: impl Fn() -> bool) -> io::Result<Inventory> {
    inspect(home, None, &current)
        .map(|p| p.inventory)
        .map_err(|_| failure())
}

pub(crate) fn rediscover(source: &Source, current: &impl Fn() -> bool) -> io::Result<Inventory> {
    if !source.valid() {
        return Err(failure());
    }
    inspect(Some(&source.home), Some(source), current)
        .map(|p| p.inventory)
        .map_err(|_| failure())
}

fn inspect(
    home: Option<&Path>,
    expected: Option<&Source>,
    current: &impl Fn() -> bool,
) -> io::Result<Profile> {
    if !current() {
        return Err(failure());
    }
    let requested = home
        .map(Path::to_owned)
        .or_else(|| std::env::var_os("GNUPGHOME").map(PathBuf::from));
    let mut pins = requested
        .as_deref()
        .map(|p| directories(p, false))
        .transpose()?;
    if let Some(source) = expected {
        let directory = pins
            .as_ref()
            .and_then(|dirs| dirs.last())
            .ok_or_else(failure)?;
        if identifier(directory)? != source.directory_id {
            return Err(failure());
        }
    }
    if let Some(path) = requested.as_deref() {
        check_profile(path)?;
    }
    let install = Installation::open()?;
    if expected.is_some_and(|s| s.executable_id != install.executable_id) {
        return Err(failure());
    }
    let mut conf = install.command("gpgconf.exe", requested.as_deref());
    let raw = collect(conf.args(["--list-dirs", "homedir"]), 8192, current)?;
    let path = std::str::from_utf8(&raw).map_err(|_| failure())?;
    let home = PathBuf::from(path.trim_end_matches(['\r', '\n']));
    if let Some(requested) = requested {
        if requested != home {
            return Err(failure());
        }
    } else {
        pins = Some(directories(&home, false)?);
    }
    let pins = pins.ok_or_else(failure)?;
    let directory_id = identifier(pins.last().ok_or_else(failure)?)?;
    check_profile(&home)?;
    let mut cmd = install.gpg(&home);
    cmd.args([
        "--pinentry-mode",
        "error",
        "--with-colons",
        "--with-secret",
        "--with-subkey-fingerprint",
        "--list-keys",
    ]);
    let listing = collect(&mut cmd, 4 * 1024 * 1024, current)?;
    check_profile(&home)?;
    if identifier(&directory(&home)?)? != directory_id || !current() {
        return Err(failure());
    }
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_err(|_| failure())?
        .as_secs();
    let inventory = Inventory {
        source: Source {
            provider: "gpg4win".into(),
            program: Path::new(BIN).join("gpg.exe"),
            home,
            directory_id,
            executable_id: install.executable_id.clone(),
        },
        keys: inventory::parse(&listing, now)?,
    };
    Ok(Profile {
        inventory,
        install,
        _pins: pins,
    })
}

impl Installation {
    fn gpg(&self, home: &Path) -> Command {
        let mut cmd = self.command("gpg.exe", Some(home));
        cmd.args([
            "--no-options",
            "--batch",
            "--no-tty",
            "--no-auto-check-trustdb",
            "--disable-dirmngr",
            "--no-auto-key-retrieve",
            "--no-auto-key-import",
            "--no-auto-key-locate",
        ]);
        cmd
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn saved_profile_is_only_probed_on_use_and_must_match_before_launch() {
        let temp = tempfile::tempdir().unwrap();
        let home = temp.path().join("synthetic");
        let mut source = Source {
            provider: "gpg4win".into(),
            program: Path::new(BIN).join("gpg.exe"),
            home: home.clone(),
            directory_id: format!("{}:{}", "0".repeat(16), "0".repeat(32)),
            executable_id: "0".repeat(64),
        };
        assert!(source.valid());
        assert!(rediscover(&source, &|| false).is_err());
        assert!(!home.exists());
        source.program = home.join("gpg.exe");
        assert!(!source.valid());
        source.program = Path::new(BIN).join("gpg.exe");
        crate::files::private_dir(&home).unwrap();
        fs::write(home.join("pubring.kbx"), b"fixture").unwrap();
        // Stop even if an unexpected path would have reached the process runner.
        let calls = std::cell::Cell::new(0);
        let current = || {
            calls.set(calls.get() + 1);
            calls.get() == 1
        };
        assert!(rediscover(&source, &current).is_err());
        assert_eq!(calls.get(), 1);
        source.directory_id = identifier(&directory(&home).unwrap()).unwrap();
        calls.set(0);
        assert!(rediscover(&source, &current).is_err());
        assert_eq!(calls.get(), 1);
    }
}
