//! Only run Git after repository approval. Pin the program, worktree and
//! .git entry, including the target of a linked worktree's pointer file.
use super::*;
use std::{
    fs,
    os::windows::{
        fs::{MetadataExt, OpenOptionsExt},
        io::{FromRawHandle, OwnedHandle},
        process::CommandExt,
    },
    process::{Child, Command, Stdio},
    ptr, thread,
};
use windows_sys::Win32::{
    Foundation::ERROR_BROKEN_PIPE,
    Storage::FileSystem::{
        GetDriveTypeW, FILE_ATTRIBUTE_REPARSE_POINT, FILE_FLAG_BACKUP_SEMANTICS,
        FILE_FLAG_OPEN_REPARSE_POINT, FILE_READ_ATTRIBUTES, FILE_SHARE_READ, FILE_SHARE_WRITE,
        READ_CONTROL,
    },
    System::{
        JobObjects::*, Pipes::PeekNamedPipe, Threading::CREATE_NO_WINDOW,
        WindowsProgramming::DRIVE_FIXED,
    },
};

const GIT: &str = r"C:\Program Files\Git";
const BINS: [&str; 2] = [r"ucrt64\bin", r"mingw64\bin"];

fn pin_dirs(path: &Path, machine: bool) -> io::Result<Vec<File>> {
    let raw = path.to_str().ok_or_else(failed)?;
    if !local(raw)
        || !payload::visible(raw)
        || raw.len() > 4096
        || raw[3..]
            .split(['\\', '/'])
            .any(|part| part.is_empty() || part.ends_with([' ', '.']))
    {
        return Err(failed());
    }
    let root = [raw.as_bytes()[0] as u16, b':' as u16, b'\\' as u16, 0];
    // SAFETY: local() required a drive path, and root is NUL-terminated.
    if unsafe { GetDriveTypeW(root.as_ptr()) } != DRIVE_FIXED {
        return Err(failed());
    }
    let mut handles = Vec::new();
    for part in path.ancestors().collect::<Vec<_>>().into_iter().rev() {
        let file = OpenOptions::new()
            .access_mode(FILE_READ_ATTRIBUTES | READ_CONTROL)
            .share_mode(FILE_SHARE_READ | FILE_SHARE_WRITE)
            .custom_flags(FILE_FLAG_OPEN_REPARSE_POINT | FILE_FLAG_BACKUP_SEMANTICS)
            .open(part)?;
        let meta = file.metadata()?;
        if !meta.is_dir() || meta.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT != 0 {
            return Err(failed());
        }
        if machine && part.parent().is_some() {
            chain_windows::machine_installation(&file)?;
        }
        handles.push(file);
    }
    if !machine {
        chain_windows::private_file(handles.last().ok_or_else(failed)?)?;
    }
    Ok(handles)
}

fn pin_file(path: &Path) -> io::Result<File> {
    let file = OpenOptions::new()
        .read(true)
        .share_mode(FILE_SHARE_READ)
        .custom_flags(FILE_FLAG_OPEN_REPARSE_POINT)
        .open(path)?;
    let meta = file.metadata()?;
    if !meta.is_file() || meta.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT != 0 {
        return Err(failed());
    }
    Ok(file)
}

pub(super) struct Repository {
    pub root: PathBuf,
    pub program: PathBuf,
    pub helper: String,
    home: PathBuf,
    git_dir: PathBuf,
    _pins: Vec<File>,
}

impl Repository {
    pub fn open(root: PathBuf) -> io::Result<Self> {
        let mut pins = pin_dirs(&root, false)?;
        let dot = root.join(".git");
        let meta = fs::symlink_metadata(&dot)?;
        if meta.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT != 0 {
            return Err(failed());
        }
        let git_dir = if meta.is_dir() {
            dot
        } else {
            let pointer = pin_file(&dot)?;
            chain_windows::private_file(&pointer)?;
            let mut text = String::new();
            (&pointer).take(4097).read_to_string(&mut text)?;
            if text.len() > 4096 {
                return Err(failed());
            }
            let path = text
                .strip_prefix("gitdir: ")
                .ok_or_else(failed)?
                .trim_end_matches(['\r', '\n']);
            pins.push(pointer);
            PathBuf::from(path)
        };
        pins.extend(pin_dirs(&git_dir, false)?);
        let home = PathBuf::from(std::env::var_os("USERPROFILE").ok_or_else(failed)?);
        pins.extend(pin_dirs(&home, false)?);
        let bin = BINS
            .iter()
            .map(|dir| Path::new(GIT).join(dir))
            .find(|bin| bin.join("git.exe").is_file())
            .ok_or_else(failed)?;
        pins.extend(pin_dirs(&bin, true)?);
        let program = bin.join("git.exe");
        let git = pin_file(&program)?;
        chain_windows::machine_installation(&git)?;
        chain_windows::signed_program(&git, &program, "Johannes Schindelin")?;
        pins.push(git);
        let exe = std::env::current_exe()?;
        let helper = exe.to_str().ok_or_else(failed)?;
        if !local(helper) || !payload::visible(helper) {
            return Err(failed());
        }
        pins.push(pin_file(&exe)?);
        pins.push(pin_file(&exe.with_file_name("opentui.dll"))?);
        Ok(Self {
            root,
            program,
            helper: helper.replace('\\', "/"),
            home,
            git_dir,
            _pins: pins,
        })
    }

    pub fn command(&self) -> Command {
        let mut cmd = Command::new(&self.program);
        cmd.current_dir(&self.root)
            .env_clear()
            .env("SystemRoot", r"C:\Windows")
            .env("HOME", &self.home)
            .env("USERPROFILE", &self.home)
            .env(
                "PATH",
                r"C:\Program Files\Git\cmd;C:\Program Files\Git\usr\bin;C:\Windows\System32",
            )
            .env("LC_ALL", "C")
            .env("GIT_TERMINAL_PROMPT", "0")
            .env("GIT_NO_LAZY_FETCH", "1")
            .env("GIT_CONFIG_NOSYSTEM", "1")
            .args([
                "--no-replace-objects",
                "-c",
                "core.fsmonitor=false",
                "-c",
                "maintenance.auto=false",
            ])
            .creation_flags(CREATE_NO_WINDOW)
            .stdin(Stdio::null())
            .stderr(Stdio::null())
            .stdout(Stdio::null());
        cmd
    }

    fn collect(
        &self,
        args: &[&str],
        limit: usize,
        current: &impl Fn() -> bool,
    ) -> io::Result<(i32, Vec<u8>)> {
        if !current() {
            return Err(failed());
        }
        let mut task = Running::start(self.command().args(args).stdout(Stdio::piped()))?;
        let mut pipe = task.child.stdout.take().ok_or_else(failed)?;
        let mut data = Vec::new();
        let mut exit = None;
        loop {
            if !current() {
                return Err(failed());
            }
            let mut available = 0;
            // SAFETY: the pipe is open, and only the byte count is requested.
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
                return Err(failed());
            }
            let n = available as usize;
            if data.len() + n > limit {
                return Err(failed());
            }
            if n > 0 {
                let old = data.len();
                data.resize(old + n, 0);
                pipe.read_exact(&mut data[old..])?;
            } else if let Some(code) = exit {
                return Ok((code, data));
            } else if let Some(status) = task.child.try_wait()? {
                exit = Some(status.code().ok_or_else(failed)?);
            } else {
                thread::sleep(Duration::from_millis(5));
            }
        }
    }

    fn line(&self, args: &[&str], current: &impl Fn() -> bool) -> io::Result<String> {
        let (code, bytes) = self.collect(args, 8192, current)?;
        let s = std::str::from_utf8(&bytes)
            .map_err(|_| failed())?
            .strip_suffix('\n')
            .ok_or_else(failed)?;
        if code != 0 || !payload::visible(s) {
            return Err(failed());
        }
        Ok(s.into())
    }

    pub fn snapshot(&self, current: &impl Fn() -> bool) -> io::Result<Snapshot> {
        chain_windows::private(&self.root)?;
        chain_windows::private(&self.git_dir)?;
        if Path::new(&self.line(&["rev-parse", "--show-toplevel"], current)?) != self.root
            || Path::new(&self.line(&["rev-parse", "--absolute-git-dir"], current)?) != self.git_dir
        {
            return Err(failed());
        }
        let branch = self.line(&["symbolic-ref", "HEAD"], current)?;
        let tree = self.line(&["write-tree"], current)?;
        let (code, head) =
            self.collect(&["rev-parse", "--verify", "--quiet", "HEAD"], 128, current)?;
        let parent = match code {
            0 => {
                let id = std::str::from_utf8(&head)
                    .map_err(|_| failed())?
                    .strip_suffix('\n')
                    .ok_or_else(failed)?;
                if !payload::object(id)
                    || self.line(&["rev-parse", "HEAD^{tree}"], current)? == tree
                {
                    return Err(failed());
                }
                Some(id.to_owned())
            }
            1 if head.is_empty()
                && self.collect(&["show-ref", "--verify", "--quiet", &branch], 128, current)?
                    == (1, vec![]) =>
            {
                None
            }
            _ => return Err(failed()),
        };
        let result = Snapshot {
            branch,
            tree,
            parent,
        };
        if !result.valid() {
            return Err(failed());
        }
        Ok(result)
    }

    pub fn verify(
        &self,
        original: &Snapshot,
        message: &str,
        bytes: &[u8],
        signature: &[u8],
        current: &impl Fn() -> bool,
    ) -> io::Result<String> {
        let head = || self.line(&["rev-parse", "--verify", "HEAD"], current);
        let branch = || self.line(&["symbolic-ref", "HEAD"], current);
        let id = head()?;
        if !payload::object(&id) || branch()? != original.branch {
            return Err(failed());
        }
        let (code, object) = self.collect(&["cat-file", "commit", &id], 98304, current)?;
        if code != 0
            || !original.matches_commit(bytes, message, signature, &object)
            || head()? != id
            || branch()? != original.branch
        {
            return Err(failed());
        }
        Ok(id)
    }
}

// Close the job on cancellation or an owner exit. Do not leave a hook or
// helper waiting indefinitely while Git owns the index.
pub(super) struct Running {
    pub child: Child,
    _job: OwnedHandle,
}

impl Running {
    pub fn start(cmd: &mut Command) -> io::Result<Self> {
        // SAFETY: create a private unnamed job. The structure lives across
        // SetInformationJobObject and both handles stay open until drop.
        unsafe {
            let raw = CreateJobObjectW(ptr::null(), ptr::null());
            if raw.is_null() {
                return Err(failed());
            }
            let job = OwnedHandle::from_raw_handle(raw);
            let mut limits = JOBOBJECT_EXTENDED_LIMIT_INFORMATION::default();
            limits.BasicLimitInformation.LimitFlags = JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE;
            if SetInformationJobObject(
                raw,
                JobObjectExtendedLimitInformation,
                ptr::addr_of!(limits).cast(),
                size_of_val(&limits) as u32,
            ) == 0
            {
                return Err(failed());
            }
            let mut child = cmd.spawn()?;
            if AssignProcessToJobObject(raw, child.as_raw_handle()) == 0 {
                let _ = child.kill();
                let _ = child.wait();
                return Err(failed());
            }
            Ok(Self { child, _job: job })
        }
    }
}
