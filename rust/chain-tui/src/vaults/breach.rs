//! Owner opt-in transport for the padded public range API. The process receives
//! one prefix and a fixed endpoint. Parsing and matching live in the Rust core.
use chain_engine::record::health::{self, RangePlan};
use std::{
    collections::BTreeSet,
    io::{self, Read},
    path::PathBuf,
    process::{Command, Stdio},
    time::{Duration, Instant},
};

#[cfg(unix)]
fn executable() -> io::Result<PathBuf> {
    Ok("/usr/bin/curl".into())
}

#[cfg(windows)]
fn executable() -> io::Result<PathBuf> {
    use std::os::windows::ffi::OsStringExt;
    use windows_sys::Win32::System::SystemInformation::GetSystemDirectoryW;
    let mut buffer = [0u16; 32768];
    let written = unsafe { GetSystemDirectoryW(buffer.as_mut_ptr(), buffer.len() as u32) } as usize;
    if written == 0 || written >= buffer.len() {
        return Err(io::Error::last_os_error());
    }
    Ok(PathBuf::from(std::ffi::OsString::from_wide(&buffer[..written])).join("curl.exe"))
}

fn failed() -> io::Error {
    io::Error::other("Breach lookup incomplete. No clean result is available.")
}

fn lookup(prefix: &str, timeout: Duration) -> io::Result<Vec<u8>> {
    if prefix.len() != 5
        || !prefix
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'A'..=b'F').contains(&b))
    {
        return Err(failed());
    }
    let mut child = Command::new(executable()?)
        .env_clear().args(["-q","--silent","--fail","--proto","=https","--max-redirs","0","--max-time"])
        .arg(format!("{:.3}",timeout.as_secs_f64().max(0.001)))
        .args(["--max-filesize","262144","--header","Add-Padding: true","--header","Accept: text/plain",
        "--user-agent","Chain-Password-Health","--write-out","\n%{http_code}","--"])
        .arg(format!("https://api.pwnedpasswords.com/range/{prefix}"))
        .stdin(Stdio::null()).stderr(Stdio::null()).stdout(Stdio::piped()).spawn()
        .map_err(|_|io::Error::other("System curl is unavailable. Run a local password check or install the system HTTP client."))?;
    let mut bytes = Vec::new();
    let max = health::RANGE_BYTES + 4;
    let read = child
        .stdout
        .take()
        .ok_or_else(failed)?
        .take(max as u64 + 1)
        .read_to_end(&mut bytes);
    if read.is_err() || bytes.len() > max {
        let _ = child.kill();
    }
    let status = child.wait()?;
    if !status.success() || read.is_err() || bytes.len() > max || !bytes.ends_with(b"\n200") {
        return Err(failed());
    }
    bytes.truncate(bytes.len() - 4);
    Ok(bytes)
}

pub(super) fn check(
    plan: RangePlan,
    current: impl Fn() -> io::Result<()>,
) -> io::Result<BTreeSet<String>> {
    let deadline = Instant::now() + Duration::from_secs(60);
    let mut matches = BTreeSet::new();
    for (prefix, suffixes) in plan {
        current()?;
        let left = deadline
            .checked_duration_since(Instant::now())
            .filter(|t| !t.is_zero())
            .ok_or_else(failed)?;
        let response = lookup(&prefix, left.min(Duration::from_secs(5)))?;
        for suffix in health::parse_range(&response).map_err(|_| failed())? {
            if let Some(ids) = suffixes.get(suffix) {
                matches.extend(ids.iter().cloned());
            }
        }
    }
    current()?;
    Ok(matches)
}
