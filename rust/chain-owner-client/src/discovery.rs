//! Query only the signed account helper selected by the operator. The helper
//! applies its own Keychain namespace and records audit receipts for vault.list.
use super::{named_rows, owner_command, Failure};
use std::{
    io::{ErrorKind, Read},
    os::fd::AsRawFd,
    path::Path,
    process::Stdio,
    thread,
    time::{Duration, Instant},
};

pub struct Inventory {
    pub keychain: Vec<(String, String)>,
    pub files: Vec<(String, String)>,
    pub aliases: Vec<(String, String)>,
    pub selectors: std::collections::BTreeMap<String, String>,
    /// An explicitly selected Mac launch vault, if the terminal also knows it.
    pub mac_default: Option<String>,
}

pub fn list_vaults(helper: &Path) -> Result<Inventory, Failure> {
    inventory(query(helper, "list")?)
}

fn inventory(mut result: serde_json::Value) -> Result<Inventory, Failure> {
    let mut files = vec![];
    let mut aliases = vec![];
    let mut selectors = std::collections::BTreeMap::new();
    let mut mac_default = None;
    for row in result.as_array().ok_or(Failure::Protocol)? {
        if row["macDefault"] == true {
            let id = row["id"]
                .as_str()
                .filter(|id| super::wire::valid_uuid(id))
                .ok_or(Failure::Protocol)?;
            let kind = match row["backend"].as_str() {
                Some("keychain") => Some("keychain"),
                Some("keepass") if row["nativeOnly"] == false => Some("keepass"),
                Some("keepass") if row["nativeOnly"] == true => None,
                _ => return Err(Failure::Protocol),
            };
            if let Some(kind) = kind {
                if mac_default
                    .replace(format!("{kind}:{}", id.to_ascii_lowercase()))
                    .is_some()
                {
                    return Err(Failure::Protocol);
                }
            }
        }
        if let (Some(id), Some(alias), Some(kind)) = (
            row["id"].as_str(),
            row["alias"].as_str(),
            row["backend"].as_str(),
        ) {
            if alias.len() > 64
                || alias.is_empty()
                || !alias
                    .bytes()
                    .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
            {
                return Err(Failure::Protocol);
            }
            selectors.insert(
                format!("{kind}:{}", id.to_ascii_lowercase()),
                alias.to_owned(),
            );
        }
        if row["backend"] == "keepass" && row["nativeOnly"].is_boolean() {
            let name = row["name"].as_str().filter(|n| {
                !n.trim().is_empty() && n.len() <= 256 && !n.chars().any(char::is_control)
            });
            let path = row["path"]
                .as_str()
                .filter(|p| p.starts_with('/') && !p.chars().any(char::is_control));
            if let (Some(name), Some(path)) = (name, path) {
                let destination = if row["nativeOnly"] == true {
                    &mut files
                } else {
                    &mut aliases
                };
                destination.push((name.to_owned(), path.to_owned()));
            }
        }
    }
    if files.len() + aliases.len() > 256 {
        return Err(Failure::Protocol);
    }
    // Legacy helpers only list Apple descriptors. File registration IDs
    // must never become Apple selectors, even if the names match.
    result
        .as_array_mut()
        .ok_or(Failure::Protocol)?
        .retain(|row| {
            row.get("backend").map_or(true, |kind| kind == "keychain") && row.get("path").is_none()
        });
    Ok(Inventory {
        keychain: named_rows(&result, 64, 128)?,
        files,
        aliases,
        selectors,
        mac_default,
    })
}

#[test]
fn startup_requires_an_explicit_default_and_a_terminal_registration() {
    let id = "A1111111-1111-4111-8111-111111111111";
    let mut row = serde_json::json!({"backend":"keepass","id":id,"name":"Work","path":"/Synthetic/Work.kdbx","nativeOnly":true,"macDefault":true});
    let parse = |row: &serde_json::Value| inventory(serde_json::json!([row])).unwrap().mac_default;
    assert_eq!(parse(&row), None);
    row["nativeOnly"] = false.into();
    assert_eq!(
        parse(&row),
        Some(format!("keepass:{}", id.to_ascii_lowercase()))
    );
    row["macDefault"] = false.into();
    assert_eq!(parse(&row), None);
    let apple = serde_json::json!({"backend":"keychain","id":id,"name":"Work","macDefault":true});
    assert_eq!(
        parse(&apple),
        Some(format!("keychain:{}", id.to_ascii_lowercase()))
    );
    assert!(inventory(serde_json::json!([apple, apple])).is_err());
}

pub fn document_folder(helper: &Path) -> Result<std::path::PathBuf, Failure> {
    let value = query(helper, "drive-folder")?;
    let folder = Path::new(
        value
            .get("path")
            .and_then(|p| p.as_str())
            .ok_or(Failure::Protocol)?,
    );
    if !folder.is_absolute() || !folder.is_dir() {
        return Err(Failure::Unavailable);
    }
    Ok(folder.to_owned())
}

fn query(helper: &Path, operation: &str) -> Result<serde_json::Value, Failure> {
    const LIMIT: usize = 1024 * 1024 + 128 * 1024;
    let deadline = Instant::now() + Duration::from_secs(5);
    let mut child = owner_command(helper)
        .args(["vault", operation])
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .map_err(|_| Failure::Unavailable)?;
    let result = (|| {
        let mut reader = child.stdout.take().ok_or(Failure::Unavailable)?;
        let mut bytes = Vec::new();
        let mut buf = [0; 4096];
        loop {
            let remaining = deadline
                .checked_duration_since(Instant::now())
                .ok_or(Failure::Timeout)?;
            let mut fd = libc::pollfd {
                fd: reader.as_raw_fd(),
                events: libc::POLLIN,
                revents: 0,
            };
            // SAFETY: fd points to one valid descriptor owned by our sole reader.
            let ready = unsafe { libc::poll(&mut fd, 1, remaining.as_millis().max(1) as i32) };
            if ready == 0 {
                return Err(Failure::Timeout);
            }
            if ready < 0 {
                if std::io::Error::last_os_error().kind() == ErrorKind::Interrupted {
                    continue;
                }
                return Err(Failure::Unavailable);
            }
            match reader.read(&mut buf) {
                Ok(0) => break,
                Ok(n) if bytes.len() + n <= LIMIT => bytes.extend_from_slice(&buf[..n]),
                Ok(_) => return Err(Failure::Protocol),
                Err(e) if e.kind() == ErrorKind::Interrupted => continue,
                Err(_) => return Err(Failure::Unavailable),
            }
        }
        loop {
            if let Some(status) = child.try_wait().map_err(|_| Failure::Unavailable)? {
                if !status.success() {
                    return Err(Failure::Unavailable);
                }
                break;
            }
            if Instant::now() >= deadline {
                return Err(Failure::Timeout);
            }
            thread::sleep(Duration::from_millis(10));
        }
        serde_json::from_slice(&bytes).map_err(|_| Failure::Protocol)
    })();
    if result.is_err() {
        let _ = child.kill();
        let _ = child.wait();
    }
    result
}
