//! One private connection per authenticated Access. The entitled helper owns
//! the local receipt database and encrypted pre-edit copies. No unlock factors
//! or decrypted vault contents cross this connection.
use super::{database, query, unavailable};
use chain_audit::{AuditStore, Details};
use chain_engine::{authz::AuditEvent, record::json};
use serde::{de::DeserializeOwned, Deserialize, Serialize};
use std::{
    ffi::{c_char, CStr},
    io::{self, Read, Write},
    net::Shutdown,
    os::{fd::OwnedFd, unix::net::UnixStream},
    path::{Path, PathBuf},
    process::{Child, Command, Stdio},
    time::Duration,
};
use uuid::Uuid;

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
enum Request {
    Capacity,
    Preserve { size: u32 },
    Versions,
    Append { event: String, details: Details },
    Recent { agent: Option<String> },
}
#[derive(Serialize, Deserialize)]
enum Reply {
    Capacity(u8),
    Preserved(String),
    Versions(Vec<PathBuf>),
    Version { size: u32, digest: String },
    Ready,
    Committed,
    Events(Vec<String>),
}

fn send(mut out: impl Write, value: &impl Serialize) -> io::Result<()> {
    let bytes = serde_json::to_vec(value)?;
    let size = u32::try_from(bytes.len()).map_err(|_| unavailable())?;
    out.write_all(&size.to_be_bytes())?;
    out.write_all(&bytes)?;
    out.flush()
}

fn receive<T: DeserializeOwned>(mut input: impl Read, max: usize) -> io::Result<Option<T>> {
    let mut size = [0; 4];
    if input.read(&mut size[..1])? == 0 {
        return Ok(None);
    }
    input.read_exact(&mut size[1..])?;
    let n = u32::from_be_bytes(size) as usize;
    if n == 0 || n > max {
        return Err(unavailable());
    }
    let mut bytes = vec![0; n];
    input.read_exact(&mut bytes)?;
    serde_json::from_slice(&bytes)
        .map(Some)
        .map_err(|_| unavailable())
}

fn event(encoded: &str) -> io::Result<AuditEvent> {
    json::parse(encoded.as_bytes())
        .and_then(|v| AuditEvent::from_json(&v))
        .map_err(|_| unavailable())
}

fn handle(db: &AuditStore, request: Request) -> io::Result<Reply> {
    match request {
        Request::Preserve { .. } | Request::Versions => Err(unavailable()),
        Request::Capacity => db
            .capacity_percent()
            .map(Reply::Capacity)
            .map_err(|_| unavailable()),
        Request::Append {
            event: row,
            details,
        } => {
            db.append(&event(&row)?, &details)
                .map_err(|_| unavailable())?;
            Ok(Reply::Committed)
        }
        Request::Recent { agent } => Ok(Reply::Events(
            query(db, agent.as_deref())?
                .iter()
                .map(AuditEvent::encode)
                .collect(),
        )),
    }
}

fn serve(root: &Path) -> io::Result<()> {
    let mut input = io::stdin().lock();
    let mut output = io::stdout().lock();
    let mut id = [0; 16];
    input.read_exact(&mut id)?;
    let id = Uuid::from_bytes(id);
    // The signed host supplies the authenticated .../Chain/Audit/<scope> root.
    let audit = root
        .parent()
        .filter(|dir| dir.ends_with("Chain/Audit"))
        .ok_or_else(unavailable)?;
    let home = audit.parent().ok_or_else(unavailable)?;
    // A restore must work even when the original vault and local history
    // are gone. A zero ID allows exactly one read, never a database open.
    if id.is_nil() {
        send(&mut output, &Reply::Ready)?;
        let path: PathBuf = receive(&mut input, 8192)?.ok_or_else(unavailable)?;
        return send_version(home, &path, &mut output);
    }
    let db = database(root, id)?;
    let backups = crate::backups::Backups::new(home, id);
    send(&mut output, &Reply::Ready)?;
    while let Some(request) = receive(&mut input, 16 * 1024)? {
        let reply = match request {
            Request::Preserve { size } => preserve(&backups, &mut input, size)?,
            Request::Versions => Reply::Versions(backups.versions()?),
            other => handle(&db, other)?,
        };
        send(&mut output, &reply)?;
    }
    Ok(())
}

fn send_version(home: &Path, path: &Path, mut output: impl Write) -> io::Result<()> {
    let source = path
        .file_name()
        .and_then(|s| s.to_str())
        .and_then(|name| name.split('.').next())
        .and_then(|s| Uuid::parse_str(s).ok())
        .ok_or_else(unavailable)?;
    // Only return ciphertext from the fixed, private inventory. Never open a
    // path supplied by the caller, even if it names the same file via a link.
    let owned = crate::backups::Backups::new(home, source)
        .versions()?
        .into_iter()
        .find(|p| p == path)
        .ok_or_else(unavailable)?;
    let bytes = crate::files::read(&owned, crate::kdbx::MAX_FILE)?;
    send(
        &mut output,
        &Reply::Version {
            size: bytes.len() as u32,
            digest: crate::digest(&bytes),
        },
    )?;
    output.write_all(&bytes)?;
    output.flush()
}

fn receive_version(mut input: impl Read) -> io::Result<Vec<u8>> {
    let Some(Reply::Version { size, digest }) = receive(&mut input, 256)? else {
        return Err(unavailable());
    };
    if !(1..=crate::kdbx::MAX_FILE).contains(&u64::from(size)) {
        return Err(unavailable());
    }
    let mut bytes = vec![0; size as usize];
    input.read_exact(&mut bytes)?;
    if crate::digest(&bytes) != digest {
        return Err(unavailable());
    }
    Ok(bytes)
}

pub(crate) fn read_version(helper: &Path, path: &Path) -> io::Result<Vec<u8>> {
    let mut client = Client::open(helper, Uuid::nil())?;
    client.active = false;
    send(&mut client.channel, &path)?;
    let bytes = receive_version(&mut client.channel)?;
    client.active = true;
    Ok(bytes)
}

fn preserve(
    backups: &crate::backups::Backups,
    mut input: impl Read,
    size: u32,
) -> io::Result<Reply> {
    if !(1..=crate::kdbx::MAX_FILE).contains(&u64::from(size)) {
        return Err(unavailable());
    }
    let mut bytes = vec![0; size as usize];
    input.read_exact(&mut bytes)?;
    backups.preserve(&bytes)?;
    Ok(Reply::Preserved(crate::digest(&bytes)))
}

#[no_mangle]
unsafe extern "C" fn chain_document_serve_history(root: *const c_char) -> bool {
    if root.is_null() {
        return false;
    }
    std::panic::catch_unwind(|| {
        // SAFETY: the signed host supplies a NUL-terminated path for this call.
        let path = unsafe { CStr::from_ptr(root) }
            .to_str()
            .map_err(|_| unavailable())?;
        serve(Path::new(path))
    })
    .is_ok_and(|result| result.is_ok())
}

pub(crate) struct Client {
    child: Child,
    channel: UnixStream,
    active: bool,
}

impl Client {
    pub(super) fn open(helper: &Path, vault: Uuid) -> io::Result<Self> {
        unsafe extern "C" {
            fn chain_apple_policy_peer(pid: libc::pid_t) -> bool;
        }
        let (channel, peer) = UnixStream::pair()?;
        let timeout = Some(Duration::from_secs(8));
        channel.set_read_timeout(timeout)?;
        channel.set_write_timeout(timeout)?;
        let child = Command::new(helper)
            .arg("--mac-keepass-history")
            .stdin(Stdio::from(OwnedFd::from(peer.try_clone()?)))
            .stdout(Stdio::from(OwnedFd::from(peer)))
            .stderr(Stdio::null())
            .spawn()?;
        let mut client = Self {
            child,
            channel,
            active: false,
        };
        // SAFETY: the child is still owned and unreaped. The CLI independently
        // verifies our signature before reading this stream.
        if !unsafe { chain_apple_policy_peer(client.child.id() as libc::pid_t) } {
            return Err(unavailable());
        }
        client.channel.write_all(vault.as_bytes())?;
        if !matches!(receive(&mut client.channel, 64)?, Some(Reply::Ready)) {
            return Err(unavailable());
        }
        client.active = true;
        Ok(client)
    }

    fn request<T>(
        &mut self,
        request: Request,
        accept: impl FnOnce(Reply) -> io::Result<T>,
    ) -> io::Result<T> {
        self.request_with_payload(request, &[], accept)
    }

    fn request_with_payload<T>(
        &mut self,
        request: Request,
        payload: &[u8],
        accept: impl FnOnce(Reply) -> io::Result<T>,
    ) -> io::Result<T> {
        // Invalidate before I/O. A late or partial reply can never satisfy
        // a later request, even if it was a successful commit.
        if !std::mem::take(&mut self.active) {
            return Err(unavailable());
        }
        send(&mut self.channel, &request).map_err(|_| unavailable())?;
        self.channel.write_all(payload).map_err(|_| unavailable())?;
        let reply = receive(&mut self.channel, 256 * 1024)
            .map_err(|_| unavailable())?
            .ok_or_else(unavailable)?;
        let result = accept(reply)?;
        self.active = true;
        Ok(result)
    }

    pub(crate) fn preserve(&mut self, bytes: &[u8]) -> io::Result<()> {
        let size = u32::try_from(bytes.len()).map_err(|_| unavailable())?;
        self.request_with_payload(Request::Preserve { size }, bytes, |reply| match reply {
            Reply::Preserved(hash) if hash == crate::digest(bytes) => Ok(()),
            _ => Err(unavailable()),
        })
    }

    pub(crate) fn versions(&mut self) -> io::Result<Vec<PathBuf>> {
        self.request(Request::Versions, |reply| match reply {
            Reply::Versions(paths)
                if paths.len() <= 1024 && paths.iter().all(|p| p.is_absolute()) =>
            {
                Ok(paths)
            }
            _ => Err(unavailable()),
        })
    }

    pub(super) fn append(&mut self, row: &AuditEvent, details: &Details) -> io::Result<()> {
        self.request(
            Request::Append {
                event: row.encode(),
                details: details.clone(),
            },
            |reply| match reply {
                Reply::Committed => Ok(()),
                _ => Err(unavailable()),
            },
        )
    }

    pub(super) fn events(&mut self, agent: Option<&str>) -> io::Result<Vec<AuditEvent>> {
        self.request(
            Request::Recent {
                agent: agent.map(str::to_owned),
            },
            |reply| match reply {
                Reply::Events(rows) if rows.len() <= 100 => rows
                    .iter()
                    .map(|s| {
                        let row = event(s)?;
                        if agent.is_some_and(|name| row.actor.strip_prefix("agent:") != Some(name))
                        {
                            return Err(unavailable());
                        }
                        Ok(row)
                    })
                    .collect(),
                _ => Err(unavailable()),
            },
        )
    }

    pub(super) fn capacity_percent(&mut self) -> io::Result<u8> {
        self.request(Request::Capacity, |reply| match reply {
            Reply::Capacity(percent @ 0..=100) => Ok(percent),
            _ => Err(unavailable()),
        })
    }
}

impl Drop for Client {
    fn drop(&mut self) {
        let _ = self.channel.shutdown(Shutdown::Both);
        // Allow SQLite to close cleanly, but never stall a lock on a hung helper.
        if self.active {
            for _ in 0..25 {
                match self.child.try_wait() {
                    Ok(Some(_)) => return,
                    Err(_) => break,
                    Ok(None) => std::thread::sleep(Duration::from_millis(10)),
                }
            }
        }
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn restore_returns_only_inventory_ciphertext_and_checks_the_complete_reply() {
        let dir = tempfile::tempdir().unwrap();
        let backups = crate::backups::Backups::new(dir.path(), Uuid::new_v4());
        backups.preserve(b"fixture").unwrap();
        let owned = backups.versions().unwrap().pop().unwrap();
        let mut frame = vec![];
        send_version(dir.path(), &owned, &mut frame).unwrap();
        assert_eq!(receive_version(frame.as_slice()).unwrap(), b"fixture");
        *frame.last_mut().unwrap() ^= 1;
        assert!(receive_version(frame.as_slice()).is_err());
        frame.pop();
        assert!(receive_version(frame.as_slice()).is_err());
        let other = dir.path().join(owned.file_name().unwrap());
        std::fs::write(&other, b"other").unwrap();
        assert!(send_version(dir.path(), &other, io::sink()).is_err());
        std::fs::remove_file(&owned).unwrap();
        std::os::unix::fs::symlink(&other, &owned).unwrap();
        assert!(send_version(dir.path(), &owned, io::sink()).is_err());
    }
    #[test]
    fn only_complete_bounded_backups_receive_a_digest() {
        let dir = tempfile::tempdir().unwrap();
        let backups = crate::backups::Backups::new(dir.path(), Uuid::new_v4());
        for size in [0, 8, u32::MAX] {
            assert!(preserve(&backups, &b"fixture"[..], size).is_err());
        }
        assert!(backups.versions().unwrap().is_empty());
        assert!(
            matches!(preserve(&backups, &b"fixture"[..], 7), Ok(Reply::Preserved(hash)) if hash == crate::digest(b"fixture"))
        );
        assert_eq!(backups.versions().unwrap().len(), 1);
    }
    #[test]
    fn missing_or_incorrect_acknowledgements_permanently_stop_access() {
        assert!(Client::open(Path::new("/bin/cat"), Uuid::new_v4()).is_err());
        for wrong_reply in [false, true] {
            let (channel, mut other) = UnixStream::pair().unwrap();
            let child = Command::new("/usr/bin/true").spawn().unwrap();
            let mut client = Client {
                child,
                channel,
                active: true,
            };
            if wrong_reply {
                send(&mut other, &Reply::Ready).unwrap();
                send(&mut other, &Reply::Committed).unwrap();
            }
            other.shutdown(Shutdown::Write).unwrap();
            let append = |client: &mut Client| client.append(&sample("human"), &Details::default());
            assert!(append(&mut client).is_err());
            assert!(!client.active);
            assert!(append(&mut client).is_err());
        }
    }

    fn sample(actor: &str) -> AuditEvent {
        AuditEvent {
            id: Uuid::new_v4().to_string(),
            actor: actor.into(),
            operation: "read".into(),
            outcome: "succeeded".into(),
            item_id: Some(Uuid::new_v4().to_string()),
            request_id: Uuid::new_v4().to_string(),
            time: 1_767_323_045.0,
        }
    }

    #[test]
    fn simultaneous_native_and_terminal_receipts_keep_agent_queries_scoped() {
        use std::os::unix::fs::PermissionsExt;
        let dir = tempfile::Builder::new()
            .permissions(std::fs::Permissions::from_mode(0o700))
            .tempdir()
            .unwrap();
        let id = Uuid::new_v4();
        let native = AuditStore::create(dir.path(), id, &[7; 32]).unwrap();
        let host = AuditStore::open(dir.path(), id, &[7; 32]).unwrap();
        std::thread::scope(|scope| {
            scope.spawn(move || {
                for _ in 0..4 {
                    native
                        .append(&sample("human"), &Details::default())
                        .unwrap();
                }
            });
            for actor in ["agent:first", "agent:second"] {
                let row = sample(actor);
                let result = handle(
                    &host,
                    Request::Append {
                        event: row.encode(),
                        details: Details::for_event(&row),
                    },
                )
                .unwrap();
                assert!(matches!(result, Reply::Committed));
            }
        });
        let all = query(&host, None).unwrap();
        assert_eq!(all.len(), 6);
        let Reply::Events(filtered) = handle(
            &host,
            Request::Recent {
                agent: Some("first".into()),
            },
        )
        .unwrap() else {
            panic!()
        };
        assert_eq!(filtered.len(), 1);
        assert_eq!(event(&filtered[0]).unwrap().actor, "agent:first");
        assert!(matches!(
            handle(&host, Request::Capacity),
            Ok(Reply::Capacity(0..=100))
        ));
        assert_eq!(query(&host, None).unwrap(), all);
    }
    #[test]
    fn bounded_frames_require_complete_valid_replies() {
        let mut bytes = vec![];
        send(&mut bytes, &Reply::Committed).unwrap();
        for n in 1..bytes.len() {
            assert!(receive::<Reply>(&bytes[..n], 64).is_err());
        }
        assert!(receive::<Reply>(&bytes[..], 1).is_err());
        assert!(matches!(
            receive(&bytes[..], 64),
            Ok(Some(Reply::Committed))
        ));
        assert!(receive::<Reply>(&[0xff; 4][..], 64).is_err());
    }

    #[test]
    fn only_verified_files_at_the_same_location_share_history() {
        let dir = tempfile::tempdir().unwrap();
        let original = dir.path().join("source.kdbx");
        let copy = dir.path().join("copy.kdbx");
        std::fs::write(&original, b"fixture").unwrap();
        std::fs::copy(&original, &copy).unwrap();
        let root = Uuid::new_v4();
        let id = |p: &Path, r| super::super::identity(p, r, Uuid::new_v4()).unwrap();
        assert_eq!(id(&original, root), id(&original, root));
        assert_ne!(id(&original, root), id(&copy, root));
        assert_ne!(id(&original, root), id(&original, Uuid::new_v4()));
    }
}
