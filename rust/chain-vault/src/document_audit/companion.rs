//! One private connection per authenticated Access. The unentitled TUI sends
//! receipt metadata only. Database keys and vault contents stay with their owners.
use super::{database, query, unavailable};
use chain_audit::{AuditStore, Details};
use chain_engine::{authz::AuditEvent, record::json};
use serde::{de::DeserializeOwned, Deserialize, Serialize};
use std::{
    ffi::{c_char, CStr},
    io::{self, Read, Write},
    net::Shutdown,
    os::{fd::OwnedFd, unix::net::UnixStream},
    path::Path,
    process::{Child, Command, Stdio},
    time::Duration,
};
use uuid::Uuid;

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
enum Request {
    Capacity,
    Append { event: String, details: Details },
    Recent { agent: Option<String> },
}
#[derive(Serialize, Deserialize)]
enum Reply {
    Capacity(u8),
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
    if id.is_nil() {
        return Err(unavailable());
    }
    let db = database(root, id)?;
    send(&mut output, &Reply::Ready)?;
    while let Some(request) = receive(&mut input, 16 * 1024)? {
        send(&mut output, &handle(&db, request)?)?;
    }
    Ok(())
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
        // Invalidate before I/O. A late or partial reply can never satisfy
        // a later request, even if it was a successful commit.
        if !std::mem::take(&mut self.active) {
            return Err(unavailable());
        }
        send(&mut self.channel, &request).map_err(|_| unavailable())?;
        let reply = receive(&mut self.channel, 256 * 1024)
            .map_err(|_| unavailable())?
            .ok_or_else(unavailable)?;
        let result = accept(reply)?;
        self.active = true;
        Ok(result)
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
