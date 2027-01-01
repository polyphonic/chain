//! A dedicated console owns the registration, key and worktree. The stdio
//! process can forward only a subject. It cannot supply either approval.
use super::*;
use crate::vaults::sharing;
use chain_engine::{authz::ApprovalLimiter, record::Code};
use interprocess::{
    local_socket::{prelude::*, GenericNamespaced, ListenerNonblockingMode, ListenerOptions, Name},
    os::windows::{local_socket::ListenerOptionsExt, security_descriptor::SecurityDescriptor},
};
use std::{cell::RefCell, thread, time::SystemTime};

struct Scope {
    vault: Uuid,
    signer: Uuid,
    agent: String,
    repo: PathBuf,
    home: PathBuf,
}

impl Scope {
    fn endpoint(&self) -> io::Result<Name<'static>> {
        let identity =
            serde_json::to_vec(&(&self.home, self.vault, self.signer, &self.agent, &self.repo))?;
        format!("chain-git-share-{}", chain_vault::digest(&identity))
            .to_ns_name::<GenericNamespaced>()
    }

    fn request(
        &self,
        message: &str,
        until: Instant,
        alive: &mut dyn FnMut() -> io::Result<()>,
    ) -> io::Result<String> {
        if !payload::subject(message) || Instant::now() >= until {
            return Err(failed());
        }
        alive()?;
        let mut stream = LocalSocketStream::connect(self.endpoint()?)?;
        stream.set_nonblocking(true)?;
        let owner = peer::companion(&stream)?;
        let mut connected = || {
            alive()?;
            if Instant::now() >= until || !peer::live(&owner) {
                return Err(failed());
            }
            Ok(())
        };
        bridge::write(&mut stream, message.as_bytes(), &mut connected)?;
        let bytes = bridge::read(&mut stream, 64, &mut connected)?;
        let oid = String::from_utf8(bytes).map_err(|_| failed())?;
        if !payload::object(&oid) {
            return Err(failed());
        }
        connected()?;
        // Let the owner close the pipe only once we have the complete reply.
        sharing::send(&mut stream, b".", &mut connected)?;
        Ok(oid)
    }

    fn share(self) -> io::Result<()> {
        if !io::stdin().is_terminal() || !io::stdout().is_terminal() {
            return Err(failed());
        }
        let store = Store::open(&self.home)?;
        let repo = Repository::open(self.repo.clone())?;
        let mut console = Console::open()?;
        console.show(&format!(
            "\r\nChain: review Git requests from {} (unverified launcher)\r\nRepository: {}\r\n",
            self.agent,
            repo.root.display()
        ))?;
        let (access, session) = policy::registered(&store, self.vault, &console)?;
        let permission = access.agent_access(&session)?;
        permission.require(&access)?;
        let signer = access
            .signers(&session)?
            .into_iter()
            .find(|s| s.id == self.signer)
            .ok_or_else(failed)?;
        console.require_fresh_input()?;
        if Instant::now() >= console.deadline {
            return Err(failed());
        }
        let listener = ListenerOptions::new()
            .name(self.endpoint()?)
            .nonblocking(ListenerNonblockingMode::Both)
            .security_descriptor(SecurityDescriptor::deserialize(widestring::u16cstr!(
                "D:P(D;;GA;;;NU)(A;;GA;;;OW)"
            ))?)
            .create_sync()?;
        let start = Instant::now();
        let wall = SystemTime::now();
        let lifetime = Duration::from_secs(300).min(crate::theme::idle_timeout());
        console.deadline = start + lifetime;
        let mut rate = ApprovalLimiter::default();
        let active =
            || Instant::now() < console.deadline && wall.elapsed().is_ok_and(|t| t < lifetime);
        console.show(&format!("Signer: {} ({})\r\nWaiting for Git requests for up to {} seconds. Press Esc to close.\r\n", signer.link.name, signer.link.fingerprint, lifetime.as_secs()))?;
        while active() {
            if console.require_fresh_input().is_err() || permission.require(&access).is_err() {
                break;
            }
            let mut stream = match listener.accept() {
                Ok(stream) => stream,
                Err(e) if e.kind() == io::ErrorKind::WouldBlock => {
                    thread::sleep(Duration::from_millis(100));
                    continue;
                }
                Err(e) => return Err(e),
            };
            let client = peer::companion(&stream)?;
            let until = Instant::now() + Duration::from_secs(60);
            let check = || {
                if !active() || Instant::now() >= until || !peer::live(&client) {
                    return Err(failed());
                }
                permission.require(&access)
            };
            let bytes = bridge::read(&mut stream, 120, &mut || {
                console.require_fresh_input()?;
                check()
            })?;
            let subject = std::str::from_utf8(&bytes).map_err(|_| failed())?;
            if !payload::subject(subject) || rate.reserve(start.elapsed().as_secs_f64()).is_err() {
                return Err(failed());
            }
            let request = Commit {
                repo: &repo,
                message: subject,
                access: &access,
                session: &session,
                signer: &signer,
                agent: Some((&self.agent, permission)),
            };
            let oid = {
                let connection = RefCell::new(&mut stream);
                // No further input is legal before the result. A cancelled
                // stdio request closes the pipe, including during approval.
                let connected = || {
                    check().is_ok()
                        && matches!(
                            sharing::read_available(*connection.borrow_mut(), &mut [0]),
                            Err(e) if e.kind() == io::ErrorKind::WouldBlock
                        )
                };
                let current = || connected() && console.require_fresh_input().is_ok();
                request.run(&current, |text| {
                    console.show(&format!(
                        "\r\nAgent: {} (unverified launcher)\r\n{text}",
                        self.agent
                    ))?;
                    console.require_fresh_input()?;
                    let answer =
                        console.hidden_checked("Type ALLOW to continue: ", &[], connected)?;
                    if answer.as_str() != "ALLOW" || !current() {
                        return Err(failed());
                    }
                    Ok(())
                })?
            };
            access.require_signer(&session, &signer)?;
            bridge::write(&mut stream, oid.as_bytes(), &mut || check())?;
            let mut ack = [0];
            sharing::receive(&mut stream, &mut ack, &mut || check())?;
            if ack != *b"." {
                return Err(failed());
            }
            console.show(&format!(
                "Signed commit: {oid}\r\nWaiting for Git requests. Press Esc to close.\r\n"
            ))?;
        }
        console.show("Git sharing closed.\r\n")
    }
}

pub(crate) fn git_agent(args: &[OsString]) -> io::Result<()> {
    let invalid = || {
        io::Error::other("Check agent access, the signing link and the repository. Check Git history before retrying. See chain help git share.")
    };
    let args = words(args)?;
    let parts = args.iter().map(String::as_str).collect::<Vec<_>>();
    let [action @ ("share" | "mcp"), "--agent", label, "--db", selector, "--key", id, "--repo", root] =
        parts.as_slice()
    else {
        return Err(invalid());
    };
    let signer = Uuid::parse_str(id).map_err(|_| invalid())?;
    if signer.is_nil()
        || !chain_engine::policy::valid_agent(label.as_bytes())
        || !local(root)
        || root.len() > 4096
        || !payload::visible(root)
    {
        return Err(invalid());
    }
    let scope = Scope {
        vault: crate::vaults::aliases::resolve(selector, false).map_err(|_| invalid())?,
        agent: label.to_string(),
        signer,
        repo: PathBuf::from(root),
        home: catalog::default_directory()?,
    };
    if *action == "share" {
        scope.share().map_err(|_| invalid())
    } else {
        sharing::serve_git(label, &mut |message, deadline, alive| {
            if !payload::subject(message) {
                return Err(Code::InvalidInput);
            }
            scope
                .request(message, deadline, alive)
                .map_err(|_| Code::Denied)
        })
        .map_err(|_| invalid())
    }
}
