//! The signed CLI resolves the App Group. The terminal sends only its local
//! registration UUID and waits for a fresh decision before each disclosure.
use super::denied;
use std::{
    cell::Cell,
    io::{self, Write},
    os::fd::AsRawFd,
    process::Child,
};
use uuid::Uuid;

pub struct MacAgentPolicy {
    child: Child,
    active: Cell<bool>,
}

impl MacAgentPolicy {
    pub fn new(child: Child) -> io::Result<Self> {
        unsafe extern "C" {
            fn chain_apple_policy_peer(pid: libc::pid_t) -> bool;
        }
        let policy = Self {
            child,
            active: Cell::new(true),
        };
        // SAFETY: the PID is from the still-owned, unreaped child process.
        if !unsafe { chain_apple_policy_peer(policy.child.id() as libc::pid_t) } {
            return Err(denied());
        }
        Ok(policy)
    }

    pub(super) fn require(&self, vault: Uuid) -> io::Result<()> {
        // A timeout, malformed reply or denial invalidates this window. A late
        // reply can never authorize a later request, even if access is resumed.
        if !self.active.replace(false) || vault.is_nil() {
            return Err(denied());
        }
        let mut input = self.child.stdin.as_ref().ok_or_else(denied)?;
        let output = self.child.stdout.as_ref().ok_or_else(denied)?;
        // Only one 16-byte request can be outstanding on the fresh pipe.
        input.write_all(vault.as_bytes()).map_err(|_| denied())?;
        let mut poll = libc::pollfd {
            fd: output.as_raw_fd(),
            events: libc::POLLIN,
            revents: 0,
        };
        // SAFETY: a single live descriptor and one writable pollfd.
        if unsafe { libc::poll(&mut poll, 1, 2000) } != 1 || poll.revents != libc::POLLIN {
            return Err(denied());
        }
        let mut reply = [0u8; 2];
        // SAFETY: output stays open and reply has space for both bytes.
        let n = unsafe { libc::read(poll.fd, reply.as_mut_ptr().cast(), reply.len()) };
        if n != 1 || reply[0] != b'Y' {
            return Err(denied());
        }
        self.active.set(true);
        Ok(())
    }
}

impl Drop for MacAgentPolicy {
    fn drop(&mut self) {
        self.child.stdin.take();
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::process::{Command, Stdio};

    fn child(path: &str) -> Child {
        Command::new(path)
            .env_clear()
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .spawn()
            .unwrap()
    }

    #[test]
    fn unrelated_signed_child_cannot_authorize() {
        assert!(MacAgentPolicy::new(child("/bin/cat")).is_err());
    }

    #[test]
    fn extra_bytes_or_an_exited_child_permanently_deny_the_window() {
        for path in ["/bin/cat", "/usr/bin/true"] {
            let policy = MacAgentPolicy {
                child: child(path),
                active: Cell::new(true),
            };
            // Echo starts with Y but is not a single approval byte.
            let vault = Uuid::from_bytes([b'Y'; 16]);
            assert!(policy.require(vault).is_err());
            assert!(!policy.active.get());
            assert!(policy.require(vault).is_err());
        }
    }
}
