//! Native clipboard guardian. Values travel only through a private pipe.
use super::*;
pub struct Lease {
    input: Option<ChildStdin>,
    child: Option<Child>,
}
impl Drop for Lease {
    fn drop(&mut self) {
        // EOF asks the independent native lease to clear even if the owner helper
        // was killed. Never kill the guardian before it can run that cleanup.
        self.input.take();
        if let Some(mut child) = self.child.take() {
            let _ = thread::Builder::new()
                .name("chain-clipboard-reap".into())
                .spawn(move || {
                    for _ in 0..320 {
                        if child.try_wait().ok().flatten().is_some() {
                            return;
                        }
                        thread::sleep(Duration::from_millis(100));
                    }
                    let _ = child.kill();
                    let _ = child.wait();
                });
        }
    }
}
impl Lease {
    pub fn start(
        config: &Config,
        value: String,
        expires: f64,
        cancel: &AtomicBool,
    ) -> Result<Self, Failure> {
        Self::spawn(config, value, expires, cancel, false)
    }
    pub fn copy_once(config: &Config, value: String, expires: f64) -> Result<(), Failure> {
        Self::spawn(config, value, expires, &AtomicBool::new(false), true).map(drop)
    }
    fn spawn(
        config: &Config,
        value: String,
        expires: f64,
        cancel: &AtomicBool,
        standalone: bool,
    ) -> Result<Self, Failure> {
        let value = zeroize::Zeroizing::new(value);
        config.validate()?;
        let mut command = Command::new(&config.helper);
        command
            .args(["clipboard-lease", "--stdio"])
            .env_clear()
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::null());
        for key in [
            "HOME", "USER", "LOGNAME", "TMPDIR", "PATH", "LANG", "LC_ALL",
        ] {
            if let Some(v) = std::env::var_os(key) {
                command.env(key, v);
            }
        }
        let mut child = command.spawn().map_err(|_| Failure::Unavailable)?;
        let input = child.stdin.take().ok_or(Failure::Unavailable)?;
        let mut output = child.stdout.take().ok_or(Failure::Unavailable)?;
        let mut lease = Self {
            input: Some(input),
            child: Some(child),
        };
        for fd in [
            lease.input.as_ref().unwrap().as_raw_fd(),
            output.as_raw_fd(),
        ] {
            let flags = unsafe { libc::fcntl(fd, libc::F_GETFL) };
            if flags < 0 || unsafe { libc::fcntl(fd, libc::F_SETFL, flags | libc::O_NONBLOCK) } < 0
            {
                return Err(Failure::Unavailable);
            }
        }
        let mut payload = json!({"value":value.as_str(),"expiresAt":expires});
        if standalone {
            payload["standalone"] = json!(true);
        }
        let mut bytes =
            zeroize::Zeroizing::new(serde_json::to_vec(&payload).map_err(|_| Failure::Protocol)?);
        if let Value::String(text) = &mut payload["value"] {
            zeroize::Zeroize::zeroize(text);
        }
        bytes.push(b'\n');
        let deadline = Instant::now() + Duration::from_secs(3);
        let check = || {
            if cancel.load(Ordering::Acquire) {
                Err(Failure::Cancelled)
            } else if Instant::now() >= deadline {
                Err(Failure::Timeout)
            } else {
                Ok(())
            }
        };
        let mut offset = 0;
        while offset < bytes.len() {
            check()?;
            match lease.input.as_mut().unwrap().write(&bytes[offset..]) {
                Ok(0) => return Err(Failure::Unavailable),
                Ok(n) => offset += n,
                Err(e)
                    if [
                        std::io::ErrorKind::Interrupted,
                        std::io::ErrorKind::WouldBlock,
                    ]
                    .contains(&e.kind()) =>
                {
                    thread::sleep(Duration::from_millis(10))
                }
                Err(_) => return Err(Failure::Unavailable),
            }
        }
        let mut receipt = Vec::new();
        let mut buffer = [0u8; 64];
        loop {
            check()?;
            match output.read(&mut buffer) {
                Ok(0) => return Err(Failure::Unavailable),
                Ok(n) => {
                    receipt.extend_from_slice(&buffer[..n]);
                    if receipt.len() > 64 {
                        return Err(Failure::Protocol);
                    }
                    if receipt.contains(&b'\n') {
                        if receipt != b"{\"copied\":true}\n" {
                            return Err(Failure::Protocol);
                        }
                        return Ok(lease);
                    }
                }
                Err(e)
                    if [
                        std::io::ErrorKind::Interrupted,
                        std::io::ErrorKind::WouldBlock,
                    ]
                    .contains(&e.kind()) =>
                {
                    thread::sleep(Duration::from_millis(10))
                }
                Err(_) => return Err(Failure::Unavailable),
            }
        }
    }
}
