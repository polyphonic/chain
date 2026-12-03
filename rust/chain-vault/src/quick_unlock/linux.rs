//! libfido2 talks to a biometric CTAP2 authenticator. Built-in user
//! verification, presence, credProtect UV-required and hmac-secret are required.
use super::*;
use base64::{engine::general_purpose::STANDARD, Engine};
use std::{
    ffi::OsStr,
    fs,
    io::Write,
    path::{Path, PathBuf},
    process::{Command, Stdio},
};

const RP: &str = "chain.polyphonic.io";
const CRED: &str = "/usr/bin/fido2-cred";
const ASSERT: &str = "/usr/bin/fido2-assert";

pub struct Handle {
    device: PathBuf,
    credential: String,
    public_key: tempfile::NamedTempFile,
    salt: [u8; 32],
}
fn random() -> io::Result<[u8; 32]> {
    let mut bytes = [0u8; 32];
    getrandom::fill(&mut bytes).map_err(|_| unavailable())?;
    Ok(bytes)
}

// Only public enrollment values and assertion challenges go into stdin.
// The assertion response (including hmac-secret) stays in an inherited pipe.
fn call(program: &str, args: &[&OsStr], input: &[u8]) -> io::Result<Zeroizing<Vec<u8>>> {
    let mut child = Command::new(program)
        .args(args)
        .env_clear()
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .map_err(|_| unavailable())?;
    let sent = child.stdin.take().ok_or_else(unavailable)?.write_all(input);
    if sent.is_err() {
        let _ = child.kill();
        let _ = child.wait();
        return Err(unavailable());
    }
    let result = child.wait_with_output().map_err(|_| unavailable())?;
    if !result.status.success() || result.stdout.len() > 128 * 1024 {
        return Err(io::Error::other("Biometric request cancelled or unsupported. Use your master password, or retry with an enrolled FIDO2 authenticator supporting built-in verification and hmac-secret."));
    }
    Ok(Zeroizing::new(result.stdout))
}

impl Handle {
    pub fn new(vault: Uuid, device: Option<&Path>) -> io::Result<Self> {
        use std::os::unix::fs::FileTypeExt;
        let device = device.ok_or_else(unavailable)?.canonicalize()?;
        if device.parent() != Some(Path::new("/dev"))
            || !device
                .file_name()
                .and_then(OsStr::to_str)
                .and_then(|n| n.strip_prefix("hidraw"))
                .is_some_and(|n| !n.is_empty() && n.bytes().all(|c| c.is_ascii_digit()))
            || !fs::metadata(&device)?.file_type().is_char_device()
        {
            return Err(unavailable());
        }
        let challenge = STANDARD.encode(random()?);
        let request = format!(
            "{challenge}\n{RP}\nChain\n{}\n",
            STANDARD.encode(vault.as_bytes())
        );
        let created = call(
            CRED,
            &[
                "-M".as_ref(),
                "-h".as_ref(),
                "-c".as_ref(),
                "3".as_ref(),
                "-t".as_ref(),
                "uv=true".as_ref(),
                "-t".as_ref(),
                "pin=false".as_ref(),
                device.as_os_str(),
            ],
            request.as_bytes(),
        )?;
        let signed = std::str::from_utf8(&created).map_err(|_| unavailable())?;
        if signed.lines().take(2).ne([challenge.as_str(), RP]) {
            return Err(unavailable());
        }
        let verified = call(
            CRED,
            &[
                "-V".as_ref(),
                "-v".as_ref(),
                "-h".as_ref(),
                "-c".as_ref(),
                "3".as_ref(),
            ],
            &created,
        )?;
        let (id, pem) = std::str::from_utf8(&verified)
            .ok()
            .and_then(|s| s.split_once('\n'))
            .ok_or_else(unavailable)?;
        if id.is_empty()
            || id.len() > 4096
            || STANDARD.decode(id).is_err()
            || !pem.starts_with("-----BEGIN PUBLIC KEY-----")
        {
            return Err(unavailable());
        }
        let mut public_key = tempfile::NamedTempFile::new()?;
        public_key.write_all(pem.as_bytes())?;
        Ok(Self {
            device,
            credential: id.into(),
            public_key,
            salt: random()?,
        })
    }

    pub fn key(&self) -> io::Result<Zeroizing<[u8; 32]>> {
        let challenge = STANDARD.encode(random()?);
        let request = format!(
            "{challenge}\n{RP}\n{}\n{}\n",
            self.credential,
            STANDARD.encode(self.salt)
        );
        let response = call(
            ASSERT,
            &[
                "-G".as_ref(),
                "-h".as_ref(),
                "-t".as_ref(),
                "up=true".as_ref(),
                "-t".as_ref(),
                "uv=true".as_ref(),
                "-t".as_ref(),
                "pin=false".as_ref(),
                self.device.as_os_str(),
            ],
            request.as_bytes(),
        )?;
        let lines: Vec<_> = std::str::from_utf8(&response)
            .map_err(|_| unavailable())?
            .lines()
            .collect();
        if lines.len() != 5 || lines[0] != challenge || lines[1] != RP {
            return Err(unavailable());
        }
        // Verify the signed presence and verification flags. Only the four
        // public assertion lines go to the verification utility.
        let proof = format!("{}\n", lines[..4].join("\n"));
        call(
            ASSERT,
            &[
                "-V".as_ref(),
                "-p".as_ref(),
                "-v".as_ref(),
                "-h".as_ref(),
                self.public_key.path().as_os_str(),
            ],
            proof.as_bytes(),
        )?;
        let mut key = Zeroizing::new([0u8; 32]);
        if STANDARD.decode_slice(lines[4], key.as_mut()).ok() != Some(32) {
            return Err(unavailable());
        }
        Ok(key)
    }
}
