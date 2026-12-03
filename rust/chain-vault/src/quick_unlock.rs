//! A terminal session can keep the portable password sealed with a key released
//! by the platform. The sealed password never reaches the catalog or an agent.
use aes_gcm::{
    aead::{Aead, KeyInit, Payload},
    Aes256Gcm, Nonce,
};
use sha2::{Digest, Sha256};
use std::io;
use uuid::Uuid;
use zeroize::Zeroizing;

#[cfg(any(target_os = "macos", target_os = "ios"))]
#[path = "quick_unlock/apple.rs"]
mod native;
#[cfg(target_os = "windows")]
#[path = "quick_unlock/windows.rs"]
mod native;
#[cfg(target_os = "linux")]
#[path = "quick_unlock/linux.rs"]
mod native;

pub struct QuickUnlock {
    native: native::Handle,
    vault: Uuid,
    nonce: [u8; 12],
    sealed: Vec<u8>,
    enrolled_key_id: [u8; 32],
}

fn unavailable() -> io::Error {
    io::Error::new(
        io::ErrorKind::Unsupported,
        "Device-protected quick unlock unavailable. Use the master password and any key file.",
    )
}
#[cfg(any(target_os = "macos", target_os = "ios", target_os = "windows"))]
fn cancelled() -> io::Error {
    io::Error::new(
        io::ErrorKind::Interrupted,
        "Quick unlock cancelled. The vault remains locked.",
    )
}

impl QuickUnlock {
    pub fn enroll(
        vault: Uuid,
        password: &str,
        device: Option<&std::path::Path>,
    ) -> io::Result<Self> {
        let native = native::Handle::new(vault, device)?;
        let key = native.key()?;
        let mut nonce = [0u8; 12];
        getrandom::fill(&mut nonce).map_err(|_| unavailable())?;
        let cipher = Aes256Gcm::new_from_slice(key.as_ref()).map_err(|_| unavailable())?;
        let sealed = cipher
            .encrypt(
                Nonce::from_slice(&nonce),
                Payload {
                    msg: password.as_bytes(),
                    aad: vault.as_bytes(),
                },
            )
            .map_err(|_| unavailable())?;
        Ok(Self {
            native,
            enrolled_key_id: Sha256::digest(key.as_ref()).into(),
            vault,
            nonce,
            sealed,
        })
    }

    /// Ask the device to release its protected key for this review. Approval
    /// never needs to decrypt or copy the portable vault password.
    pub fn confirm_presence(&self, vault: Uuid) -> io::Result<()> {
        if vault != self.vault {
            return Err(unavailable());
        }
        let key = self.native.key()?;
        let id: [u8; 32] = Sha256::digest(key.as_ref()).into();
        if id != self.enrolled_key_id {
            return Err(unavailable());
        }
        Ok(())
    }

    pub fn password(&self, vault: Uuid) -> io::Result<Zeroizing<String>> {
        if vault != self.vault {
            return Err(unavailable());
        }
        let key = self.native.key()?;
        let cipher = Aes256Gcm::new_from_slice(key.as_ref()).map_err(|_| unavailable())?;
        let clear = Zeroizing::new(
            cipher
                .decrypt(
                    Nonce::from_slice(&self.nonce),
                    Payload {
                        msg: &self.sealed,
                        aad: vault.as_bytes(),
                    },
                )
                .map_err(|_| unavailable())?,
        );
        Ok(Zeroizing::new(
            std::str::from_utf8(&clear)
                .map_err(|_| unavailable())?
                .to_owned(),
        ))
    }
}

#[cfg(not(any(
    target_os = "macos",
    target_os = "ios",
    target_os = "linux",
    target_os = "windows"
)))]
mod native {
    use super::*;
    pub struct Handle;
    impl Handle {
        pub fn new(_: Uuid, _: Option<&std::path::Path>) -> io::Result<Self> {
            Err(unavailable())
        }
        pub fn key(&self) -> io::Result<Zeroizing<[u8; 32]>> {
            Err(unavailable())
        }
    }
}
