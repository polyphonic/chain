use super::*;
use sha2::{Digest, Sha256};
use windows::{
    core::{Array, HSTRING},
    Security::{
        Credentials::{
            KeyCredentialCreationOption, KeyCredentialManager as Manager, KeyCredentialStatus,
        },
        Cryptography::CryptographicBuffer,
    },
};

pub struct Handle {
    name: HSTRING,
    challenge: [u8; 32],
}

fn check(status: KeyCredentialStatus) -> io::Result<()> {
    match status {
        KeyCredentialStatus::Success => Ok(()),
        KeyCredentialStatus::UserCanceled => Err(cancelled()),
        _ => Err(unavailable()),
    }
}
impl Handle {
    pub(crate) fn desktop(vault: Uuid, challenge: [u8; 32]) -> Self {
        Self {
            name: HSTRING::from(format!("chain.desktop.v1.{vault}")),
            challenge,
        }
    }

    pub(crate) fn replace(&self) -> io::Result<()> {
        let result =
            Manager::RequestCreateAsync(&self.name, KeyCredentialCreationOption::ReplaceExisting)
                .and_then(|a| a.join())
                .map_err(|_| unavailable())?;
        check(result.Status().map_err(|_| unavailable())?)
    }

    pub(crate) fn delete(&self) -> io::Result<()> {
        Manager::DeleteAsync(&self.name)
            .and_then(|a| a.join())
            .map_err(|_| unavailable())
    }

    pub fn new(vault: Uuid, _: Option<&std::path::Path>) -> io::Result<Self> {
        let supported = Manager::IsSupportedAsync()
            .and_then(|a| a.join())
            .map_err(|_| unavailable())?;
        if !supported {
            return Err(unavailable());
        }
        let name = HSTRING::from(format!("chain.vault.{vault}"));
        let result = Manager::RequestCreateAsync(&name, KeyCredentialCreationOption::FailIfExists)
            .and_then(|a| a.join())
            .map_err(|_| unavailable())?;
        let status = result.Status().map_err(|_| unavailable())?;
        if status != KeyCredentialStatus::CredentialAlreadyExists {
            check(status)?;
        }
        let mut challenge = [0u8; 32];
        getrandom::fill(&mut challenge).map_err(|_| unavailable())?;
        Ok(Self { name, challenge })
    }

    pub fn key(&self) -> io::Result<Zeroizing<[u8; 32]>> {
        let opened = Manager::OpenAsync(&self.name)
            .and_then(|a| a.join())
            .map_err(|_| unavailable())?;
        check(opened.Status().map_err(|_| unavailable())?)?;
        let data =
            CryptographicBuffer::CreateFromByteArray(&self.challenge).map_err(|_| unavailable())?;
        let signed = opened
            .Credential()
            .and_then(|k| k.RequestSignAsync(&data))
            .and_then(|a| a.join())
            .map_err(|_| unavailable())?;
        check(signed.Status().map_err(|_| unavailable())?)?;
        let buffer = signed.Result().map_err(|_| unavailable())?;
        let mut signature = Array::new();
        CryptographicBuffer::CopyToByteArray(&buffer, &mut signature).map_err(|_| unavailable())?;
        let key = Zeroizing::new(Sha256::digest(&*signature).into());
        use zeroize::Zeroize;
        signature[..].zeroize();
        Ok(key)
    }
}
