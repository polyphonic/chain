//! Device-local selection and owner-only KDBX custody. No agent API.
pub mod access;
#[cfg(windows)]
pub mod activity;
pub mod aliases;
#[cfg(windows)]
mod aws;
mod backups;
pub mod catalog;
mod files;
pub mod kdbx;
pub mod provider;
pub use files::digest;
use std::io;

pub(crate) fn invalid(message: &'static str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, message)
}

/// Escape control sequences in untrusted labels and locations before terminal output.
pub fn display(value: &str) -> String {
    value
        .chars()
        .filter(|c| {
            !c.is_control() && !matches!(*c, '\u{202a}'..='\u{202e}' | '\u{2066}'..='\u{2069}')
        })
        .take(4096)
        .collect()
}

#[cfg(windows)]
pub mod clipboard;
#[cfg(target_vendor = "apple")]
mod document_audit;
#[cfg(windows)]
mod dpapi;
#[cfg(windows)]
pub mod gnupg;
#[cfg(windows)]
pub mod hello;
pub mod quick_unlock;
