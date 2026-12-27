#![doc = include_str!("../README.md")]
#![recursion_limit = "1024"]

mod compression;
pub mod config;
pub(crate) mod crypt;
pub mod db;
pub mod error;
pub(crate) mod format;

mod key;

pub use self::db::Database;

#[cfg(feature = "challenge_response")]
pub use self::key::ChallengeResponseKey;
pub use self::key::DatabaseKey;

/// The existing KDBX inner cipher, advanced in XML document order.
pub use crypt::ciphers::Cipher as InnerStream;
#[cfg(feature = "save_kdbx4")]
pub use format::kdbx4::dump::write_envelope;
pub use format::kdbx4::parse::decrypt_kdbx4 as read_envelope;

/// Project an XML image whose protected nodes have already been unwrapped in document order.
#[cfg(feature = "save_kdbx4")]
pub fn project_xml(
    xml: &[u8],
    attachments: &[db::Value<Vec<u8>>],
) -> Result<Database, std::io::Error> {
    format::xml_db::parse_xml(xml, attachments, &mut crypt::ciphers::PlainCipher).map_err(|_| {
        std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            "Unsupported KeePass XML record structure",
        )
    })
}

/// Serialize an in-memory projection for insertion into an already-open XML document.
#[cfg(feature = "save_kdbx4")]
pub fn project_entry_xml(db: &Database) -> Result<(Vec<u8>, Vec<db::Value<Vec<u8>>>), db::DatabaseSaveError> {
    format::xml_db::to_xml(db, &mut crypt::ciphers::PlainCipher)
}
