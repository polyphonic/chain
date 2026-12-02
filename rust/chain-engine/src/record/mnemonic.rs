//! Strict, opt-in storage format validation. Never derive a seed or normalize input.
use super::{
    json::{encode_object, encode_string},
    Code, Result,
};

#[derive(Debug, PartialEq, Eq)]
pub struct Assessment {
    pub status: &'static str,
    pub word_count: usize,
}
impl Assessment {
    pub fn encode(&self) -> String {
        encode_object(vec![
            ("status".into(), encode_string(self.status)),
            ("wordCount".into(), self.word_count.to_string()),
        ])
    }
}
pub fn assess(phrase: &str, format: &str) -> Result<Assessment> {
    if !matches!(format, "opaque" | "bip39-english") {
        return Err(Code::InvalidInput);
    }
    let result = |status, word_count| Ok(Assessment { status, word_count });
    if phrase.len() > 16_384 {
        return result("tooLarge", 0);
    }
    if format == "opaque" {
        return result("unverified", 0);
    }
    if !phrase.bytes().all(|b| b == b' ' || b.is_ascii_lowercase()) {
        return result("nonCanonical", 0);
    }
    let words: Vec<&str> = phrase.split(' ').collect();
    if words.iter().any(|w| w.is_empty()) {
        return result("nonCanonical", 0);
    }
    if ![12, 15, 18, 21, 24].contains(&words.len()) {
        return result("invalidCount", words.len());
    }
    let status = match bip39::Mnemonic::parse_in_normalized(bip39::Language::English, phrase) {
        Ok(_) => "valid",
        Err(bip39::Error::UnknownWord(_)) => "invalidWord",
        Err(bip39::Error::InvalidChecksum) => "invalidChecksum",
        _ => return Err(Code::InvalidInput),
    };
    result(status, words.len())
}
