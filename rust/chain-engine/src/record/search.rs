//! Owner-only metadata search (`MetadataSearch`). Candidates are the label,
//! tags and selected nonsecret plaintext fields; never secret values, URL
//! paths/query strings or note bodies. Matching follows Foundation's
//! `localizedStandardContains`: case- and diacritic-insensitive. Result
//! ordering stays with the host's localized presentation.
use super::{text, url, Code, Item, Result};
use crate::policy::{Category, FieldType};
use unicode_normalization::{char::is_combining_mark, UnicodeNormalization};

/// `MetadataSearch.validate`.
pub fn validate(query: &str) -> Result<()> {
    if text::blank(query) || query.len() > 256 || text::has_control(query) {
        Err(Code::InvalidInput)
    } else {
        Ok(())
    }
}

/// Full Unicode case folding (ß → ss, ligatures expand), then diacritics removed.
/// Compatibility forms such as full-width letters are not folded, as in Foundation.
fn fold(value: &str) -> String {
    let stripped: String = value.nfd().filter(|c| !is_combining_mark(*c)).collect();
    caseless::default_case_fold_str(&stripped)
        .nfd()
        .filter(|c| !is_combining_mark(*c))
        .collect()
}

pub fn candidates(item: &Item) -> Vec<String> {
    let mut out: Vec<String> = std::iter::once(item.summary.label.clone())
        .chain(item.tags.iter().cloned())
        .collect();
    let plain = |key: &str| item.field_type(key) == FieldType::Plaintext;
    let extra: &[&str] = match item.summary.category {
        Category::Wifi => &["ssid"],
        Category::RecoveryCode => &["service", "account"],
        _ => &[],
    };
    for key in extra {
        if let Some(value) = item.field(key).filter(|_| plain(key)) {
            out.push(value.to_owned());
        }
    }
    if matches!(item.summary.category, Category::Password | Category::ApiKey) {
        if let Some(username) = item.field("username").filter(|_| plain("username")) {
            out.push(username.to_owned());
        }
        for key in ["url", "website"] {
            let Some(value) = item.field(key).filter(|_| plain(key)) else {
                continue;
            };
            let candidate = if value.contains("://") {
                value.to_owned()
            } else {
                format!("https://{value}")
            };
            if let Some(parts) = url::parse(&candidate) {
                let web = parts
                    .scheme
                    .as_deref()
                    .is_some_and(|s| ["http", "https"].contains(&s.to_lowercase().as_str()));
                if let (true, Some(host)) = (web, parts.host) {
                    out.push(host);
                }
            }
        }
    }
    out
}

/// `MetadataSearch.matches`.
pub fn matches(item: &Item, query: &str) -> Result<bool> {
    matches_candidates(&candidates(item), query)
}

pub fn matches_candidates(values: &[String], query: &str) -> Result<bool> {
    validate(query)?;
    let needle = fold(query);
    // A query consisting only of combining marks folds to the empty string.
    Ok(!text::blank(&needle) && values.iter().any(|c| fold(c).contains(&needle)))
}
