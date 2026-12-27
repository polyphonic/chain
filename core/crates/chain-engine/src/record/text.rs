//! Swift String/Foundation text semantics used by the record rules.
//!
//! Swift compares Strings by canonical equivalence, iterates Characters as
//! extended grapheme clusters, and Foundation's `CharacterSet.controlCharacters`
//! / `.whitespacesAndNewlines` differ from Rust's `char` predicates (for
//! example U+200B is whitespace and U+00AD is a control character there).
use super::tables::{CONTROL, WHITESPACE_NEWLINE};
use unicode_normalization::UnicodeNormalization;
use unicode_segmentation::UnicodeSegmentation;

fn member(table: &[(u32, u32)], c: char) -> bool {
    let value = c as u32;
    table
        .binary_search_by(|&(low, high)| {
            if high < value {
                std::cmp::Ordering::Less
            } else if low > value {
                std::cmp::Ordering::Greater
            } else {
                std::cmp::Ordering::Equal
            }
        })
        .is_ok()
}

/// `CharacterSet.controlCharacters` (Cc and Cf).
pub fn is_control(c: char) -> bool {
    member(&CONTROL, c)
}
pub fn has_control(value: &str) -> bool {
    value.chars().any(is_control)
}
/// `CharacterSet.whitespacesAndNewlines`.
pub fn is_space(c: char) -> bool {
    member(&WHITESPACE_NEWLINE, c)
}
/// `value.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty`.
pub fn blank(value: &str) -> bool {
    value.chars().all(is_space)
}
/// Swift `String ==`: canonical equivalence.
pub fn same(left: &str, right: &str) -> bool {
    left == right || (!(left.is_ascii() && right.is_ascii()) && left.nfc().eq(right.nfc()))
}
/// A key suitable for canonical-equivalence maps and sets.
pub fn canonical(value: &str) -> String {
    if value.is_ascii() {
        value.to_owned()
    } else {
        value.nfc().collect()
    }
}
/// Swift `Character` sequence.
pub fn characters(value: &str) -> impl Iterator<Item = &str> {
    value.graphemes(true)
}
/// `value.contains(character)` for a single-scalar Character.
pub fn contains_character(value: &str, character: &str) -> bool {
    characters(value).any(|c| c == character)
}
/// Swift `Character.isWhitespace`: the cluster's first scalar has White_Space.
pub fn character_is_whitespace(character: &str) -> bool {
    character.chars().next().is_some_and(char::is_whitespace)
}
/// `value.count`.
pub fn character_count(value: &str) -> usize {
    characters(value).count()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn foundation_sets_differ_from_rust_predicates() {
        assert!(is_space('\u{200B}') && !'\u{200B}'.is_whitespace());
        assert!(is_control('\u{00AD}') && is_control('\u{200E}') && is_control('\u{FEFF}'));
        assert!(!is_control('a') && !is_space('a') && is_space('\u{3000}'));
        assert!(blank("") && blank(" \u{200B}\n") && !blank(" a "));
    }

    #[test]
    fn swift_character_semantics() {
        assert!(!contains_character("a\r\nb", "\n") && !contains_character("a\r\nb", "\r"));
        assert!(contains_character("a\n\u{301}b", "\n"));
        assert!(!contains_character("a/\u{301}", "/"));
        assert!(same("\u{E9}", "e\u{301}") && !same("K", "\u{212A}x"));
        assert_eq!(character_count("e\u{301}\u{1F1EF}\u{1F1F5}"), 2);
    }
}
