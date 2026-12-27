//! Owner credential generation. All choices use the operating system CSPRNG.
use crate::record::{json::Json, Code};
use std::sync::OnceLock;

// EFF Long Wordlist, © 2016 Electronic Frontier Foundation and Joseph Bonneau.
// CC BY 3.0 US. Dice indices removed. See THIRD_PARTY_NOTICES.txt.
const WORDS: &str = include_str!("passphrase-words.txt");
static WORDLIST: OnceLock<Vec<&str>> = OnceLock::new();

struct Random {
    bytes: [u8; 128],
    next: usize,
}

impl Random {
    fn new() -> Self {
        Self {
            bytes: [0; 128],
            next: 128,
        }
    }

    fn index(&mut self, size: usize) -> Result<usize, Code> {
        // Discard the incomplete interval at the top of the u16 range.
        let limit = 65536 / size * size;
        loop {
            if self.next == self.bytes.len() {
                getrandom::fill(&mut self.bytes).map_err(|_| Code::Unsupported)?;
                self.next = 0;
            }
            let n = u16::from_le_bytes([self.bytes[self.next], self.bytes[self.next + 1]]) as usize;
            self.next += 2;
            if n < limit {
                return Ok(n % size);
            }
        }
    }
}

pub fn password(length: i64, symbols: bool, digits: bool) -> Result<String, Code> {
    if !(4..=128).contains(&length) {
        return Err(Code::InvalidInput);
    }
    let mut groups: Vec<&[u8]> = vec![b"ABCDEFGHIJKLMNOPQRSTUVWXYZ", b"abcdefghijklmnopqrstuvwxyz"];
    if digits {
        groups.push(b"0123456789");
    }
    if symbols {
        groups.push(b"-_");
    }
    sample_password(length, &groups)
}

/// A password to read and type by hand. Retains the native apps' character sets.
pub fn readable_password(length: i64, symbols: bool, digits: bool) -> Result<String, Code> {
    if !(8..=64).contains(&length) {
        return Err(Code::InvalidInput);
    }
    let mut groups: Vec<&[u8]> = vec![b"abcdefghijkmnopqrstuvwxyzABCDEFGHJKLMNPQRSTUVWXYZ"];
    if digits {
        groups.push(b"23456789");
    }
    if symbols {
        groups.push(b"-_.!@#$%&*+=?");
    }
    sample_password(length, &groups)
}

fn sample_password(length: i64, groups: &[&[u8]]) -> Result<String, Code> {
    let alphabet = groups.concat();
    let mut random = Random::new();
    // Reject whole candidates to keep all allowed passwords equiprobable.
    loop {
        let mut value = String::with_capacity(length as usize);
        for _ in 0..length {
            value.push(alphabet[random.index(alphabet.len())?] as char);
        }
        if groups
            .iter()
            .all(|group| value.bytes().any(|c| group.contains(&c)))
        {
            return Ok(value);
        }
    }
}

pub fn pin(length: i64) -> Result<String, Code> {
    if !(4..=12).contains(&length) {
        return Err(Code::InvalidInput);
    }
    let mut random = Random::new();
    (0..length)
        .map(|_| Ok((b'0' + random.index(10)? as u8) as char))
        .collect()
}

fn sample_word(random: &mut Random) -> Result<&'static str, Code> {
    let words = WORDLIST.get_or_init(|| WORDS.split_ascii_whitespace().collect());
    Ok(words[random.index(words.len())?])
}

/// Hyphens delimit words, so the four already-hyphenated EFF entries are excluded.
pub fn memorable(count: i64, digits: bool) -> Result<String, Code> {
    if !(3..=8).contains(&count) {
        return Err(Code::InvalidInput);
    }
    let count = count as usize;
    let mut random = Random::new();
    let capital = random.index(count)?;
    let numbered = if digits {
        Some(random.index(count)?)
    } else {
        None
    };
    let mut result = String::new();
    for i in 0..count {
        let mut word = sample_word(&mut random)?;
        while word.contains('-') {
            word = sample_word(&mut random)?;
        }
        if i > 0 {
            result.push('-');
        }
        let start = result.len();
        result.push_str(word);
        if i == capital {
            result[start..start + 1].make_ascii_uppercase();
        }
        if numbered == Some(i) {
            result.push((b'2' + random.index(8)? as u8) as char);
        }
    }
    Ok(result)
}

pub fn passphrase(count: i64, separator: &str) -> Result<String, Code> {
    if !(6..=12).contains(&count) || !matches!(separator, "-" | "." | " " | "_") {
        return Err(Code::InvalidInput);
    }
    let mut random = Random::new();
    let picks = (0..count)
        .map(|_| sample_word(&mut random))
        .collect::<Result<Vec<_>, Code>>()?;
    Ok(picks.join(separator))
}

pub(crate) fn request(value: &Json) -> Result<String, Code> {
    let get = |key| value.get(key).ok_or(Code::InvalidInput);
    let flag = |key| match get(key)? {
        Json::Bool(value) => Ok(*value),
        _ => Err(Code::InvalidInput),
    };
    match get("kind")?.str()? {
        "password" => {
            value.only_keys(&["kind", "length", "symbols", "digits"])?;
            password(get("length")?.int()?, flag("symbols")?, flag("digits")?)
        }
        "readablePassword" => {
            value.only_keys(&["kind", "length", "symbols", "digits"])?;
            readable_password(get("length")?.int()?, flag("symbols")?, flag("digits")?)
        }
        "memorable" => {
            value.only_keys(&["kind", "words", "digits"])?;
            memorable(get("words")?.int()?, flag("digits")?)
        }
        "pin" => {
            value.only_keys(&["kind", "length"])?;
            pin(get("length")?.int()?)
        }
        "passphrase" => {
            value.only_keys(&["kind", "words", "separator"])?;
            passphrase(get("words")?.int()?, get("separator")?.str()?)
        }
        _ => Err(Code::InvalidInput),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn readable_and_memorable_preserve_selected_options() {
        for digits in [false, true] {
            for symbols in [false, true] {
                let pwd = readable_password(8, symbols, digits).unwrap();
                assert_eq!(pwd.len(), 8);
                assert!(!pwd.contains(['l', 'I', 'O', '0', '1']));
                assert!(pwd.bytes().any(|c| c.is_ascii_alphabetic()));
                assert_eq!(pwd.bytes().any(|c| c.is_ascii_digit()), digits);
                assert_eq!(pwd.bytes().any(|c| c.is_ascii_punctuation()), symbols);
            }
            for count in [3, 8] {
                let phrase = memorable(count, digits).unwrap();
                assert_eq!(phrase.split('-').count(), count as usize);
                assert_eq!(phrase.bytes().filter(u8::is_ascii_uppercase).count(), 1);
                assert_eq!(
                    phrase.bytes().filter(u8::is_ascii_digit).count(),
                    usize::from(digits)
                );
            }
        }
        assert!(readable_password(7, true, true).is_err());
        assert!(memorable(9, true).is_err());
        assert!(passphrase(3, "-").is_err());
    }

    #[test]
    fn eff_wordlist_has_all_dice_outcomes() {
        let words: std::collections::HashSet<_> = WORDS.split_ascii_whitespace().collect();
        assert_eq!(words.len(), 7776);
        assert_eq!(WORDS.split_ascii_whitespace().count(), words.len());
        assert!(passphrase(12, " ")
            .unwrap()
            .split(' ')
            .all(|w| words.contains(w)));
    }
}
