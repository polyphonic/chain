//! Bounded JSON matching Chain's Swift `JSONInput.preflight` + Foundation
//! `JSONDecoder` grammar, and `Codec.encode` (sorted keys, unescaped slashes).
//!
//! Number lexemes are retained so Swift's Int/Int64/Double decoding rules can be
//! applied exactly. Keys are unique under Swift's canonical String equality.
use super::text;
use super::Code;
use std::collections::HashSet;

pub const MAXIMUM_INPUT: usize = 20 * 1024 * 1024;
const MAXIMUM_DEPTH: usize = 64;
const MAXIMUM_KEYS: usize = 1_000_000;
/// Every parsed value costs about 24 times its smallest encoding, so a 20 MiB
/// array of zeros would need about 500 MB. Real exports stay far below this.
const MAXIMUM_VALUES: usize = 2_000_000;
pub(crate) const MAXIMUM_KEY_BYTES: usize = 1024;

#[derive(Clone, Debug, PartialEq)]
pub enum Json {
    Null,
    Bool(bool),
    Number(String),
    String(String),
    /// A string containing an unpaired surrogate escape. Foundation parses it,
    /// but decoding it as a Swift `String` fails at the point of use.
    Unpaired,
    Array(Vec<Json>),
    Object(Vec<(String, Json)>),
}

impl Json {
    pub fn get(&self, key: &str) -> Option<&Json> {
        match self {
            Json::Object(rows) => rows
                .iter()
                .find(|(k, _)| text::same(k, key))
                .map(|(_, v)| v),
            _ => None,
        }
    }
    /// `decodeIfPresent`: absent or JSON null.
    pub fn present(&self, key: &str) -> Option<&Json> {
        self.get(key).filter(|v| !matches!(v, Json::Null))
    }
    pub fn str(&self) -> Result<&str, Code> {
        match self {
            Json::String(v) => Ok(v),
            _ => Err(Code::InvalidInput),
        }
    }
    /// Foundation decodes an integer from an exactly integral JSON number.
    pub fn int(&self) -> Result<i64, Code> {
        let Json::Number(lexeme) = self else {
            return Err(Code::InvalidInput);
        };
        integral(lexeme).ok_or(Code::InvalidInput)
    }
    pub fn double(&self) -> Result<f64, Code> {
        let Json::Number(lexeme) = self else {
            return Err(Code::InvalidInput);
        };
        lexeme.parse::<f64>().map_err(|_| Code::InvalidInput)
    }
    pub fn array(&self) -> Result<&[Json], Code> {
        match self {
            Json::Array(v) => Ok(v),
            _ => Err(Code::InvalidInput),
        }
    }
    pub fn object(&self) -> Result<&[(String, Json)], Code> {
        match self {
            Json::Object(v) => Ok(v),
            _ => Err(Code::InvalidInput),
        }
    }
    /// `requireOnlyKeys`.
    pub fn only_keys(&self, allowed: &[&str]) -> Result<&[(String, Json)], Code> {
        let rows = self.object()?;
        if rows
            .iter()
            .all(|(k, _)| allowed.iter().any(|a| text::same(k, a)))
        {
            Ok(rows)
        } else {
            Err(Code::InvalidInput)
        }
    }
}

pub fn integral(lexeme: &str) -> Option<i64> {
    if lexeme.bytes().all(|b| b.is_ascii_digit() || b == b'-') {
        return lexeme.parse::<i64>().ok().or_else(|| {
            let value = lexeme.parse::<f64>().ok()?;
            fits(value).then_some(value as i64)
        });
    }
    let value = lexeme.parse::<f64>().ok()?;
    (value.is_finite() && value.fract() == 0.0 && fits(value)).then_some(value as i64)
}
fn fits(value: f64) -> bool {
    value.fract() == 0.0
        && (-9_223_372_036_854_775_808.0..9_223_372_036_854_775_808.0).contains(&value)
}

/// Decode bytes as Swift's `Codec.decode` would before type mapping.
pub fn parse(bytes: &[u8]) -> Result<Json, Code> {
    if bytes.len() > MAXIMUM_INPUT || bytes.contains(&0) {
        return Err(Code::InvalidInput);
    }
    let source = std::str::from_utf8(bytes).map_err(|_| Code::InvalidInput)?;
    let source = source.strip_prefix('\u{FEFF}').unwrap_or(source);
    let mut parser = Parser {
        bytes: source.as_bytes(),
        index: 0,
        depth: 0,
        keys: 0,
        values: 0,
    };
    parser.space();
    let value = parser.value()?;
    parser.space();
    if parser.index != parser.bytes.len() {
        return Err(Code::InvalidInput);
    }
    Ok(value)
}

struct Parser<'a> {
    bytes: &'a [u8],
    index: usize,
    depth: usize,
    keys: usize,
    values: usize,
}

impl Parser<'_> {
    fn space(&mut self) {
        while self.index < self.bytes.len()
            && matches!(self.bytes[self.index], b' ' | b'\t' | b'\n' | b'\r')
        {
            self.index += 1;
        }
    }
    fn peek(&self) -> Option<u8> {
        self.bytes.get(self.index).copied()
    }
    fn expect(&mut self, literal: &[u8]) -> Result<(), Code> {
        if self.bytes[self.index..].starts_with(literal) {
            self.index += literal.len();
            Ok(())
        } else {
            Err(Code::InvalidInput)
        }
    }
    fn value(&mut self) -> Result<Json, Code> {
        self.values += 1;
        if self.values > MAXIMUM_VALUES {
            return Err(Code::InvalidInput);
        }
        match self.peek().ok_or(Code::InvalidInput)? {
            b'{' => self.object(),
            b'[' => self.array(),
            b'"' => Ok(self.string()?.map_or(Json::Unpaired, Json::String)),
            b't' => self.expect(b"true").map(|_| Json::Bool(true)),
            b'f' => self.expect(b"false").map(|_| Json::Bool(false)),
            b'n' => self.expect(b"null").map(|_| Json::Null),
            b'-' | b'0'..=b'9' => self.number(),
            _ => Err(Code::InvalidInput),
        }
    }
    fn enter(&mut self) -> Result<(), Code> {
        if self.depth >= MAXIMUM_DEPTH {
            return Err(Code::InvalidInput);
        }
        self.depth += 1;
        self.index += 1;
        Ok(())
    }
    fn object(&mut self) -> Result<Json, Code> {
        self.enter()?;
        let mut rows = Vec::new();
        let mut seen = HashSet::new();
        loop {
            self.space();
            if self.peek() == Some(b'}') {
                break;
            }
            if self.peek() != Some(b'"') {
                return Err(Code::InvalidInput);
            }
            let key = self.string()?.ok_or(Code::InvalidInput)?;
            // Match the shared Swift preflight before canonical hashing. Valid
            // record field/metadata names already have stricter schema limits.
            if key.len() > MAXIMUM_KEY_BYTES {
                return Err(Code::InvalidInput);
            }
            self.keys += 1;
            if self.keys > MAXIMUM_KEYS || !seen.insert(text::canonical(&key)) {
                return Err(Code::InvalidInput);
            }
            self.space();
            self.expect(b":")?;
            self.space();
            let value = self.value()?;
            rows.push((key, value));
            self.space();
            match self.peek() {
                Some(b',') => self.index += 1, // Foundation accepts a trailing comma.
                Some(b'}') => break,
                _ => return Err(Code::InvalidInput),
            }
        }
        self.index += 1;
        self.depth -= 1;
        Ok(Json::Object(rows))
    }
    fn array(&mut self) -> Result<Json, Code> {
        self.enter()?;
        let mut rows = Vec::new();
        loop {
            self.space();
            if self.peek() == Some(b']') {
                break;
            }
            rows.push(self.value()?);
            self.space();
            match self.peek() {
                Some(b',') => self.index += 1,
                Some(b']') => break,
                _ => return Err(Code::InvalidInput),
            }
        }
        self.index += 1;
        self.depth -= 1;
        Ok(Json::Array(rows))
    }
    fn hex4(&mut self) -> Result<u32, Code> {
        let digits = self
            .bytes
            .get(self.index..self.index + 4)
            .ok_or(Code::InvalidInput)?;
        let text = std::str::from_utf8(digits).map_err(|_| Code::InvalidInput)?;
        if !text.bytes().all(|b| b.is_ascii_hexdigit()) {
            return Err(Code::InvalidInput);
        }
        self.index += 4;
        u32::from_str_radix(text, 16).map_err(|_| Code::InvalidInput)
    }
    /// `Ok(None)` for a well-formed string with an unpaired surrogate escape.
    fn string(&mut self) -> Result<Option<String>, Code> {
        self.index += 1;
        let mut out = String::new();
        let mut unpaired = false;
        loop {
            let start = self.index;
            while self.index < self.bytes.len() && !matches!(self.bytes[self.index], b'"' | b'\\') {
                if self.bytes[self.index] < 0x20 {
                    return Err(Code::InvalidInput);
                }
                self.index += 1;
            }
            out.push_str(
                std::str::from_utf8(&self.bytes[start..self.index])
                    .map_err(|_| Code::InvalidInput)?,
            );
            match self.peek() {
                Some(b'"') => {
                    self.index += 1;
                    return Ok((!unpaired).then_some(out));
                }
                Some(b'\\') => {
                    self.index += 1;
                    let escape = self.peek().ok_or(Code::InvalidInput)?;
                    self.index += 1;
                    match escape {
                        b'"' => out.push('"'),
                        b'\\' => out.push('\\'),
                        b'/' => out.push('/'),
                        b'b' => out.push('\u{8}'),
                        b'f' => out.push('\u{C}'),
                        b'n' => out.push('\n'),
                        b'r' => out.push('\r'),
                        b't' => out.push('\t'),
                        b'u' => {
                            let high = self.hex4()?;
                            let paired = (0xD800..0xDC00).contains(&high)
                                && self.bytes[self.index..].starts_with(b"\\u")
                                && self.bytes.get(self.index + 2..self.index + 6).is_some_and(
                                    |h| {
                                        std::str::from_utf8(h)
                                            .ok()
                                            .and_then(|t| u32::from_str_radix(t, 16).ok())
                                            .is_some_and(|l| (0xDC00..0xE000).contains(&l))
                                    },
                                );
                            if paired {
                                self.index += 2;
                                let low = self.hex4()?;
                                out.push(
                                    char::from_u32(
                                        0x10000 + ((high - 0xD800) << 10) + (low - 0xDC00),
                                    )
                                    .ok_or(Code::InvalidInput)?,
                                );
                            } else if let Some(c) = char::from_u32(high) {
                                out.push(c);
                            } else {
                                unpaired = true;
                            }
                        }
                        _ => return Err(Code::InvalidInput),
                    }
                }
                _ => return Err(Code::InvalidInput),
            }
        }
    }
    fn number(&mut self) -> Result<Json, Code> {
        let start = self.index;
        let digits = |p: &mut Self| {
            let begin = p.index;
            while p.peek().is_some_and(|b| b.is_ascii_digit()) {
                p.index += 1;
            }
            p.index - begin
        };
        if self.peek() == Some(b'-') {
            self.index += 1;
        }
        let first = self.peek();
        let count = digits(self);
        if count == 0 || (first == Some(b'0') && count > 1) {
            return Err(Code::InvalidInput);
        }
        if self.peek() == Some(b'.') {
            self.index += 1;
            if digits(self) == 0 {
                return Err(Code::InvalidInput);
            }
        }
        if matches!(self.peek(), Some(b'e' | b'E')) {
            self.index += 1;
            if matches!(self.peek(), Some(b'+' | b'-')) {
                self.index += 1;
            }
            if digits(self) == 0 {
                return Err(Code::InvalidInput);
            }
        }
        let lexeme =
            std::str::from_utf8(&self.bytes[start..self.index]).map_err(|_| Code::InvalidInput)?;
        Ok(Json::Number(lexeme.to_owned()))
    }
}

/// Writer matching `JSONEncoder` with `[.sortedKeys, .withoutEscapingSlashes]`.
#[derive(Default)]
pub struct Writer {
    pub out: String,
}

impl Writer {
    pub fn string(&mut self, value: &str) {
        self.out.push('"');
        for c in value.chars() {
            match c {
                '"' => self.out.push_str("\\\""),
                '\\' => self.out.push_str("\\\\"),
                '\u{8}' => self.out.push_str("\\b"),
                '\u{C}' => self.out.push_str("\\f"),
                '\n' => self.out.push_str("\\n"),
                '\r' => self.out.push_str("\\r"),
                '\t' => self.out.push_str("\\t"),
                c if (c as u32) < 0x20 => self.out.push_str(&format!("\\u{:04x}", c as u32)),
                c => self.out.push(c),
            }
        }
        self.out.push('"');
    }
    pub fn raw(&mut self, value: &str) {
        self.out.push_str(value);
    }
    /// Emit an object from already encoded members, sorted by UTF-8 key bytes.
    pub fn object(&mut self, mut members: Vec<(String, String)>) {
        members.sort_by(|a, b| a.0.as_bytes().cmp(b.0.as_bytes()));
        self.out.push('{');
        for (i, (key, value)) in members.iter().enumerate() {
            if i > 0 {
                self.out.push(',');
            }
            self.string(key);
            self.out.push(':');
            self.out.push_str(value);
        }
        self.out.push('}');
    }
}

pub fn encode_string(value: &str) -> String {
    let mut w = Writer::default();
    w.string(value);
    w.out
}
pub fn encode_object(members: Vec<(String, String)>) -> String {
    let mut w = Writer::default();
    w.object(members);
    w.out
}
pub fn encode_array(values: impl IntoIterator<Item = String>) -> String {
    let parts: Vec<String> = values.into_iter().collect();
    format!("[{}]", parts.join(","))
}

/// A lossless double for host round trips (shortest round-trip digits).
pub fn encode_double_exact(value: f64) -> String {
    format!("{value:?}")
}

/// Swift `Double.description` as written by `JSONEncoder` (".0" omitted).
pub fn encode_double(value: f64) -> String {
    let magnitude = value.abs();
    if magnitude != 0.0 && !(1e-4..9_007_199_254_740_992.0).contains(&magnitude) {
        let text = format!("{value:e}");
        let (mantissa, exponent) = text.split_once('e').unwrap_or((&text, "0"));
        let (sign, digits) = exponent
            .strip_prefix('-')
            .map_or(("+", exponent), |d| ("-", d));
        format!("{mantissa}e{sign}{digits:0>2}")
    } else {
        let text = format!("{value}");
        if text == "-0" {
            "0".into()
        } else {
            text
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn value_count_is_bounded() {
        let array = |n: usize| format!("[{}]", vec!["0"; n].join(","));
        assert!(parse(array(MAXIMUM_VALUES - 1).as_bytes()).is_ok());
        assert_eq!(
            parse(array(MAXIMUM_VALUES).as_bytes()),
            Err(Code::InvalidInput)
        );
        let nested = format!("[{}]", vec!["[]"; MAXIMUM_VALUES].join(","));
        assert_eq!(parse(nested.as_bytes()), Err(Code::InvalidInput));
    }

    #[test]
    fn keys_are_bounded_before_canonical_comparison_without_changing_values() {
        for key in ["a".repeat(1024), "\\u0061".repeat(1024), "😀".repeat(256)] {
            assert!(parse(format!(r#"{{"{key}":0}}"#).as_bytes()).is_ok());
        }
        for key in [
            "a".repeat(1025),
            "\\u0061".repeat(1025),
            "😀".repeat(257),
            format!(
                "x{}{}",
                "\u{0315}".repeat(100_000),
                "\u{0300}".repeat(100_000)
            ),
        ] {
            assert!(parse(format!(r#"{{"{key}":0}}"#).as_bytes()).is_err());
        }
        let value = format!(
            "{}{}",
            "\u{0315}".repeat(100_000),
            "\u{0300}".repeat(100_000)
        );
        assert_eq!(
            parse(format!(r#"{{"value":"{value}"}}"#).as_bytes())
                .unwrap()
                .get("value")
                .unwrap()
                .str()
                .unwrap()
                .as_bytes(),
            value.as_bytes()
        );
    }

    #[test]
    fn grammar_and_limits() {
        assert!(parse(b"{\"a\":1,}").is_ok());
        assert_eq!(
            parse(b"{\"a\":\"\\ud800\"}").unwrap().get("a"),
            Some(&Json::Unpaired)
        );
        assert!(parse(b"{\"\\ud800\":1}").is_err());
        assert!(parse(b"\xEF\xBB\xBF{}").is_ok());
        for bad in [
            &b"{\"a\":1}x"[..],
            b"{\"a\":01}",
            b"{\"a\":1.}",
            b"{\"a\":\"\t\"}",
            b"{\"a\":1,\"\\u0061\":2}",
            b"{\"\xC3\xA9\":1,\"e\xCC\x81\":2}",
            b"",
            b"{\"a\":\"\\x\"}",
            b"{\"a\":\x00}",
        ] {
            assert!(parse(bad).is_err(), "{:?}", String::from_utf8_lossy(bad));
        }
        let deep = |n| format!("{}1{}", "[".repeat(n), "]".repeat(n));
        assert!(parse(deep(64).as_bytes()).is_ok());
        assert!(parse(deep(65).as_bytes()).is_err());
    }

    #[test]
    fn swift_number_and_string_formatting() {
        assert_eq!(integral("1.0"), Some(1));
        assert_eq!(integral("1E2"), Some(100));
        assert_eq!(integral("9223372036854775808"), None);
        assert_eq!(integral("-9223372036854775808"), Some(i64::MIN));
        assert_eq!(integral("1.5"), None);
        for (v, s) in [
            (1e-7, "1e-07"),
            (1e21, "1e+21"),
            (0.0001, "0.0001"),
            (1e-5, "1e-05"),
            (5e-324, "5e-324"),
            (1.7976931348623157e308, "1.7976931348623157e+308"),
            (9.223372036854776e18, "9.223372036854776e+18"),
            (1000000000000000.5, "1000000000000000.5"),
            (-0.25, "-0.25"),
        ] {
            assert_eq!(encode_double(v), s);
        }
        assert_eq!(
            encode_string("q\"/\u{1}\u{7f}\u{2028}\t"),
            "\"q\\\"/\\u0001\u{7f}\u{2028}\\t\""
        );
        assert_eq!(
            encode_object(vec![
                ("é".into(), "1".into()),
                ("～".into(), "2".into()),
                ("🔐".into(), "3".into()),
                ("z".into(), "4".into())
            ]),
            "{\"z\":4,\"é\":1,\"～\":2,\"🔐\":3}"
        );
    }
}
