//! The subset of Foundation `URLComponents(string:)` used by Chain's record rules
//! (website validation, OTP URIs, import titles and search hosts), plus the
//! `otpauth` URI writer. Behavior is pinned by the shared parity fixtures:
//! Foundation percent-encodes invalid path/query characters instead of failing,
//! but rejects malformed hosts and ports and maps internationalized hosts.

#[derive(Clone, Debug, Default, PartialEq)]
pub struct Components {
    pub scheme: Option<String>,
    pub user: Option<String>,
    pub password: Option<String>,
    pub host: Option<String>,
    pub port: Option<i64>,
    pub path: String,
    pub query: Option<String>,
    pub fragment: Option<String>,
    pub query_items: Option<Vec<(String, Option<String>)>>,
}

fn decode_bytes(text: &str, strict: bool) -> Option<Vec<u8>> {
    let bytes = text.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%' {
            let hex = bytes
                .get(i + 1..i + 3)
                .filter(|h| h.iter().all(u8::is_ascii_hexdigit));
            if let Some(hex) = hex {
                out.push(u8::from_str_radix(std::str::from_utf8(hex).ok()?, 16).ok()?);
                i += 3;
                continue;
            }
            if strict {
                return None;
            }
        }
        out.push(bytes[i]);
        i += 1;
    }
    Some(out)
}
fn decode(text: &str) -> Option<String> {
    String::from_utf8(decode_bytes(text, false)?).ok()
}

pub(super) fn valid_utf8_escapes(text: &str) -> bool {
    decode(text).is_some()
}

fn valid_scheme(text: &str) -> bool {
    let mut bytes = text.bytes();
    bytes.next().is_some_and(|b| b.is_ascii_alphabetic())
        && bytes.all(|b| b.is_ascii_alphanumeric() || b"+-.".contains(&b))
}

fn host(raw: &str) -> Option<String> {
    if let Some(inner) = raw.strip_prefix('[') {
        // IP literal: retained verbatim, as Foundation does.
        return inner.ends_with(']').then(|| raw.to_owned());
    }
    let decoded = String::from_utf8(decode_bytes(raw, true)?).ok()?;
    let ascii_ok = |b: u8| b.is_ascii_alphanumeric() || b"-._~!$&'()*+,;=".contains(&b);
    if decoded.bytes().any(|b| b.is_ascii() && !ascii_ok(b)) {
        return None;
    }
    let international = !decoded.is_ascii()
        || decoded
            .split('.')
            .any(|label| label.len() >= 4 && label[..4].eq_ignore_ascii_case("xn--"));
    if !international {
        return Some(decoded);
    }
    // idna 0.5 accepts Punycode that decodes to plain ASCII (RUSTSEC-2024-0421),
    // which would let a lookalike label compare equal to an ordinary host.
    if decoded.split('.').any(|label| {
        label
            .get(..4)
            .is_some_and(|prefix| prefix.eq_ignore_ascii_case("xn--"))
            && idna::domain_to_unicode(label).0.is_ascii()
    }) {
        return None;
    }
    let (mapped, result) = idna::domain_to_unicode(&decoded);
    result.ok().map(|_| mapped)
}

/// `URLComponents(string:)`. `None` where Foundation returns nil.
pub fn parse(text: &str) -> Option<Components> {
    let mut parts = Components::default();
    let mut rest = text;
    let delimiter = rest.find(['/', '?', '#']).unwrap_or(rest.len());
    if let Some(colon) = rest[..delimiter].find(':') {
        if valid_scheme(&rest[..colon]) {
            parts.scheme = Some(rest[..colon].to_owned());
            rest = &rest[colon + 1..];
        } else if parts.scheme.is_none() {
            return None; // A relative path cannot begin with a colon segment.
        }
    }
    if let Some((before, fragment)) = rest.split_once('#') {
        parts.fragment = Some(decode(fragment).unwrap_or_default());
        rest = before;
    }
    if let Some((before, query)) = rest.split_once('?') {
        parts.query = decode(query);
        parts.query_items = Some(
            query
                .split('&')
                .map(|item| match item.split_once('=') {
                    Some((name, value)) => (decode(name).unwrap_or_default(), decode(value)),
                    None => (decode(item).unwrap_or_default(), None),
                })
                .collect(),
        );
        rest = before;
    }
    if let Some(after) = rest.strip_prefix("//") {
        let end = after.find('/').unwrap_or(after.len());
        let (mut authority, path) = after.split_at(end);
        rest = path;
        if let Some(at) = authority.rfind('@') {
            let info = &authority[..at];
            authority = &authority[at + 1..];
            match info.split_once(':') {
                Some((user, password)) => {
                    parts.user = Some(decode(user)?);
                    parts.password = Some(decode(password)?);
                }
                None => parts.user = Some(decode(info)?),
            }
        }
        let host_end = if authority.starts_with('[') {
            authority.find(']').map_or(authority.len(), |i| i + 1)
        } else {
            authority.rfind(':').unwrap_or(authority.len())
        };
        let (raw_host, port) = authority.split_at(host_end);
        if let Some(port) = port.strip_prefix(':') {
            if !port.is_empty() {
                if !port.bytes().all(|b| b.is_ascii_digit()) {
                    return None;
                }
                parts.port = Some(port.parse().ok()?);
            }
        } else if !port.is_empty() {
            return None;
        }
        parts.host = Some(host(raw_host)?);
    }
    parts.path = decode(rest).unwrap_or_default();
    Some(parts)
}

fn encode(value: &str, allowed: &[u8]) -> String {
    let mut out = String::new();
    for b in value.bytes() {
        if b.is_ascii_alphanumeric() || b"-._~".contains(&b) || allowed.contains(&b) {
            out.push(b as char);
        } else {
            out.push_str(&format!("%{b:02X}"));
        }
    }
    out
}
pub fn encode_path(value: &str) -> String {
    encode(value, b"!$&'()*+,;=:@/")
}
pub fn encode_query_item(value: &str) -> String {
    encode(value, b"!$'()*+,;:@/?")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn punycode_that_decodes_to_ascii_is_not_a_host() {
        for lookalike in [
            "https://xn--example-.com/",
            "https://login.xn--bank-.test/",
            "https://XN--example-.com/",
        ] {
            assert!(parse(lookalike).is_none(), "{lookalike}");
        }
        assert_eq!(
            parse("https://login.xn--exmple-cua.com/")
                .unwrap()
                .host
                .as_deref(),
            Some("login.exämple.com")
        );
        // A non-ASCII label is never sliced inside a character.
        assert_eq!(
            parse("https://例え.xn--exmple-cua.com/")
                .unwrap()
                .host
                .as_deref(),
            Some("例え.exämple.com")
        );
    }

    #[test]
    fn foundation_components() {
        let p = parse("https://a:b:c@d:8080/p%2Fq?x=%26&y#f%20").unwrap();
        assert_eq!(p.scheme.as_deref(), Some("https"));
        assert_eq!(
            (p.user.as_deref(), p.password.as_deref(), p.host.as_deref()),
            (Some("a"), Some("b:c"), Some("d"))
        );
        assert_eq!(
            (p.port, p.path.as_str(), p.fragment.as_deref()),
            (Some(8080), "/p/q", Some("f "))
        );
        assert_eq!(
            p.query_items.unwrap(),
            vec![("x".into(), Some("&".into())), ("y".into(), None)]
        );
        assert_eq!(
            parse("https://xn--exmple-cua.com").unwrap().host.as_deref(),
            Some("exämple.com")
        );
        assert_eq!(
            parse("https://EXAMPLE.com").unwrap().host.as_deref(),
            Some("EXAMPLE.com")
        );
        for bad in [
            "https://exa mple.com",
            "https://[::1",
            "https://h:abc",
            "https://h:+80/",
            "1http://h",
            "https://ex%zzmple.com",
        ] {
            assert!(parse(bad).is_none(), "{bad}");
        }
        assert_eq!(encode_path("/x y:✓"), "/x%20y:%E2%9C%93");
        assert_eq!(encode_query_item("A&B=a+b"), "A%26B%3Da+b");
    }
}
