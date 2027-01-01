//! Parse only GnuPG's public, machine-readable listing. In particular, the
//! upper-case S on a certificate may refer to a signing subkey.
use super::*;
use std::collections::HashSet;

#[derive(Clone, Copy)]
struct Row<'a> {
    fingerprint: &'a str,
    invalid: Option<&'static str>,
    signing: bool,
    custody: &'a str,
    expires: Option<u64>,
}

impl Row<'_> {
    fn status(&self, primary: &Self) -> &'static str {
        if let Some(issue) = primary.invalid.or(self.invalid) {
            return issue;
        }
        if !self.signing {
            return "cannot sign";
        }
        match self.custody {
            "+" => "signer",
            "#" => "unavailable",
            serial if !serial.is_empty() && serial.bytes().all(|c| c.is_ascii_hexdigit()) => {
                "token"
            }
            _ => "public only",
        }
    }
}

fn finish(group: &mut Vec<Row<'_>>, identity: &mut Option<String>, rows: &mut Vec<Key>) {
    let Some(primary) = group.first().copied() else {
        return;
    };
    let name = identity
        .take()
        .unwrap_or_else(|| "Unnamed certificate".into());
    for key in group.drain(..) {
        rows.push(Key {
            primary: primary.fingerprint.into(),
            fingerprint: key.fingerprint.into(),
            identity: name.clone(),
            expires: key.expires,
            status: key.status(&primary),
        });
    }
}

pub(super) fn parse(data: &[u8], now: u64) -> io::Result<Vec<Key>> {
    let listing = std::str::from_utf8(data).map_err(|_| failure())?;
    let mut seen = HashSet::new();
    let mut rows = Vec::new();
    let mut group = Vec::new();
    let mut identity = None;
    let mut lines = listing.lines();
    while let Some(line) = lines.next() {
        if line.len() > 65536 || line.chars().any(char::is_control) || !line.contains(':') {
            return Err(failure());
        }
        let fields: Vec<_> = line.split(':').take(15).collect();
        match fields[0] {
            "pub" | "sub" => {
                if fields[0] == "pub" {
                    finish(&mut group, &mut identity, &mut rows);
                } else if group.is_empty() {
                    return Err(failure());
                }
                if fields.len() < 15 || seen.len() >= 4096 {
                    return Err(failure());
                }
                let fingerprint = lines
                    .next()
                    .filter(|s| s.len() < 256 && !s.chars().any(char::is_control))
                    .and_then(|line| line.strip_prefix("fpr:"))
                    .and_then(|rest| rest.split(':').nth(8))
                    .filter(|fp| {
                        matches!(fp.len(), 40 | 64)
                            && fp
                                .bytes()
                                .all(|c| c.is_ascii_hexdigit() && !c.is_ascii_lowercase())
                    })
                    .ok_or_else(failure)?;
                if !seen.insert(fingerprint) {
                    return Err(failure());
                }
                let expires = match fields[6] {
                    "" | "0" => None,
                    s => Some(s.parse::<u64>().map_err(|_| failure())?),
                };
                let invalid = if fields[1] == "r" {
                    Some("revoked")
                } else if fields[1] == "e" || expires.is_some_and(|end| end <= now) {
                    Some("expired")
                } else if fields[11].contains('D')
                    || !matches!(
                        fields[1],
                        "-" | "o" | "q" | "n" | "m" | "f" | "u" | "w" | "s"
                    )
                {
                    Some("unavailable")
                } else {
                    None
                };
                group.push(Row {
                    fingerprint,
                    invalid,
                    signing: fields[11].contains('s'),
                    custody: fields[14],
                    expires,
                });
            }
            "uid"
                if !group.is_empty()
                    && identity.is_none()
                    && fields.len() > 9
                    && !matches!(fields[1], "r" | "e" | "i") =>
            {
                let uid = fields[9].trim();
                if !uid.is_empty() && safe(uid) {
                    identity = Some(uid.chars().take(120).collect());
                }
            }
            "fpr" | "sec" | "ssb" => return Err(failure()),
            _ => (),
        }
    }
    finish(&mut group, &mut identity, &mut rows);
    Ok(rows)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn row(kind: &str, state: &str, expires: &str, caps: &str, custody: &str, id: char) -> String {
        let fp = id.to_string().repeat(40);
        format!("{kind}:{state}:255:22:0000000000000001:1:{expires}:::::{caps}:::{custody}:\r\nfpr:::::::::{fp}:\r\n")
    }

    #[test]
    fn distinguish_signers_from_aggregate_capabilities_and_missing_keys() {
        let primary = row("pub", "u", "", "cES", "+", 'A');
        for (caps, custody, status) in [
            ("s", "+", "signer"),
            ("s", "", "public only"),
            ("s", "#", "unavailable"),
            ("s", "123ABC", "token"),
            ("e", "+", "cannot sign"),
            ("sD", "+", "unavailable"),
        ] {
            let listing = format!(
                "{primary}uid:u::::::::Example:\n{}",
                row("sub", "u", "200", caps, custody, 'B')
            );
            let rows = parse(listing.as_bytes(), 100).unwrap();
            assert_eq!(rows[0].status, "cannot sign");
            assert_eq!(rows[1].status, status);
            assert_eq!(rows[1].identity, "Example");
            assert_eq!(rows[1].primary, rows[0].fingerprint);
            assert_eq!(parse(listing.as_bytes(), 200).unwrap()[1].status, "expired");
        }
    }

    #[test]
    fn reject_incomplete_ambiguous_or_secret_listings_and_propagate_primary_status() {
        let sub = row("sub", "u", "", "s", "+", 'B');
        for (state, status) in [("r", "revoked"), ("e", "expired"), ("i", "unavailable")] {
            let listing = row("pub", state, "", "s", "+", 'A') + &sub;
            assert_eq!(parse(listing.as_bytes(), 10).unwrap()[1].status, status);
        }
        let valid = row("pub", "u", "", "s", "+", 'A');
        for bad in [
            sub,
            format!("{valid}{valid}"),
            valid.replace("pub:", "sec:"),
            valid.replace("fpr:", "uid:"),
            valid.replace("AAAA", "ZZZZ"),
            row("pub", "u", "invalid", "s", "+", 'A'),
        ] {
            assert!(parse(bad.as_bytes(), 10).is_err());
        }
    }
}
