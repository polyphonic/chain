//! Validate Git's exact signing request. Accept ordinary initial or single-parent
//! commits only. Never normalize a message, identity or object before comparison.

#[derive(PartialEq, Eq)]
pub(super) struct Snapshot {
    pub branch: String,
    pub parent: Option<String>,
    pub tree: String,
}

pub(super) fn object(s: &str) -> bool {
    matches!(s.len(), 40 | 64)
        && s.bytes()
            .all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase())
}

pub(super) fn visible(s: &str) -> bool {
    !s.is_empty()
        && s.trim() == s
        && !chain_engine::record::text::has_control(s)
        && !s.contains(['\u{2028}', '\u{2029}'])
}

pub(super) fn subject(s: &str) -> bool {
    s.len() <= 120 && visible(s)
}

fn identity(s: &str) -> bool {
    if s.len() > 193 || !visible(s) {
        return false;
    }
    let Some((name, rest)) = s.split_once(" <") else {
        return false;
    };
    let Some((email, date)) = rest.split_once("> ") else {
        return false;
    };
    let Some((timestamp, zone)) = date.split_once(' ') else {
        return false;
    };
    visible(name)
        && !name.contains(['<', '>'])
        && visible(email)
        && !email.contains(['<', '>'])
        && !email.chars().any(char::is_whitespace)
        && (1..=12).contains(&timestamp.len())
        && timestamp.bytes().all(|b| b.is_ascii_digit())
        && zone.len() == 5
        && zone.starts_with(['+', '-'])
        && zone.as_bytes()[1..].iter().all(u8::is_ascii_digit)
}

impl Snapshot {
    pub fn valid(&self) -> bool {
        self.branch.starts_with("refs/heads/")
            && self.branch.len() > 11
            && self.branch.len() <= 512
            && visible(&self.branch)
            && object(&self.tree)
            && self
                .parent
                .as_deref()
                .is_none_or(|p| p.len() == self.tree.len() && object(p))
    }

    pub fn check<'a>(&self, payload: &'a [u8], message: &str) -> Option<&'a str> {
        if !self.valid() || !subject(message) || payload.len() > 4096 {
            return None;
        }
        let text = std::str::from_utf8(payload).ok()?;
        let mut lines = text.split('\n');
        if lines.next()?.strip_prefix("tree ")? != self.tree {
            return None;
        }
        if let Some(parent) = &self.parent {
            if lines.next()?.strip_prefix("parent ")? != parent {
                return None;
            }
        }
        let author = lines.next()?.strip_prefix("author ")?;
        if !identity(author)
            || lines.next()?.strip_prefix("committer ")? != author
            || !lines.next()?.is_empty()
            || lines.next()? != message
            || !lines.next()?.is_empty()
            || lines.next().is_some()
        {
            return None;
        }
        Some(author)
    }

    pub fn matches_commit(
        &self,
        payload: &[u8],
        message: &str,
        signature: &[u8],
        commit: &[u8],
    ) -> bool {
        if self.check(payload, message).is_none() || signature.len() > 65536 || commit.len() > 98304
        {
            return false;
        }
        let Some(index) = payload.windows(2).position(|b| b == b"\n\n") else {
            return false;
        };
        let Some(armor) = signature.strip_suffix(b"\n") else {
            return false;
        };
        let mut expected = payload[..index].to_vec();
        expected.extend_from_slice(if self.tree.len() == 64 {
            b"\ngpgsig-sha256"
        } else {
            b"\ngpgsig"
        });
        for (i, line) in armor.split(|b| *b == b'\n').enumerate() {
            if i != 0 {
                expected.push(b'\n');
            }
            expected.push(b' ');
            expected.extend_from_slice(line);
        }
        expected.extend_from_slice(&payload[index..]);
        expected == commit
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn exact_initial_and_single_parent_commit() {
        for n in [40, 64] {
            let tree = "a".repeat(n);
            for parent in [None, Some("b".repeat(n))] {
                let line = parent
                    .as_ref()
                    .map_or(String::new(), |p| format!("parent {p}\n"));
                let snapshot = Snapshot {
                    branch: "refs/heads/main".into(),
                    parent,
                    tree: tree.clone(),
                };
                let author = "Fixture <fixture@example.invalid> 1700000000 +0000";
                let headers = format!("tree {tree}\n{line}author {author}\ncommitter {author}");
                let raw = format!("{headers}\n\nRésumé\n");
                assert_eq!(snapshot.check(raw.as_bytes(), "Résumé"), Some(author));
                for bad in [
                    raw.replace("tree ", "tree b"),
                    raw.replace("author ", "parent abc\nauthor "),
                    raw.replace("committer Fixture", "committer Other"),
                    raw.replace("+0000", "00000"),
                    raw.replace("Résumé", "Resume"),
                    raw.replace("Fixture", "A\u{202e}B"),
                    raw.replace("\n\n", "\nencoding extra\n\n"),
                    raw.replace('\n', "\r\n"),
                    format!("{raw}\n"),
                ] {
                    assert!(snapshot.check(bad.as_bytes(), "Résumé").is_none());
                }
                let field = if n == 40 { "gpgsig" } else { "gpgsig-sha256" };
                let commit = format!("{headers}\n{field} first\n \n last\n\nRésumé\n");
                assert!(snapshot.matches_commit(
                    raw.as_bytes(),
                    "Résumé",
                    b"first\n\nlast\n",
                    commit.as_bytes()
                ));
                assert!(!snapshot.matches_commit(
                    raw.as_bytes(),
                    "Résumé",
                    b"first\n\nother\n",
                    commit.as_bytes()
                ));
            }
        }
    }

    #[test]
    fn bounded_subject() {
        assert!(subject(&"é".repeat(60)));
        for s in [
            "",
            " example",
            "Example ",
            "Example\n",
            "a\tb",
            "\u{2066}test",
            &"é".repeat(61),
        ] {
            assert!(!subject(s));
        }
    }
}
