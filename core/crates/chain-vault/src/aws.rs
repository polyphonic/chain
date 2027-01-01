//! Static credentials only. All values borrow the owner's zeroizing file
//! buffer. Never execute a directive or follow another profile or file.
use std::{collections::BTreeMap, str};
use zeroize::Zeroizing;

#[derive(Default, serde::Serialize)]
#[serde(rename_all = "PascalCase")]
struct Profile<'a> {
    access_key_id: Option<&'a str>,
    secret_access_key: Option<&'a str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    session_token: Option<&'a str>,
}

fn parse(data: &[u8]) -> Option<BTreeMap<&str, Profile<'_>>> {
    if data.len() as u64 > crate::kdbx::MAX_ATTACHMENT || data.contains(&0) {
        return None;
    }
    let mut profiles = BTreeMap::new();
    let mut current = None;
    for line in str::from_utf8(data).ok()?.lines().map(str::trim) {
        if line.is_empty() || line.starts_with(['#', ';']) {
            continue;
        }
        if let Some(name) = line.strip_prefix('[').and_then(|s| s.strip_suffix(']')) {
            if !(1..=128).contains(&name.len())
                || !name
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b"_.-".contains(&b))
                || profiles.insert(name, Profile::default()).is_some()
            {
                return None;
            }
            current = Some(name);
            continue;
        }
        let profile = profiles.get_mut(current?)?;
        let (field, value) = line.split_once('=')?;
        let field = field.trim();
        let slot = if field.eq_ignore_ascii_case("aws_access_key_id") {
            &mut profile.access_key_id
        } else if field.eq_ignore_ascii_case("aws_secret_access_key") {
            &mut profile.secret_access_key
        } else if field.eq_ignore_ascii_case("aws_session_token") {
            &mut profile.session_token
        } else {
            return None;
        };
        let value = value.trim();
        if value.is_empty()
            || !value.bytes().all(|b| b.is_ascii_graphic())
            || slot.replace(value).is_some()
        {
            return None;
        }
    }
    (!profiles.is_empty()
        && profiles
            .values()
            .all(|p| p.access_key_id.is_some() && p.secret_access_key.is_some()))
    .then_some(profiles)
}

pub(crate) fn valid(bytes: &[u8]) -> bool {
    parse(bytes).is_some()
}

pub(crate) fn names(bytes: &[u8]) -> Option<Vec<String>> {
    Some(parse(bytes)?.into_keys().map(str::to_owned).collect())
}

pub(crate) fn response(bytes: &[u8], name: &str) -> Option<Zeroizing<Vec<u8>>> {
    #[derive(serde::Serialize)]
    struct Response<'a> {
        #[serde(rename = "Version")]
        version: u8,
        #[serde(flatten)]
        profile: Profile<'a>,
    }
    let profile = parse(bytes)?.remove(name)?;
    let len = profile.access_key_id?.len()
        + profile.secret_access_key?.len()
        + profile.session_token.map_or(0, str::len);
    // The process protocol allows at most 1 MiB. Graphic ASCII needs at
    // most one extra byte per character for JSON escaping.
    if len > 1_048_576 {
        return None;
    }
    let mut out = Zeroizing::new(Vec::with_capacity(len * 2 + 128));
    serde_json::to_writer(
        &mut *out,
        &Response {
            version: 1,
            profile,
        },
    )
    .ok()?;
    out.push(b'\n');
    (out.len() <= 1_048_576).then_some(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn one_complete_profile_and_no_other_fields() {
        let sample =
            b"[z]\nAWS_ACCESS_KEY_ID=a\naws_secret_access_key=b==\naws_session_token=tmp\n\
            [A.2]\r\naws_access_key_id=x\r\naws_secret_access_key=y\r\n";
        assert_eq!(names(sample).unwrap(), ["A.2", "z"]);
        assert!(response(sample, "a.2").is_none());
        assert!(response(sample, "missing").is_none());
        for (name, expected) in [
            (
                "z",
                serde_json::json!({"Version":1,"AccessKeyId":"a","SecretAccessKey":"b==","SessionToken":"tmp"}),
            ),
            (
                "A.2",
                serde_json::json!({"Version":1,"AccessKeyId":"x","SecretAccessKey":"y"}),
            ),
        ] {
            let result = response(sample, name).unwrap();
            assert!(result.ends_with(b"\n"));
            assert!(serde_json::from_slice::<serde_json::Value>(&result).unwrap() == expected);
        }
        for extra in [
            "[bad]\n",
            "[z]\n",
            "credential_process=example",
            "AWS_ACCESS_KEY_ID=t",
            "#\0",
        ] {
            assert!(response(&[sample.as_slice(), extra.as_bytes()].concat(), "z").is_none());
        }
        let huge = format!(
            "[a]\naws_access_key_id=x\naws_secret_access_key={}",
            "y".repeat(1_048_576)
        );
        assert!(valid(huge.as_bytes()));
        assert!(response(huge.as_bytes(), "a").is_none());
    }
}
