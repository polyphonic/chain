//! Owner-only local password health. The report carries IDs and findings only.
use super::{
    json::{encode_array, encode_string, Json},
    text, uuid, Code,
};
use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};

/// Editor feedback for a draft. Vault-wide findings use inspect() independently.
pub fn strength(password: &str) -> (u8, f64) {
    const COMMON: &[&str] = &[
        "password",
        "123456",
        "12345678",
        "123456789",
        "qwerty",
        "abc123",
        "111111",
        "letmein",
        "iloveyou",
        "admin",
        "welcome",
        "monkey",
        "dragon",
        "sunshine",
        "password1",
        "qwerty123",
    ];
    if password.is_empty()
        || COMMON
            .iter()
            .any(|word| password.eq_ignore_ascii_case(word))
    {
        return (0, 0.0);
    }
    let (mut lower, mut upper, mut number, mut symbol) = (false, false, false, false);
    let mut previous = "";
    let mut runs = 0;
    for cluster in text::characters(password) {
        let first = cluster.chars().next().expect("nonempty grapheme");
        lower |= first.is_lowercase();
        upper |= first.is_uppercase();
        number |= first.is_numeric();
        symbol |= !first.is_alphanumeric();
        if !text::same(cluster, previous) {
            runs += 1;
        }
        previous = cluster;
    }
    let pool =
        26 * (u8::from(lower) + u8::from(upper)) + 10 * u8::from(number) + 33 * u8::from(symbol);
    let bits = f64::from(runs) * f64::from(pool.max(1)).log2();
    let grade = if bits < 40.0 {
        0
    } else if bits < 60.0 {
        1
    } else if bits < 90.0 {
        2
    } else {
        3
    };
    (grade, bits)
}

pub struct Report {
    pub checked: usize,
    pub findings: BTreeMap<String, Vec<&'static str>>,
    pub reuse_groups: Vec<Vec<String>>,
}

pub fn inspect<'a>(rows: impl IntoIterator<Item = (&'a str, &'a str)>) -> Result<Report, Code> {
    let mut findings = BTreeMap::new();
    let mut exact: HashMap<&str, Vec<String>> = HashMap::new();
    for (id, password) in rows {
        if findings.len() >= 10_000 {
            return Err(Code::InvalidInput);
        }
        let id = uuid(id)?;
        let mut reasons = Vec::new();
        if text::character_count(password) < 12 {
            reasons.push("shortLength");
        }
        let mut distinct = HashSet::new();
        for character in text::characters(password) {
            distinct.insert(text::canonical(character));
            if distinct.len() > 2 {
                break;
            }
        }
        if distinct.len() <= 2 {
            reasons.push("lowVariety");
        }
        // Only whole ASCII graphemes can match one of these ASCII patterns.
        let folded = password.to_lowercase();
        let mut ascii_run = String::new();
        for ch in text::characters(&folded) {
            if ch.len() == 1 && ch.is_ascii() {
                ascii_run.push_str(ch);
            } else {
                ascii_run.push(' ');
            }
        }
        if [
            "password", "qwerty", "letmein", "welcome", "123456", "abc123", "changeme",
        ]
        .iter()
        .any(|p| ascii_run.contains(p))
        {
            reasons.push("commonPattern");
        }
        exact.entry(password).or_default().push(id.clone());
        if findings.insert(id, reasons).is_some() {
            return Err(Code::InvalidInput);
        }
    }
    let checked = findings.len();
    let mut reuse_groups = Vec::new();
    for mut group in exact.into_values().filter(|g| g.len() > 1) {
        group.sort_unstable();
        for id in &group {
            findings
                .get_mut(id)
                .ok_or(Code::InvalidInput)?
                .push("reused");
        }
        reuse_groups.push(group);
    }
    reuse_groups.sort_unstable();
    findings.retain(|_, reasons| !reasons.is_empty());
    Ok(Report {
        checked,
        findings,
        reuse_groups,
    })
}

fn rows(input: &Json) -> Result<Vec<(&str, &str)>, Code> {
    input
        .array()?
        .iter()
        .map(|row| {
            let [id, password] = row.array()? else {
                return Err(Code::InvalidInput);
            };
            Ok((id.str()?, password.str()?))
        })
        .collect()
}
pub(super) fn request(input: &Json) -> Result<String, Code> {
    let report = inspect(rows(input)?)?;
    let findings = encode_array(report.findings.iter().map(|(id, reasons)| {
        format!(
            "{{\"itemID\":{},\"concerns\":{}}}",
            encode_string(id),
            encode_array(reasons.iter().map(|s| encode_string(s)))
        )
    }));
    let groups = encode_array(
        report
            .reuse_groups
            .iter()
            .map(|group| encode_array(group.iter().map(|id| encode_string(id)))),
    );
    Ok(format!("{{\"checked\":{},\"findings\":{findings},\"reuseGroups\":{groups},\"breachChecked\":false}}",report.checked))
}

/// Range-protocol digests stay on the device. Hosts may transmit only the
/// five-character prefix after explicit consent. This is independent of vault encryption.
pub type RangePlan = BTreeMap<String, BTreeMap<String, Vec<String>>>;
pub fn range_plan<'a>(
    entries: impl IntoIterator<Item = (&'a str, &'a str)>,
) -> Result<RangePlan, Code> {
    use sha1::{Digest, Sha1};
    let mut plan = RangePlan::new();
    let mut ids = HashSet::new();
    for (id, password) in entries {
        let id = uuid(id)?;
        if ids.len() >= 10_000 || !ids.insert(id.clone()) {
            return Err(Code::InvalidInput);
        }
        let mut hash = crate::hex_lower(&Sha1::digest(password.as_bytes()));
        hash.make_ascii_uppercase();
        let (prefix, suffix) = hash.split_at(5);
        plan.entry(prefix.to_owned())
            .or_default()
            .entry(suffix.to_owned())
            .or_default()
            .push(id);
        if plan.len() > 256 {
            return Err(Code::RateLimited);
        }
    }
    Ok(plan)
}

pub const RANGE_BYTES: usize = 256 * 1024;
pub fn parse_range(input: &[u8]) -> Result<BTreeSet<&str>, Code> {
    if input.is_empty() || input.len() > RANGE_BYTES || !input.is_ascii() {
        return Err(Code::InvalidInput);
    }
    let text = std::str::from_utf8(input).map_err(|_| Code::InvalidInput)?;
    let mut seen = HashSet::new();
    let mut positive = BTreeSet::new();
    for line in text.split_terminator('\n') {
        let raw = line.strip_suffix('\r').unwrap_or(line);
        let (suffix, count) = raw.split_once(':').ok_or(Code::InvalidInput)?;
        if suffix.len() != 35
            || !suffix
                .bytes()
                .all(|b| b.is_ascii_digit() || (b'A'..=b'F').contains(&b))
            || count.is_empty()
            || !count.bytes().all(|b| b.is_ascii_digit())
            || seen.len() >= 4096
            || !seen.insert(suffix)
        {
            return Err(Code::InvalidInput);
        }
        if count.parse::<u64>().map_err(|_| Code::InvalidInput)? > 0 {
            positive.insert(suffix);
        }
    }
    if seen.is_empty() {
        return Err(Code::InvalidInput);
    }
    Ok(positive)
}

pub(super) fn plan_request(input: &Json) -> Result<String, Code> {
    let plan = range_plan(rows(input)?)?;
    Ok(super::json::encode_object(
        plan.into_iter()
            .map(|(prefix, rows)| {
                let suffixes = super::json::encode_object(
                    rows.into_iter()
                        .map(|(suffix, ids)| {
                            (suffix, encode_array(ids.iter().map(|s| encode_string(s))))
                        })
                        .collect(),
                );
                (prefix, suffixes)
            })
            .collect(),
    ))
}
