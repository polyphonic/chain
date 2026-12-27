//! Name a single failing owner input without including any part of its value.
use super::{json::Json, parse_category, parse_field_type, Interchange, Map};
use crate::{cli::field_name, policy::Category};

pub fn public_name(name: &str) -> &str {
    if field_name(name) {
        name
    } else {
        "fields"
    }
}

fn template(category: Category, fields: &Map<String>) -> Option<Map<String>> {
    use Category::*;
    let rows: &[(&str, &str)] = match category {
        Password => &[("password", "synthetic-password-1")],
        ApiKey | SecureNote => &[("value", "synthetic")],
        CreditCard => &[
            ("number", "4111111111111111"),
            ("expiryMonth", "12"),
            ("expiryYear", "2030"),
        ],
        Totp => &[("value", "JBSWY3DPEHPK3PXP")],
        RecoveryCode => &[("value", "SYNTH-0001")],
        Wifi => match fields.get("authentication").map(String::as_str) {
            Some("nopass") => &[("ssid", "Synthetic"), ("authentication", "nopass")],
            Some("WEP") => &[
                ("ssid", "Synthetic"),
                ("authentication", "WEP"),
                ("password", "abcde"),
            ],
            _ => &[
                ("ssid", "Synthetic"),
                ("authentication", "WPA"),
                ("password", "synthetic-pass"),
            ],
        },
        _ => return None,
    };
    Some(Map(rows
        .iter()
        .map(|(k, v)| (k.to_string(), v.to_string()))
        .collect()))
}

fn accepts(draft: &Interchange) -> bool {
    const ID: &str = "00000000-0000-0000-0000-000000000000";
    draft
        .normalized()
        .and_then(|r| r.item(ID, ID, 0.))
        .and_then(|item| item.validate_mutation())
        .is_ok()
}

pub fn record(input: &Interchange) -> Option<String> {
    if accepts(input) {
        return None;
    }
    if input.fields.len() > 32 {
        return Some("fields".into());
    }
    let base = Interchange::new(
        "Synthetic",
        input.category,
        template(input.category, &input.fields)?,
        vec![],
        Map::default(),
        Map::default(),
        input.storage_policy,
    )
    .ok()?;
    if !accepts(&base) {
        return None;
    }
    if !accepts(&Interchange {
        label: input.label.clone(),
        ..base.clone()
    }) {
        return Some("label".into());
    }
    if !accepts(&Interchange {
        tags: input.tags.clone(),
        ..base.clone()
    }) {
        return Some("tags".into());
    }
    let mut rows: Vec<_> = input.fields.0.iter().collect();
    rows.sort_unstable_by(|a, b| a.0.cmp(&b.0));
    let mut merged = base.clone();
    for (key, value) in rows {
        let mut candidate = base.clone();
        candidate.fields.insert(key, value.clone());
        merged.fields.insert(key, value.clone());
        if let Some(kind) = input.field_types.get(key) {
            candidate.field_types.insert(key, *kind);
            merged.field_types.insert(key, *kind);
        }
        if !accepts(&candidate) {
            return Some(public_name(key).into());
        }
    }
    if !accepts(&merged) {
        return None;
    }
    let mut required: Vec<_> = base.fields.keys().collect();
    required.sort_unstable();
    for key in required {
        if !input.fields.contains(key) {
            let mut candidate = merged.clone();
            candidate.fields.remove(key);
            if !accepts(&candidate) {
                return Some(key.to_owned());
            }
        }
    }
    if !accepts(&Interchange {
        field_types: input.field_types.clone(),
        ..merged.clone()
    }) {
        return Some("fieldTypes".into());
    }
    if !accepts(&Interchange {
        metadata: input.metadata.clone(),
        ..merged
    }) {
        return Some("metadata".into());
    }
    None
}

pub(super) fn request(json: &Json) -> Option<String> {
    if let Ok(draft) = super::validate::interchange(json) {
        if !(1..=4).contains(&draft.version) {
            return Some("version".into());
        }
        return record(&draft);
    }
    json.object().ok()?;
    let string = |key| json.get(key).and_then(|v| v.str().ok());
    let name = if string("category")
        .and_then(|v| parse_category(v).ok())
        .is_none()
    {
        "category"
    } else if !json
        .get("version")
        .and_then(|v| v.int().ok())
        .is_some_and(|v| (1..=4).contains(&v))
    {
        "version"
    } else if string("label").is_none() {
        "label"
    } else if let Some(fields) = json.get("fields").and_then(|v| v.object().ok()) {
        if let Some((k, _)) = fields
            .iter()
            .filter(|(_, v)| v.str().is_err())
            .min_by(|a, b| a.0.cmp(&b.0))
        {
            public_name(k)
        } else if json.present("tags").is_some_and(|v| {
            v.array()
                .map_or(true, |a| a.iter().any(|s| s.str().is_err()))
        }) {
            "tags"
        } else if json.present("fieldTypes").is_some_and(|v| {
            v.object().map_or(true, |rows| {
                rows.iter()
                    .any(|(_, s)| s.str().and_then(parse_field_type).is_err())
            })
        }) {
            "fieldTypes"
        } else if json
            .present("metadata")
            .is_some_and(|v| v.object().is_err())
        {
            "metadata"
        } else if json
            .present("storagePolicy")
            .is_some_and(|v| !matches!(v.str(), Ok("iCloud" | "localOnly")))
        {
            "storagePolicy"
        } else {
            return None;
        }
    } else {
        "fields"
    };
    Some(name.into())
}
