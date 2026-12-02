//! Public AutoFill suggestions and matching of owner-selected login metadata.
use super::{
    json::{self, Json},
    text, url, validate, Code, Item, Result,
};
use crate::policy::{Category, FieldType};
use std::collections::BTreeMap;

pub fn host(identifier: &str) -> Option<String> {
    let identifier = identifier.trim_matches(text::is_space);
    if identifier.is_empty() || identifier.len() > 2048 || text::has_control(identifier) {
        return None;
    }
    let absolute;
    let url = if identifier.contains("://") {
        identifier
    } else {
        absolute = format!("https://{identifier}");
        &absolute
    };
    let parts = url::parse(url)?;
    if parts.user.is_some() || parts.password.is_some() {
        return None;
    }
    let host = text::canonical(&parts.host?.to_lowercase());
    let host = host.strip_prefix("www.").unwrap_or(&host);
    (!host.is_empty()).then(|| host.to_owned())
}

pub fn identity(item: &Item) -> Result<String> {
    if item.summary.category != Category::Password {
        return Err(Code::InvalidInput);
    }
    let username = item.field("username").unwrap_or("");
    let website = item.field("url");
    validate::login_fields(
        username,
        item.field("password").ok_or(Code::InvalidInput)?,
        website,
    )?;
    let public_user = if item.field_type("username") == FieldType::Plaintext {
        username
    } else {
        ""
    };
    let origin = website
        .filter(|_| item.field_type("url") == FieldType::Plaintext)
        .and_then(|url| {
            let (scheme, rest) = url.split_once("://")?;
            let authority = rest.split(['/', '?', '#']).next()?;
            Some(format!("{scheme}://{authority}"))
        });
    Ok(json::encode_object(vec![
        ("id".into(), json::encode_string(&item.summary.id)),
        ("label".into(), json::encode_string(&item.summary.label)),
        ("username".into(), json::encode_string(public_user)),
        (
            "website".into(),
            origin.as_deref().map_or("null".into(), json::encode_string),
        ),
    ]))
}

fn subdomain(child: &str, parent: &str) -> bool {
    child
        .strip_suffix(parent)
        .is_some_and(|prefix| prefix.ends_with('.'))
}

pub fn selection(input: &Json) -> Result<String> {
    let get = |key| input.get(key).ok_or(Code::InvalidInput);
    let sites = get("services")?.array()?;
    let rows = get("candidates")?.array()?;
    if sites.len() > 1024 || rows.len() > 10_000 {
        return Err(Code::InvalidInput);
    }
    let sites = sites.iter().map(Json::str).collect::<Result<Vec<_>>>()?;
    let sites: Vec<_> = sites.into_iter().filter_map(host).collect();
    let user = input
        .present("username")
        .map(Json::str)
        .transpose()?
        .map(|u| text::canonical(&u.trim_matches([' ', '\t']).to_lowercase()));
    let mut found = BTreeMap::new();
    for (index, row) in rows.iter().enumerate() {
        let field = |name| row.get(name).ok_or(Code::InvalidInput);
        let id = field("id")?.str()?;
        let Some(saved) = host(field("website")?.str()?) else {
            continue;
        };
        let timestamp = match field("updated")? {
            Json::Number(n) => n
                .parse::<f64>()
                .ok()
                .filter(|t| t.is_finite())
                .ok_or(Code::InvalidInput)?,
            _ => return Err(Code::InvalidInput),
        };
        if let Some(user) = &user {
            if !text::same(&field("username")?.str()?.to_lowercase(), user) {
                continue;
            }
        }
        let score = if sites.contains(&saved) {
            2
        } else if user.is_none()
            && sites
                .iter()
                .any(|s| subdomain(s, &saved) || subdomain(&saved, s))
        {
            1
        } else {
            continue;
        };
        let entry = found.entry(id).or_insert((score, timestamp, index));
        if score > entry.0 || (user.is_some() && timestamp > entry.1) {
            *entry = (score, timestamp, index);
        }
    }
    let mut matches: Vec<_> = found.into_values().collect();
    matches.sort_by(|a, b| {
        b.0.cmp(&a.0)
            .then_with(|| b.1.total_cmp(&a.1))
            .then(a.2.cmp(&b.2))
    });
    if user.is_some() {
        matches.truncate(1);
    }
    Ok(json::encode_array(
        matches
            .into_iter()
            .map(|(score, _, index)| format!("[{index},{score}]")),
    ))
}
