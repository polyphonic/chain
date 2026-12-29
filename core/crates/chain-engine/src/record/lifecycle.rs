//! Owner-only record changes. The adapter checks custody and conditionally
//! persists the result before it returns a receipt or a consumed code.
use super::{json::Json, *};
use crate::policy::Category;

pub enum Action {
    Favorite(bool),
    Archive,
    Unarchive,
    Trash,
    TrashFor(u16),
    Restore,
    ConsumeRecoveryCode,
    LinkOtp(Option<String>),
}

/// The inactive summary keeps the OTP parent so a list can group archived
/// codes without retrieving the secret payload. Only the marker gives its type.
pub fn archive_marker(item: &Item) -> Result<(Category, Option<String>)> {
    if item.summary.category != Category::Archived
        || item.summary.id == FOLDER_CATALOG_ID
        || item.metadata.contains("chain.system")
        || item.metadata.contains(TRASH_KEY)
    {
        return Err(Code::InvalidInput);
    }
    let value = item.metadata.get(ARCHIVE_KEY).ok_or(Code::InvalidInput)?;
    let marker = json::parse(value.encode().as_bytes())?;
    marker.only_keys(&["version", "category"])?;
    let get = |key| marker.get(key).ok_or(Code::InvalidInput);
    let category = parse_category(get("category")?.str()?)?;
    let login = item.summary.linked_login_id.as_deref().map(uuid).transpose()?;
    if get("version")?.int()? != 1
        || matches!(category, Category::Deleted | Category::Archived)
        || login.as_ref().is_some_and(|id| {
            category != Category::Totp || id == &item.summary.id || id == FOLDER_CATALOG_ID
        })
    {
        return Err(Code::InvalidInput);
    }
    Ok((category, login))
}

pub(super) fn unarchived(item: &Item, revision: &str) -> Result<Item> {
    let (category, login) = archive_marker(item)?;
    let mut next = item.clone();
    next.metadata.remove(ARCHIVE_KEY);
    next.summary.category = category;
    next.summary.linked_login_id = login;
    next.summary.revision = Some(uuid(revision)?);
    if next.schema_version == 3 && next.metadata.is_empty() {
        next.schema_version = 2;
    }
    require_user_record(&next)?;
    validate::field_types(&next)?;
    Ok(next)
}

pub fn prepare(
    previous: &Item,
    expected: &str,
    revision: &str,
    now: f64,
    action: Action,
) -> Result<Item> {
    if previous.summary.revision_token() != expected {
        return Err(Code::Conflict);
    }
    let revision = uuid(revision)?;
    if !now.is_finite() || revision.eq_ignore_ascii_case(expected) {
        return Err(Code::InvalidInput);
    }
    let updated = previous.summary.updated_at.max(now);
    if let Action::Unarchive = action {
        let mut next = unarchived(previous, &revision)?;
        next.summary.updated_at = updated;
        return Ok(next);
    }
    if let Action::Restore = action {
        let marker = trash_marker(previous)?;
        if !(marker.deleted_at..marker.expires_at).contains(&now) {
            return Err(Code::Expired);
        }
        let mut next = restored(previous, &revision)?;
        next.summary.updated_at = updated;
        return Ok(next);
    }

    require_user_record(previous)?;
    let mut next = previous.clone();
    next.summary.revision = Some(revision.clone());
    next.summary.updated_at = updated;
    match action {
        Action::Favorite(value) => {
            if is_favorite(previous)? == value {
                return Ok(previous.clone());
            }
            let mut app = previous
                .metadata
                .get("chain")
                .and_then(Value::as_object)
                .cloned()
                .unwrap_or_default();
            app.insert("favorite", Value::Bool(value));
            next.metadata.insert("chain", Value::Object(app));
            next.schema_version = next.schema_version.max(3);
            validate::metadata(&next.metadata)?;
        }
        Action::Archive => {
            let marker = Map(vec![
                ("version".into(), Value::Integer(1)),
                ("category".into(), Value::String(category_name(previous.summary.category).into())),
            ]);
            next.metadata.insert(ARCHIVE_KEY, Value::Object(marker));
            next.schema_version = next.schema_version.max(3);
            next.summary.category = Category::Archived;
            for key in previous.fields.keys() {
                next.field_types.insert(key, previous.field_type(key));
            }
            validate::metadata(&next.metadata)?;
            validate::field_types(&next)?;
            unarchived(&next, &revision)?;
        }
        Action::Trash | Action::TrashFor(_) => {
            let deleted = updated.floor();
            let expiry = match action {
                Action::Trash => deleted + TRASH_RETENTION,
                Action::TrashFor(0) => TRASH_NEVER,
                Action::TrashFor(days @ (60 | 90 | 365)) => deleted + f64::from(days) * 86400.0,
                _ => return Err(Code::InvalidInput),
            };
            next.metadata.insert(TRASH_KEY, marker_with_expiry(previous.summary.category, deleted, expiry));
            next.schema_version = next.schema_version.max(3);
            next.summary.linked_login_id = None;
            next.summary.category = Category::Deleted;
            for key in previous.fields.keys() {
                next.field_types.insert(key, previous.field_type(key));
            }
            validate::metadata(&next.metadata)?;
            validate::field_types(&next)?;
            restored(&next, &revision)?;
        }
        Action::ConsumeRecoveryCode => {
            if previous.summary.category != Category::RecoveryCode {
                return Err(Code::InvalidInput);
            }
            validate::recovery_code(previous)?;
            if previous.field("state") == Some("used") {
                return Err(Code::Conflict);
            }
            next.fields.insert("state", "used".to_owned());
            next.validate_mutation()?;
        }
        Action::LinkOtp(login) => {
            if previous.summary.category != Category::Totp {
                return Err(Code::InvalidInput);
            }
            let login = login.as_deref().map(uuid).transpose()?;
            if login.as_deref() == Some(FOLDER_CATALOG_ID)
                || login.as_ref() == Some(&previous.summary.id)
            {
                return Err(Code::InvalidInput);
            }
            next.summary.linked_login_id = login;
        }
        Action::Restore | Action::Unarchive => unreachable!(),
    }
    Ok(next)
}

pub(crate) fn run(request: &Json) -> Result<String> {
    let get = |key| request.get(key).ok_or(Code::InvalidInput);
    let action = get("action")?.str()?;
    if matches!(action, "inspectTrash" | "restoreProjection") {
        request.only_keys(&[
            "previous",
            "action",
            if action == "inspectTrash" {
                "now"
            } else {
                "revision"
            },
        ])?;
        let item = Item::from_value(get("previous")?)?;
        return if action == "inspectTrash" {
            trash_receipt(&item, get("now")?.double()?)
        } else {
            Ok(restored(&item, get("revision")?.str()?)?.encode())
        };
    }
    let arguments = ["previous", "action", "expected", "revision", "now"];
    let change = match action {
        "favorite" => {
            request.only_keys(&[&arguments[..], &["favorite"]].concat())?;
            let Json::Bool(value) = get("favorite")? else {
                return Err(Code::InvalidInput);
            };
            Action::Favorite(*value)
        }
        "linkOtp" => {
            request.only_keys(&[&arguments[..], &["login"]].concat())?;
            Action::LinkOtp(
                request
                    .present("login")
                    .map(|v| Ok(v.str()?.to_owned()))
                    .transpose()?,
            )
        }
        _ => {
            request.only_keys(&arguments)?;
            match action {
                "trash" => Action::Trash,
                "trash60" => Action::TrashFor(60),
                "trash90" => Action::TrashFor(90),
                "trash365" => Action::TrashFor(365),
                "trashNever" => Action::TrashFor(0),
                "archive" => Action::Archive,
                "unarchive" => Action::Unarchive,
                "restore" => Action::Restore,
                "consume" => Action::ConsumeRecoveryCode,
                _ => return Err(Code::InvalidInput),
            }
        }
    };
    Ok(prepare(
        &Item::from_json(get("previous")?)?,
        get("expected")?.str()?,
        get("revision")?.str()?,
        get("now")?.double()?,
        change,
    )?
    .encode())
}
