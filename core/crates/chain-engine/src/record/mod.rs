//! Versioned Chain record model and validation, matching the Swift `SecretItem`,
//! `CredentialRecord` and record-rule implementations byte for byte.
//!
//! Pure functions only: no storage, authentication, clock or randomness. Hosts
//! pass identifiers and times explicitly and keep native custody. Golden
//! outcomes shared with the Swift implementation live in
//! `Tests/Fixtures/parity/`.
pub mod autofill;
pub mod csv;
pub mod date;
pub mod diagnosis;
pub mod edit;
pub mod ffi;
pub mod health;
pub mod json;
pub mod key_backup;
pub mod lifecycle;
pub mod mnemonic;
pub mod passkey;
pub mod presentation;
mod recovery;
pub mod search;
mod tables;
pub mod text;
pub mod url;
pub mod validate;

use crate::policy::{default_field_type, effective_field_type, Category, FieldType};
use json::{encode_array, encode_object, encode_string, Json};
use sha2::{Digest, Sha256};
pub use validate::{totp_from_uri, validate_website, OtpProfile};

/// Swift `ChainError` raw values surfaced by record operations.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Code {
    InvalidInput,
    Unsupported,
    Conflict,
    NotFound,
    Expired,
    Denied,
    RateLimited,
    LocalCustodyUnsupported,
}
impl Code {
    pub fn as_str(self) -> &'static str {
        match self {
            Code::InvalidInput => "invalidInput",
            Code::Unsupported => "unsupported",
            Code::Conflict => "conflict",
            Code::NotFound => "notFound",
            Code::Expired => "expired",
            Code::Denied => "denied",
            Code::RateLimited => "rateLimited",
            Code::LocalCustodyUnsupported => "localCustodyUnsupported",
        }
    }
}
pub type Result<T> = std::result::Result<T, Code>;

pub const FOLDER_CATALOG_ID: &str = "00000000-0000-0000-0000-000000000003";
pub const TRASH_KEY: &str = "chain.trash";
pub const ARCHIVE_KEY: &str = "chain.archive";
pub const TRASH_RETENTION: f64 = 30.0 * 24.0 * 60.0 * 60.0;
/// Last second supported by the four-digit ISO 8601 receipt format.
pub const TRASH_NEVER: f64 = 253_402_300_799.0;

pub fn valid_retention(deleted: f64, expires: f64) -> bool {
    expires > deleted && (expires == TRASH_NEVER
        || [30, 60, 90, 365].iter().any(|days| expires - deleted == f64::from(*days) * 86400.0))
}

pub fn category_name(category: Category) -> &'static str {
    use Category::*;
    match category {
        Login => "login",
        Secret => "secret",
        ApiKey => "api-key",
        SecureNote => "secure-note",
        Card => "card",
        WalletRecovery => "wallet-recovery",
        Totp => "totp",
        EnvironmentKey => "environment-key",
        VaultPassword => "vault-password",
        Wifi => "wifi",
        RecoveryCode => "recovery-code",
        Deleted => "deleted",
        Archived => "archived",
        Passkey => "passkey",

        LoyaltyCard => "loyalty-card",
        DriversLicense => "drivers-license",
        IdentityDocument => "identity-document",
        Passport => "passport",
        BankAccount => "bank-account",
        ServerConnection => "server-connection",
        DatabaseConnection => "database-connection",
        SoftwareLicense => "software-license",
    }
}
pub fn parse_category(name: &str) -> Result<Category> {
    use Category::*;
    Ok(match name {
        "login" => Login,
        "secret" => Secret,
        "api-key" => ApiKey,
        "secure-note" => SecureNote,
        "card" => Card,
        "wallet-recovery" => WalletRecovery,
        "totp" => Totp,
        "environment-key" => EnvironmentKey,
        "vault-password" => VaultPassword,
        "wifi" => Wifi,
        "recovery-code" => RecoveryCode,
        "deleted" => Deleted,
        "archived" => Archived,
        "passkey" => Passkey,

        "loyalty-card" => LoyaltyCard,
        "drivers-license" => DriversLicense,
        "identity-document" => IdentityDocument,
        "passport" => Passport,
        "bank-account" => BankAccount,
        "server-connection" => ServerConnection,
        "database-connection" => DatabaseConnection,
        "software-license" => SoftwareLicense,
        _ => return Err(Code::InvalidInput),
    })
}
pub fn field_type_name(kind: FieldType) -> &'static str {
    match kind {
        FieldType::Plaintext => "plaintext",
        FieldType::Password => "password",
        FieldType::Mfa => "mfa",
        FieldType::Number => "number",
        FieldType::Attachment => "attachment",
    }
}
fn parse_field_type(name: &str) -> Result<FieldType> {
    Ok(match name {
        "plaintext" => FieldType::Plaintext,
        "password" => FieldType::Password,
        "mfa" => FieldType::Mfa,
        "number" => FieldType::Number,
        "attachment" => FieldType::Attachment,
        _ => return Err(Code::InvalidInput),
    })
}

/// Swift `UUID(uuidString:)`; returns the uppercase canonical form.
pub fn uuid(text: &str) -> Result<String> {
    let valid = text.len() == 36
        && text.bytes().enumerate().all(|(i, c)| {
            if [8, 13, 18, 23].contains(&i) {
                c == b'-'
            } else {
                c.is_ascii_hexdigit()
            }
        });
    if valid {
        Ok(text.to_ascii_uppercase())
    } else {
        Err(Code::InvalidInput)
    }
}

/// Swift `JSONValue`: bounded metadata, encrypted with the record.
#[derive(Clone, Debug)]
pub enum Value {
    Null,
    Bool(bool),
    Integer(i64),
    Number(f64),
    String(String),
    Array(Vec<Value>),
    Object(Map<Value>),
}
impl PartialEq for Value {
    fn eq(&self, other: &Self) -> bool {
        match (self, other) {
            (Value::Null, Value::Null) => true,
            (Value::Bool(a), Value::Bool(b)) => a == b,
            (Value::Integer(a), Value::Integer(b)) => a == b,
            (Value::Number(a), Value::Number(b)) => a == b,
            (Value::String(a), Value::String(b)) => text::same(a, b),
            (Value::Array(a), Value::Array(b)) => a == b,
            (Value::Object(a), Value::Object(b)) => a == b,
            _ => false,
        }
    }
}
impl Value {
    pub fn decode(json: &Json) -> Result<Value> {
        Ok(match json {
            Json::Null => Value::Null,
            Json::Bool(v) => Value::Bool(*v),
            Json::Number(lexeme) => match json::integral(lexeme) {
                Some(v) => Value::Integer(v),
                None => {
                    let v = json.double()?;
                    if !v.is_finite() {
                        return Err(Code::InvalidInput);
                    }
                    Value::Number(v)
                }
            },
            Json::String(v) => Value::String(v.clone()),
            Json::Unpaired => return Err(Code::InvalidInput),
            Json::Array(rows) => {
                Value::Array(rows.iter().map(Value::decode).collect::<Result<_>>()?)
            }
            Json::Object(rows) => Value::Object(Map::decode_with(rows, Value::decode)?),
        })
    }
    pub fn encode(&self) -> String {
        match self {
            Value::Null => "null".into(),
            Value::Bool(v) => v.to_string(),
            Value::Integer(v) => v.to_string(),
            Value::Number(v) => json::encode_double(*v),
            Value::String(v) => encode_string(v),
            Value::Array(rows) => encode_array(rows.iter().map(Value::encode)),
            Value::Object(map) => map.encode_with(Value::encode),
        }
    }
    pub fn as_str(&self) -> Option<&str> {
        match self {
            Value::String(v) => Some(v),
            _ => None,
        }
    }
    pub fn as_object(&self) -> Option<&Map<Value>> {
        match self {
            Value::Object(v) => Some(v),
            _ => None,
        }
    }
}

/// A Swift `[String: T]`: keys keep their bytes, compare canonically.
#[derive(Clone, Debug)]
pub struct Map<T>(pub Vec<(String, T)>);
impl<T> Default for Map<T> {
    fn default() -> Self {
        Map(Vec::new())
    }
}
impl<T: PartialEq> PartialEq for Map<T> {
    fn eq(&self, other: &Self) -> bool {
        self.0.len() == other.0.len() && self.0.iter().all(|(k, v)| other.get(k) == Some(v))
    }
}
impl<T> Map<T> {
    pub fn get(&self, key: &str) -> Option<&T> {
        self.0
            .iter()
            .find(|(k, _)| text::same(k, key))
            .map(|(_, v)| v)
    }
    pub fn contains(&self, key: &str) -> bool {
        self.get(key).is_some()
    }
    pub fn insert(&mut self, key: &str, value: T) {
        match self.0.iter_mut().find(|(k, _)| text::same(k, key)) {
            Some(row) => row.1 = value,
            None => self.0.push((key.to_owned(), value)),
        }
    }
    pub fn remove(&mut self, key: &str) -> Option<T> {
        let index = self.0.iter().position(|(k, _)| text::same(k, key))?;
        Some(self.0.remove(index).1)
    }
    pub fn keys(&self) -> impl Iterator<Item = &str> {
        self.0.iter().map(|(k, _)| k.as_str())
    }
    pub fn len(&self) -> usize {
        self.0.len()
    }
    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }
    fn decode_with(rows: &[(String, Json)], f: impl Fn(&Json) -> Result<T>) -> Result<Self> {
        Ok(Map(rows
            .iter()
            .map(|(k, v)| Ok((k.clone(), f(v)?)))
            .collect::<Result<_>>()?))
    }
    pub fn encode_with(&self, f: impl Fn(&T) -> String) -> String {
        encode_object(self.0.iter().map(|(k, v)| (k.clone(), f(v))).collect())
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum StoragePolicy {
    ICloud,
    LocalOnly,
}

#[derive(Clone, Debug, PartialEq)]
pub struct Summary {
    pub id: String,
    pub label: String,
    pub category: Category,
    pub created_at: f64,
    pub updated_at: f64,
    pub linked_login_id: Option<String>,
    pub revision: Option<String>,
    pub storage_policy: Option<StoragePolicy>,
}
impl Summary {
    pub fn decode(json: &Json) -> Result<Summary> {
        json.only_keys(&[
            "id",
            "label",
            "category",
            "createdAt",
            "updatedAt",
            "linkedLoginID",
            "revision",
            "storagePolicy",
        ])?;
        let field = |key| json.get(key).ok_or(Code::InvalidInput);
        let optional_uuid = |key| json.present(key).map(|v| uuid(v.str()?)).transpose();
        Ok(Summary {
            id: uuid(field("id")?.str()?)?,
            label: field("label")?.str()?.to_owned(),
            category: parse_category(field("category")?.str()?)?,
            created_at: date::parse(field("createdAt")?.str()?)?,
            updated_at: date::parse(field("updatedAt")?.str()?)?,
            linked_login_id: optional_uuid("linkedLoginID")?,
            revision: optional_uuid("revision")?,
            storage_policy: json
                .present("storagePolicy")
                .map(|v| match v.str()? {
                    "iCloud" => Ok(StoragePolicy::ICloud),
                    "localOnly" => Ok(StoragePolicy::LocalOnly),
                    _ => Err(Code::InvalidInput),
                })
                .transpose()?,
        })
    }
    pub fn encode(&self) -> String {
        let mut members = vec![
            ("id".into(), encode_string(&self.id)),
            ("label".into(), encode_string(&self.label)),
            (
                "category".into(),
                encode_string(category_name(self.category)),
            ),
            (
                "createdAt".into(),
                encode_string(&date::encode(self.created_at)),
            ),
            (
                "updatedAt".into(),
                encode_string(&date::encode(self.updated_at)),
            ),
        ];
        if let Some(id) = &self.linked_login_id {
            members.push(("linkedLoginID".into(), encode_string(id)));
        }
        if let Some(id) = &self.revision {
            members.push(("revision".into(), encode_string(id)));
        }
        if let Some(policy) = self.storage_policy {
            let name = if policy == StoragePolicy::LocalOnly {
                "localOnly"
            } else {
                "iCloud"
            };
            members.push(("storagePolicy".into(), encode_string(name)));
        }
        encode_object(members)
    }
    /// `RecordRevision.token`: never hashes secret values.
    pub fn revision_token(&self) -> String {
        match &self.revision {
            Some(id) => id.to_ascii_lowercase(),
            None => {
                let digest = Sha256::digest(self.encode().as_bytes());
                let hex = digest.iter().fold(String::new(), |mut out, b| {
                    out.push_str(&format!("{b:02x}"));
                    out
                });
                format!("legacy-{hex}")
            }
        }
    }
}

/// Swift `SecretItem`, the stored record.
#[derive(Clone, Debug, PartialEq)]
pub struct Item {
    pub schema_version: i64,
    pub summary: Summary,
    pub fields: Map<String>,
    pub tags: Vec<String>,
    pub field_types: Map<FieldType>,
    pub metadata: Map<Value>,
}

/// Inputs for `SecretItem.init`. `revision` is supplied by the host (Swift draws
/// a fresh UUID); Rust never generates identifiers or reads the clock.
pub struct NewItem<'a> {
    pub id: &'a str,
    pub revision: &'a str,
    pub label: &'a str,
    pub category: Category,
    pub fields: Map<String>,
    pub tags: Vec<String>,
    pub now: f64,
    pub field_types: Map<FieldType>,
    pub metadata: Map<Value>,
    pub storage_policy: StoragePolicy,
}

impl Item {
    /// `SecretItem.init(id:label:category:fields:tags:now:fieldTypes:metadata:storagePolicy:)`.
    pub fn new(new: NewItem) -> Result<Item> {
        let control_free = |k: &str| !text::has_control(k);
        if new.label.is_empty()
            || new.label.len() > 256
            || new.fields.is_empty()
            || new.fields.len() > 32
            || new.tags.len() > 32
            || new.tags.iter().any(|t| t.len() > 128)
            || !new.fields.0.iter().all(|(k, v)| {
                let limit = if new.field_types.get(k) == Some(&FieldType::Attachment) {
                    validate::ATTACHMENT_FIELD_BYTES
                } else {
                    16_384
                };
                !k.is_empty() && k.len() <= 64 && control_free(k) && v.len() <= limit
            })
        {
            return Err(Code::InvalidInput);
        }
        let local = new.storage_policy == StoragePolicy::LocalOnly;
        let item = Item {
            schema_version: if local {
                4
            } else if !new.metadata.is_empty() {
                3
            } else if new.field_types.is_empty() {
                1
            } else {
                2
            },
            summary: Summary {
                id: uuid(new.id)?,
                label: new.label.to_owned(),
                category: new.category,
                created_at: new.now,
                updated_at: new.now,
                linked_login_id: None,
                revision: Some(uuid(new.revision)?),
                storage_policy: local.then_some(StoragePolicy::LocalOnly),
            },
            fields: new.fields,
            tags: new.tags,
            field_types: new.field_types,
            metadata: new.metadata,
        };
        validate::metadata(&item.metadata)?;
        validate::field_types(&item)?;
        Ok(item)
    }

    pub fn storage_policy(&self) -> StoragePolicy {
        self.summary.storage_policy.unwrap_or(StoragePolicy::ICloud)
    }
    pub fn field(&self, key: &str) -> Option<&str> {
        self.fields.get(key).map(String::as_str)
    }
    /// Effective (display/disclosure) type for a field name.
    pub fn field_type(&self, key: &str) -> FieldType {
        effective_field_type(
            self.summary.category,
            key,
            self.field_types.get(key).copied(),
        )
    }
    pub fn default_field_type(&self, key: &str) -> FieldType {
        default_field_type(self.summary.category, key)
    }

    /// `Codec.decode(SecretItem.self, bytes)`, including its error precedence.
    pub fn decode(bytes: &[u8]) -> Result<Item> {
        Self::from_json(&json::parse(bytes)?)
    }
    pub fn from_json(json: &Json) -> Result<Item> {
        json.only_keys(&[
            "schemaVersion",
            "summary",
            "fields",
            "tags",
            "fieldTypes",
            "metadata",
        ])?;
        let version = json
            .present("schemaVersion")
            .map(Json::int)
            .transpose()?
            .unwrap_or(1);
        if !(1..=4).contains(&version) {
            return Err(Code::Unsupported);
        }
        let types = match json.present("fieldTypes") {
            Some(v) => Map::decode_with(v.object()?, |t| parse_field_type(t.str()?))?,
            None => Map::default(),
        };
        let metadata = match json.present("metadata") {
            Some(v) => Map::decode_with(v.object()?, Value::decode)?,
            None => Map::default(),
        };
        let summary = Summary::decode(json.get("summary").ok_or(Code::InvalidInput)?)?;
        let local = summary.storage_policy == Some(StoragePolicy::LocalOnly);
        if (version == 4) != local {
            return Err(Code::InvalidInput);
        }
        let combination = version == 4
            || (version == 3 && !metadata.is_empty())
            || (version == 2 && !types.is_empty() && metadata.is_empty())
            || (version == 1 && types.is_empty() && metadata.is_empty());
        if !combination {
            return Err(Code::InvalidInput);
        }
        let fields = Map::decode_with(
            json.get("fields").ok_or(Code::InvalidInput)?.object()?,
            |v| Ok(v.str()?.to_owned()),
        )?;
        let tags = json
            .get("tags")
            .ok_or(Code::InvalidInput)?
            .array()?
            .iter()
            .map(|t| Ok(t.str()?.to_owned()))
            .collect::<Result<Vec<_>>>()?;
        let mut item = Item::new(NewItem {
            id: &summary.id,
            revision: "00000000-0000-0000-0000-000000000000",
            label: &summary.label,
            category: summary.category,
            fields,
            tags,
            now: summary.created_at,
            field_types: types,
            metadata,
            storage_policy: if local {
                StoragePolicy::LocalOnly
            } else {
                StoragePolicy::ICloud
            },
        })?;
        if summary.updated_at < summary.created_at
            || (summary.linked_login_id.is_some()
                && !matches!(summary.category, Category::Totp | Category::Archived))
        {
            return Err(Code::InvalidInput);
        }
        item.summary = summary;
        if item.summary.category == Category::Archived {
            lifecycle::archive_marker(&item)?;
        }
        Ok(item)
    }

    /// Structural parse of an in-memory host value without the stored-schema
    /// checks. Swift's favorite, folder, trash and search helpers act on values
    /// that are not revalidated (for example a mutated test fixture); every
    /// mutation path still validates through `validate`/`validate_mutation`.
    pub fn decode_value(bytes: &[u8]) -> Result<Item> {
        Self::from_value(&json::parse(bytes)?)
    }
    fn from_value(json: &Json) -> Result<Item> {
        json.only_keys(&[
            "schemaVersion",
            "summary",
            "fields",
            "tags",
            "fieldTypes",
            "metadata",
        ])?;
        Ok(Item {
            schema_version: json
                .present("schemaVersion")
                .map(Json::int)
                .transpose()?
                .unwrap_or(1),
            summary: Summary::decode(json.get("summary").ok_or(Code::InvalidInput)?)?,
            fields: Map::decode_with(
                json.get("fields").ok_or(Code::InvalidInput)?.object()?,
                |v| Ok(v.str()?.to_owned()),
            )?,
            tags: json
                .get("tags")
                .ok_or(Code::InvalidInput)?
                .array()?
                .iter()
                .map(|t| Ok(t.str()?.to_owned()))
                .collect::<Result<_>>()?,
            field_types: match json.present("fieldTypes") {
                Some(v) => Map::decode_with(v.object()?, |t| parse_field_type(t.str()?))?,
                None => Map::default(),
            },
            metadata: match json.present("metadata") {
                Some(v) => Map::decode_with(v.object()?, Value::decode)?,
                None => Map::default(),
            },
        })
    }

    /// `Codec.encode(item)`: canonical stored bytes.
    pub fn encode(&self) -> String {
        let mut members = vec![
            ("schemaVersion".into(), self.schema_version.to_string()),
            ("summary".into(), self.summary.encode()),
            (
                "fields".into(),
                self.fields.encode_with(|v| encode_string(v)),
            ),
            (
                "tags".into(),
                encode_array(self.tags.iter().map(|t| encode_string(t))),
            ),
        ];
        if !self.field_types.is_empty() {
            members.push((
                "fieldTypes".into(),
                self.field_types
                    .encode_with(|t| encode_string(field_type_name(*t))),
            ));
        }
        if !self.metadata.is_empty() {
            members.push(("metadata".into(), self.metadata.encode_with(Value::encode)));
        }
        encode_object(members)
    }

    /// `CredentialRecord.validate`: the current schema for supported categories.
    pub fn validate(&self) -> Result<()> {
        validate::record(self)
    }
    /// `CredentialRecord.validateMutation`: rules for owner writes.
    pub fn validate_mutation(&self) -> Result<()> {
        validate::mutation(self)
    }
    /// `FolderCatalog.validateRestoredRecord`: rules for recovery-bundle restores.
    pub fn validate_restored(&self) -> Result<()> {
        if self.summary.id == FOLDER_CATALOG_ID {
            folders(self).map(|_| ())
        } else if self.summary.category == Category::Deleted {
            restored(self, "00000000-0000-0000-0000-000000000000").map(|_| ())
        } else if self.summary.category == Category::Archived {
            lifecycle::unarchived(self, "00000000-0000-0000-0000-000000000000").map(|_| ())
        } else {
            require_user_record(self)
        }
    }
}

pub fn require_user_record(item: &Item) -> Result<()> {
    if item.summary.id == FOLDER_CATALOG_ID
        || item.metadata.contains("chain.system")
        || item.metadata.contains(TRASH_KEY)
        || item.metadata.contains(ARCHIVE_KEY)
        || matches!(item.summary.category, Category::Deleted | Category::Archived)
    {
        Err(Code::InvalidInput)
    } else {
        Ok(())
    }
}

/// `FavoriteMetadata.isFavorite`.
pub fn is_favorite(item: &Item) -> Result<bool> {
    let Some(app) = item.metadata.get("chain") else {
        return Ok(false);
    };
    let app = app.as_object().ok_or(Code::Conflict)?;
    match app.get("favorite") {
        None => Ok(false),
        Some(Value::Bool(v)) => Ok(*v),
        Some(_) => Err(Code::Conflict),
    }
}

#[derive(Clone, Debug, PartialEq)]
pub struct Folder {
    pub id: String,
    pub name: String,
    pub symbol: String,
    pub color: String,
}
impl Folder {
    pub fn valid_name(name: &str) -> bool {
        !text::blank(name) && name.len() <= 128 && !text::has_control(name)
    }
    pub fn validate(&self) -> Result<()> {
        if !Self::valid_name(&self.name) {
            return Err(Code::InvalidInput);
        }
        for (value, limit) in [(&self.symbol, 64), (&self.color, 32)] {
            if text::blank(value) || value.len() > limit || text::has_control(value) {
                return Err(Code::InvalidInput);
            }
        }
        Ok(())
    }
    pub fn encode(&self) -> String {
        encode_object(vec![
            ("id".into(), encode_string(&self.id)),
            ("name".into(), encode_string(&self.name)),
            ("symbol".into(), encode_string(&self.symbol)),
            ("color".into(), encode_string(&self.color)),
        ])
    }
}
pub fn validate_folders(folders: &[Folder]) -> Result<()> {
    let mut ids: Vec<&str> = folders.iter().map(|f| f.id.as_str()).collect();
    ids.sort_unstable();
    ids.dedup();
    if folders.len() > 64 || ids.len() != folders.len() {
        return Err(Code::InvalidInput);
    }
    folders.iter().try_for_each(Folder::validate)
}
/// `FolderCatalog.decode`: the reserved encrypted folder catalog record.
pub fn folders(item: &Item) -> Result<Vec<Folder>> {
    let marker = Map(vec![(
        "chain.system".to_owned(),
        Value::String("folders".into()),
    )]);
    if item.summary.id != FOLDER_CATALOG_ID
        || item.summary.category != Category::SecureNote
        || item.metadata != marker
        || item.fields.len() != 1
        || !item.field_types.is_empty()
        || !item.tags.is_empty()
        || item.summary.linked_login_id.is_some()
    {
        return Err(Code::Conflict);
    }
    let body = item.field("value").ok_or(Code::Conflict)?;
    let payload = json::parse(body.as_bytes())?;
    payload.object()?;
    let version = payload.get("version").ok_or(Code::InvalidInput)?.int()?;
    let rows = payload.get("folders").ok_or(Code::InvalidInput)?.array()?;
    let folders = rows
        .iter()
        .map(|row| {
            row.object()?;
            let text =
                |key| Ok::<_, Code>(row.get(key).ok_or(Code::InvalidInput)?.str()?.to_owned());
            Ok(Folder {
                id: uuid(&text("id")?)?,
                name: text("name")?,
                symbol: text("symbol")?,
                color: text("color")?,
            })
        })
        .collect::<Result<Vec<_>>>()?;
    if version != 1 {
        return Err(Code::Unsupported);
    }
    validate_folders(&folders)?;
    Ok(folders)
}

/// `TrashRecord.Marker`.
#[derive(Clone, Debug, PartialEq)]
pub struct TrashMarker {
    pub category: Category,
    pub deleted_at: f64,
    pub expires_at: f64,
}
pub fn trash_marker(item: &Item) -> Result<TrashMarker> {
    if item.summary.id == FOLDER_CATALOG_ID
        || item.summary.category != Category::Deleted
        || item.summary.linked_login_id.is_some()
        || item.metadata.contains("chain.system")
    {
        return Err(Code::InvalidInput);
    }
    let value = item.metadata.get(TRASH_KEY).ok_or(Code::InvalidInput)?;
    // Swift re-decodes the canonical JSON encoding of the stored value.
    let json = json::parse(value.encode().as_bytes())?;
    json.only_keys(&["version", "category", "deletedAt", "expiresAt"])?;
    let field = |key| json.get(key).ok_or(Code::InvalidInput);
    let version = field("version")?.int()?;
    let category = parse_category(field("category")?.str()?)?;
    let deleted_at = date::parse(field("deletedAt")?.str()?)?;
    let expires_at = date::parse(field("expiresAt")?.str()?)?;
    if !matches!(version, 1 | 2)
        || matches!(category, Category::Deleted | Category::Archived)
        || deleted_at < item.summary.created_at.floor()
        || !valid_retention(deleted_at, expires_at)
        || (version == 1) != (expires_at - deleted_at == TRASH_RETENTION)
    {
        return Err(Code::InvalidInput);
    }
    Ok(TrashMarker {
        category,
        deleted_at,
        expires_at,
    })
}
pub fn trash_marker_value(category: Category, at: f64) -> Value {
    marker_with_expiry(category, at, at + TRASH_RETENTION)
}
fn marker_with_expiry(category: Category, at: f64, expiry: f64) -> Value {
    Value::Object(Map(vec![
        ("version".into(), Value::Integer(if expiry - at == TRASH_RETENTION { 1 } else { 2 })),
        (
            "category".into(),
            Value::String(category_name(category).into()),
        ),
        ("deletedAt".into(), Value::String(date::encode(at))),
        (
            "expiresAt".into(),
            Value::String(date::encode(expiry)),
        ),
    ]))
}
/// `TrashRecord.restored`. Links and grants are deliberately not resurrected.
pub fn restored(item: &Item, revision: &str) -> Result<Item> {
    let marker = trash_marker(item)?;
    let mut metadata = item.metadata.clone();
    metadata.remove(TRASH_KEY);
    let mut restored = Item::new(NewItem {
        id: &item.summary.id,
        revision,
        label: &item.summary.label,
        category: marker.category,
        fields: item.fields.clone(),
        tags: item.tags.clone(),
        now: item.summary.created_at,
        field_types: item.field_types.clone(),
        metadata,
        storage_policy: item.storage_policy(),
    })?;
    restored.summary.updated_at = item.summary.updated_at;
    require_user_record(&restored)?;
    Ok(restored)
}
/// `DeletedRecord` receipt for one tombstone at `time`.
pub fn trash_receipt(item: &Item, time: f64) -> Result<String> {
    let marker = trash_marker(item)?;
    Ok(encode_object(vec![
        ("item".into(), item.summary.encode()),
        (
            "originalCategory".into(),
            encode_string(category_name(marker.category)),
        ),
        (
            "deletedAt".into(),
            encode_string(&date::encode(marker.deleted_at)),
        ),
        (
            "expiresAt".into(),
            encode_string(&date::encode(marker.expires_at)),
        ),
        (
            "canRestore".into(),
            (time >= marker.deleted_at && time < marker.expires_at).to_string(),
        ),
        (
            "revision".into(),
            encode_string(&item.summary.revision_token()),
        ),
    ]))
}

/// Swift `CredentialRecord`: versioned interchange for human-managed records.
#[derive(Clone, Debug, PartialEq)]
pub struct Interchange {
    pub version: i64,
    pub label: String,
    pub category: Category,
    pub fields: Map<String>,
    pub tags: Vec<String>,
    pub field_types: Map<FieldType>,
    pub metadata: Map<Value>,
    pub storage_policy: StoragePolicy,
}
impl Interchange {
    pub fn normalized(&self) -> Result<Self> {
        Self::new(
            &self.label,
            self.category,
            self.fields.clone(),
            self.tags.clone(),
            self.field_types.clone(),
            self.metadata.clone(),
            self.storage_policy,
        )
    }
    /// Current password fields, types and tags eligible for a human-reviewed
    /// copy. Device custody and source-vault organizational metadata do not travel.
    pub fn portable_password(item: &Item) -> Result<Self> {
        require_user_record(item)?;
        if item.summary.category != Category::Login
            || item.storage_policy() == StoragePolicy::LocalOnly
        {
            return Err(Code::Denied);
        }
        item.validate_mutation()?;
        Self::new(
            &item.summary.label,
            Category::Login,
            item.fields.clone(),
            item.tags.clone(),
            item.field_types.clone(),
            Map::default(),
            StoragePolicy::ICloud,
        )
    }
    /// `Codec.decode(CredentialRecord.self, bytes)` without the item check.
    pub fn decode(bytes: &[u8]) -> Result<Interchange> {
        validate::interchange(&json::parse(bytes)?)
    }
    /// Memberwise `CredentialRecord.init`, including protective wallet/passkey types.
    pub fn new(
        label: &str,
        category: Category,
        fields: Map<String>,
        tags: Vec<String>,
        mut field_types: Map<FieldType>,
        metadata: Map<Value>,
        storage_policy: StoragePolicy,
    ) -> Result<Interchange> {
        let protect = |types: &mut Map<FieldType>, key: &str| match types.get(key) {
            None | Some(FieldType::Password) => {
                types.insert(key, FieldType::Password);
                Ok(())
            }
            Some(_) => Err(Code::InvalidInput),
        };
        if category == Category::WalletRecovery {
            if fields.contains("phraseFormat") && !field_types.contains("phraseFormat") {
                field_types.insert("phraseFormat", FieldType::Plaintext);
            }
            for key in validate::WALLET_PROTECTED {
                if fields.contains(key) {
                    protect(&mut field_types, key)?;
                }
            }
        }
        if category == Category::Passkey {
            protect(&mut field_types, "privateKey")?;
        }
        let version = if storage_policy == StoragePolicy::LocalOnly {
            4
        } else if !metadata.is_empty() {
            3
        } else if field_types.is_empty() {
            1
        } else {
            2
        };
        Ok(Interchange {
            version,
            label: label.into(),
            category,
            fields,
            tags,
            field_types,
            metadata,
            storage_policy,
        })
    }
    /// `CredentialRecord.item(id:now:)`; the host supplies identity, revision and time.
    pub fn item(&self, id: &str, revision: &str, now: f64) -> Result<Item> {
        let v = self.version;
        if !(1..=4).contains(&v)
            || (v < 2 && !self.field_types.is_empty())
            || (v < 3 && !self.metadata.is_empty())
            || ((v == 4) != (self.storage_policy == StoragePolicy::LocalOnly))
        {
            return Err(Code::Unsupported);
        }
        let item = Item::new(NewItem {
            id,
            revision,
            label: &self.label,
            category: self.category,
            fields: self.fields.clone(),
            tags: self.tags.clone(),
            now,
            field_types: self.field_types.clone(),
            metadata: self.metadata.clone(),
            storage_policy: self.storage_policy,
        })?;
        item.validate()?;
        Ok(item)
    }
}

/// The validated tombstone marker as canonical JSON.
pub fn trash_marker_value_of(item: &Item) -> Result<String> {
    let marker = trash_marker(item)?;
    Ok(marker_with_expiry(marker.category, marker.deleted_at, marker.expires_at).encode())
}

impl Interchange {
    /// Canonical `CredentialRecord` JSON (all keys present, as Swift encodes it).
    pub fn encode(&self) -> String {
        encode_object(vec![
            ("version".into(), self.version.to_string()),
            ("label".into(), encode_string(&self.label)),
            (
                "category".into(),
                encode_string(category_name(self.category)),
            ),
            (
                "fields".into(),
                self.fields.encode_with(|v| encode_string(v)),
            ),
            (
                "tags".into(),
                encode_array(self.tags.iter().map(|t| encode_string(t))),
            ),
            (
                "fieldTypes".into(),
                self.field_types
                    .encode_with(|t| encode_string(field_type_name(*t))),
            ),
            ("metadata".into(), self.metadata.encode_with(Value::encode)),
            (
                "storagePolicy".into(),
                encode_string(if self.storage_policy == StoragePolicy::LocalOnly {
                    "localOnly"
                } else {
                    "iCloud"
                }),
            ),
        ])
    }
}
