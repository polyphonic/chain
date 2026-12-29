//! Read projections for the existing owner protocol. No writes or schema migration.
use crate::policy::{default_field_type, effective_field_type, Category, FieldType};
use serde::{
    de::{self, DeserializeSeed, MapAccess, SeqAccess, Visitor},
    Deserialize, Serialize,
};
use serde_json::{Map, Number, Value};
use std::{
    collections::{BTreeMap, HashSet},
    fmt,
};
use time::{format_description::well_known::Rfc3339, OffsetDateTime};
use unicode_normalization::UnicodeNormalization;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Invalid {
    Malformed,
    Stale,
}

// Reject duplicate keys, including canonically equivalent Swift keys, before any
// result/error or record interpretation. Never include input in the error.
struct JsonSeed(usize);
impl<'de> DeserializeSeed<'de> for JsonSeed {
    type Value = Value;
    fn deserialize<D: de::Deserializer<'de>>(self, decoder: D) -> Result<Value, D::Error> {
        if self.0 > 64 {
            return Err(de::Error::custom("JSON depth limit"));
        }
        decoder.deserialize_any(self)
    }
}
impl<'de> Visitor<'de> for JsonSeed {
    type Value = Value;
    fn expecting(&self, f: &mut fmt::Formatter) -> fmt::Result {
        f.write_str("bounded JSON")
    }
    fn visit_bool<E: de::Error>(self, v: bool) -> Result<Value, E> {
        Ok(Value::Bool(v))
    }
    fn visit_i64<E: de::Error>(self, v: i64) -> Result<Value, E> {
        Ok(v.into())
    }
    fn visit_u64<E: de::Error>(self, v: u64) -> Result<Value, E> {
        Ok(v.into())
    }
    fn visit_f64<E: de::Error>(self, v: f64) -> Result<Value, E> {
        Number::from_f64(v)
            .map(Value::Number)
            .ok_or_else(|| E::custom("nonfinite number"))
    }
    fn visit_str<E: de::Error>(self, v: &str) -> Result<Value, E> {
        Ok(Value::String(v.into()))
    }
    fn visit_string<E: de::Error>(self, v: String) -> Result<Value, E> {
        Ok(Value::String(v))
    }
    fn visit_unit<E: de::Error>(self) -> Result<Value, E> {
        Ok(Value::Null)
    }
    fn visit_seq<A: SeqAccess<'de>>(self, mut seq: A) -> Result<Value, A::Error> {
        let mut values = Vec::new();
        while let Some(v) = seq.next_element_seed(JsonSeed(self.0 + 1))? {
            if values.len() >= 100_000 {
                return Err(de::Error::custom("array limit"));
            }
            values.push(v);
        }
        Ok(Value::Array(values))
    }
    fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<Value, A::Error> {
        let mut values = Map::new();
        let mut keys = HashSet::new();
        while let Some(key) = map.next_key::<String>()? {
            if values.len() >= 100_000 || !keys.insert(key.nfc().collect::<String>()) {
                return Err(de::Error::custom("duplicate or excessive keys"));
            }
            values.insert(key, map.next_value_seed(JsonSeed(self.0 + 1))?);
        }
        Ok(Value::Object(values))
    }
}
pub fn json(bytes: &[u8], maximum: usize) -> Result<Value, Invalid> {
    if bytes.len() > maximum || bytes.contains(&0) {
        return Err(Invalid::Malformed);
    }
    let mut decoder = serde_json::Deserializer::from_slice(bytes);
    let value = JsonSeed(0)
        .deserialize(&mut decoder)
        .map_err(|_| Invalid::Malformed)?;
    decoder.end().map_err(|_| Invalid::Malformed)?;
    Ok(value)
}
pub fn valid_uuid(value: &str) -> bool {
    value.len() == 36
        && value.bytes().enumerate().all(|(i, c)| {
            if [8, 13, 18, 23].contains(&i) {
                c == b'-'
            } else {
                c.is_ascii_hexdigit()
            }
        })
}
pub fn timestamp(value: &str) -> Result<f64, Invalid> {
    let time = OffsetDateTime::parse(value, &Rfc3339).map_err(|_| Invalid::Malformed)?;
    Ok(time.unix_timestamp_nanos() as f64 / 1_000_000_000.)
}
#[derive(Clone, Deserialize, Serialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct Summary {
    #[serde(skip)]
    pub library: Option<LibraryInfo>,
    pub id: String,
    pub label: String,
    pub category: Category,
    pub created_at: String,
    pub updated_at: String,
    #[serde(rename = "linkedLoginID")]
    pub linked_login_id: Option<String>,
    pub revision: Option<String>,
    pub storage_policy: Option<String>,
}
#[derive(Clone, Copy, Deserialize)]
#[serde(rename_all = "camelCase")]
pub enum Collection {
    Secret,
    File,
    BinaryFile,
    KeyFile,
    SigningLink,
    Environment,
    LoginWithCode,
    RecoveryFile,
}
#[derive(Clone, Copy, Deserialize)]
pub struct LibraryInfo {
    pub collection: Option<Collection>,
    pub favorite: bool,
}

pub fn library_rows(value: Value) -> Result<Vec<Summary>, Invalid> {
    #[derive(Deserialize)]
    #[serde(deny_unknown_fields)]
    struct Row {
        item: Summary,
        favorite: bool,
        collection: Option<Collection>,
    }
    let rows: Vec<Row> = serde_json::from_value(value).map_err(|_| Invalid::Malformed)?;
    validate_rows(
        rows.into_iter()
            .map(|mut row| {
                row.item.library = Some(LibraryInfo {
                    favorite: row.favorite,
                    collection: row.collection,
                });
                row.item
            })
            .collect(),
    )
}
impl Summary {
    pub fn is_active(&self) -> bool {
        !matches!(self.category, Category::Archived | Category::Deleted)
    }

    pub fn validate(&self) -> Result<(), Invalid> {
        if !valid_uuid(&self.id)
            || self.label.is_empty()
            || self.label.len() > 256
            || self
                .linked_login_id
                .as_ref()
                .is_some_and(|id| !valid_uuid(id) || self.category != Category::Totp)
            || self.revision.as_ref().is_some_and(|id| !valid_uuid(id))
            || self
                .storage_policy
                .as_deref()
                .is_some_and(|p| !["iCloud", "localOnly"].contains(&p))
            || timestamp(&self.updated_at)? < timestamp(&self.created_at)?
        {
            return Err(Invalid::Malformed);
        }
        Ok(())
    }
}
pub fn summaries(value: Value) -> Result<Vec<Summary>, Invalid> {
    let rows: Vec<Summary> = serde_json::from_value(value).map_err(|_| Invalid::Malformed)?;
    validate_rows(rows)
}
fn validate_rows(rows: Vec<Summary>) -> Result<Vec<Summary>, Invalid> {
    if rows.len() > 10_000 {
        return Err(Invalid::Malformed);
    }
    let mut ids = HashSet::new();
    for row in &rows {
        row.validate()?;
        if !ids.insert(row.id.to_ascii_lowercase()) {
            return Err(Invalid::Malformed);
        }
    }
    Ok(rows)
}
#[derive(Clone, Deserialize, Serialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct Record {
    #[serde(default = "version_one")]
    pub schema_version: u32,
    pub summary: Summary,
    pub fields: BTreeMap<String, String>,
    pub tags: Vec<String>,
    #[serde(default)]
    pub field_types: BTreeMap<String, FieldType>,
    #[serde(default)]
    pub metadata: Map<String, Value>,
}
fn version_one() -> u32 {
    1
}
#[derive(Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Envelope {
    pub item: Record,
    pub revision: String,
}
impl Envelope {
    pub fn parse(value: Value, expected: &Summary) -> Result<Self, Invalid> {
        let envelope: Self = serde_json::from_value(value).map_err(|_| Invalid::Malformed)?;
        let record = &envelope.item;
        record.summary.validate()?;
        if !record.summary.id.eq_ignore_ascii_case(&expected.id)
            || record.summary.category != expected.category
            || record.fields.is_empty()
            || record.fields.len() > 32
            || record.field_types.len() > 32
            || record.tags.len() > 32
            || record.tags.iter().any(|s| s.len() > 128)
            || !(1..=4).contains(&record.schema_version)
            || (record.schema_version == 4)
                != (record.summary.storage_policy.as_deref() == Some("localOnly"))
            || !valid_revision(&record.summary, &envelope.revision)
        {
            return Err(Invalid::Malformed);
        }
        if record.summary.revision != expected.revision
            || record.summary.updated_at != expected.updated_at
        {
            return Err(Invalid::Stale);
        }
        if record.schema_version == 1
            && (!record.field_types.is_empty() || !record.metadata.is_empty())
            || record.schema_version == 2
                && (record.field_types.is_empty() || !record.metadata.is_empty())
            || record.schema_version == 3 && record.metadata.is_empty()
        {
            return Err(Invalid::Malformed);
        }
        for (key, value) in &record.fields {
            if key.is_empty()
                || key.len() > 64
                || key.chars().any(char::is_control)
                || if record.field_type(key) == FieldType::Attachment {
                    crate::record::validate::attachment(value).is_err()
                } else {
                    value.len() > 16_384
                }
            {
                return Err(Invalid::Malformed);
            }
        }
        for key in record.field_types.keys() {
            if !record.fields.keys().any(|k| k.nfc().eq(key.nfc())) {
                return Err(Invalid::Malformed);
            }
        }
        for key in record.fields.keys() {
            let standard = default_field_type(record.summary.category, key);
            let kind = record.field_type(key);
            let legacy = record.summary.category == Category::Login
                && key == "value"
                && matches!(kind, FieldType::Mfa | FieldType::Attachment);
            if standard.concealed() && kind != standard && !legacy {
                return Err(Invalid::Malformed);
            }
        }
        Ok(envelope)
    }
}
impl Record {
    pub fn field_type(&self, key: &str) -> FieldType {
        let explicit = self
            .field_types
            .iter()
            .find(|(k, _)| k.nfc().eq(key.nfc()))
            .map(|(_, v)| *v);
        effective_field_type(self.summary.category, key, explicit)
    }
}
#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct Otp {
    pub code: String,
    pub algorithm: String,
    pub period: u32,
    pub digits: u32,
    pub expires_at: String,
}
impl Otp {
    pub fn parse(value: Value, now: f64) -> Result<(Self, f64), Invalid> {
        let otp: Self = serde_json::from_value(value).map_err(|_| Invalid::Malformed)?;
        let expires = timestamp(&otp.expires_at)?;
        if ![6, 8].contains(&otp.digits)
            || otp.code.len() != otp.digits as usize
            || !otp.code.bytes().all(|c| c.is_ascii_digit())
            || !["SHA1", "SHA256", "SHA512"].contains(&otp.algorithm.as_str())
            || !(1..=300).contains(&otp.period)
            || !now.is_finite()
            || expires - now > f64::from(otp.period) + 1.
        {
            return Err(Invalid::Malformed);
        }
        if expires <= now {
            return Err(Invalid::Stale);
        }
        Ok((otp, expires))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;
    fn summary() -> Value {
        json!({"id":"00000000-0000-0000-0000-000000000100","label":"Synthetic","category":"login","createdAt":"2026-01-01T00:00:00Z","updatedAt":"2026-01-01T00:00:00Z","revision":"00000000-0000-0000-0000-000000000200"})
    }
    fn expected() -> Summary {
        serde_json::from_value(summary()).unwrap()
    }
    fn envelope() -> Value {
        json!({"revision":"00000000-0000-0000-0000-000000000200","item":{"schemaVersion":1,"summary":summary(),"fields":{"password":"synthetic-only"},"tags":[]}})
    }
    #[test]
    fn json_rejects_ambiguous_keys_limits_and_malformed_frames() {
        for bytes in [
            br#"{"result":1,"result":2}"#.as_slice(),
            br#"{"result":1,"\u0072esult":2}"#,
            "{\"K\":1,\"K\":2}".as_bytes(),
            b"{}{}",
            b"\xff",
            b"{}\0",
        ] {
            assert!(json(bytes, 1024).is_err());
        }
        assert!(json(b"{}", 1).is_err());
        let deep = format!("{}0{}", "[".repeat(65), "]".repeat(65));
        assert!(json(deep.as_bytes(), 1024).is_err());
        assert!(json(br#"{"metadata":{"unrecognized":[true,3.5,null]}}"#, 1024).is_ok());
    }
    #[test]
    fn summaries_refuse_duplicate_ids_unknown_categories_and_invalid_dates() {
        assert!(summaries(json!([summary()])).is_ok());
        assert!(summaries(json!([summary(), summary()])).is_err());
        for (key, value) in [
            ("category", "new-category"),
            ("id", "not-an-id"),
            ("createdAt", "tomorrow"),
            ("updatedAt", "2025-01-01T00:00:00Z"),
        ] {
            let mut row = summary();
            row[key] = json!(value);
            assert!(summaries(json!([row])).is_err());
        }
    }
    #[test]
    fn linked_otp_uses_native_acronym_spelling() {
        let login_id = "00000000-0000-0000-0000-000000000123";
        let mut row = summary();
        row["category"] = json!("totp");
        row["linkedLoginID"] = json!(login_id);
        let rows = summaries(json!([row.clone()])).unwrap();
        assert_eq!(rows[0].linked_login_id.as_deref(), Some(login_id));
        let mut receipt = envelope();
        receipt["item"]["summary"] = row.clone();
        receipt["item"]["fields"] = json!({"value":"JBSWY3DPEHPK3PXP"});
        let parsed = Envelope::parse(receipt, &rows[0]).unwrap();
        assert_eq!(
            parsed.item.summary.linked_login_id.as_deref(),
            Some(login_id)
        );
        row.as_object_mut().unwrap().remove("linkedLoginID");
        row["linkedLoginId"] = json!(login_id);
        assert!(summaries(json!([row])).is_err());
    }
    #[test]
    fn read_projection_accepts_versions_and_preserves_opaque_data() {
        for version in 1..=4 {
            let mut value = envelope();
            value["item"]["schemaVersion"] = json!(version);
            if version >= 2 {
                value["item"]["fieldTypes"] = json!({"password":"password"});
            }
            if version >= 3 {
                value["item"]["metadata"] = json!({"future":{"unknown":[1,"kept",true]}});
            }
            if version == 4 {
                value["item"]["summary"]["storagePolicy"] = json!("localOnly");
            }
            let decoded = Envelope::parse(value, &expected()).unwrap();
            assert_eq!(decoded.item.fields["password"], "synthetic-only");
            if version >= 3 {
                assert_eq!(decoded.item.metadata["future"]["unknown"][1], "kept");
            }
        }
    }
    #[test]
    fn stale_reads_and_declassified_fields_fail_closed() {
        let mut value = envelope();
        value["item"]["summary"]["revision"] = json!("00000000-0000-0000-0000-000000000201");
        value["revision"] = value["item"]["summary"]["revision"].clone();
        assert!(matches!(
            Envelope::parse(value, &expected()),
            Err(Invalid::Stale)
        ));
        let mut value = envelope();
        value["item"]["schemaVersion"] = json!(2);
        value["item"]["fieldTypes"] = json!({"password":"plaintext"});
        assert!(Envelope::parse(value, &expected()).is_err());
        let mut value = envelope();
        value["item"]["fields"]["password"] = json!("x".repeat(16385));
        assert!(Envelope::parse(value, &expected()).is_err());
        let mut value = envelope();
        value["item"]["schemaVersion"] = json!(5);
        assert!(Envelope::parse(value, &expected()).is_err());
    }
    #[test]
    fn unicode_explicit_types_and_legacy_masking_match_native_contract() {
        let mut value = envelope();
        value["item"]["schemaVersion"] = json!(2);
        value["item"]["fields"] = json!({"customKey":"synthetic-only","value":"legacy"});
        value["item"]["fieldTypes"] = json!({"customKey":"password","value":"number"});
        let record = Envelope::parse(value, &expected()).unwrap().item;
        assert_eq!(record.field_type("customKey"), FieldType::Password);
        assert_eq!(record.field_type("value"), FieldType::Password);
    }
    #[test]
    fn otp_profiles_and_expiration_do_not_expose_seeds() {
        let value = json!({"code":"123456","algorithm":"SHA1","period":30,"digits":6,"expiresAt":"2026-01-01T00:00:30Z"});
        let now = timestamp("2026-01-01T00:00:01Z").unwrap();
        assert!(Otp::parse(value.clone(), now).is_ok());
        assert!(matches!(
            Otp::parse(value.clone(), now + 30.),
            Err(Invalid::Stale)
        ));
        let mut invalid = value;
        invalid["code"] = json!("seed");
        assert!(Otp::parse(invalid, now).is_err());
    }
}

/// Native validation remains authoritative. This maps an existing record back to
/// the native interchange format without dropping opaque app data or changing kind.
impl Record {
    pub fn replacement(&self) -> Value {
        serde_json::json!({"version":self.schema_version,"label":self.summary.label,
            "category":self.summary.category,"fields":self.fields,"tags":self.tags,
            "fieldTypes":self.field_types,"metadata":self.metadata,
            "storagePolicy":self.summary.storage_policy.as_deref().unwrap_or("iCloud")})
    }
}
#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct Inspection {
    pub revision: String,
    pub item: Summary,
    pub fields: Vec<String>,
    pub tags: Vec<String>,
    pub field_types: BTreeMap<String, FieldType>,
}
impl Inspection {
    pub fn parse(value: Value, expected: &Summary) -> Result<Self, Invalid> {
        let result: Self = serde_json::from_value(value).map_err(|_| Invalid::Malformed)?;
        result.item.validate()?;
        if !valid_revision(&result.item, &result.revision)
            || result.tags.len() > 32
            || result.tags.iter().any(|tag| tag.len() > 128)
        {
            return Err(Invalid::Malformed);
        }
        if !result.item.id.eq_ignore_ascii_case(&expected.id)
            || result.item.category != expected.category
            || result.fields.is_empty()
            || result.fields.len() > 32
            || result.field_types.len() != result.fields.len()
            || result.fields.iter().any(|s| {
                s.is_empty()
                    || s.len() > 64
                    || s.chars().any(char::is_control)
                    || !result.field_types.contains_key(s)
            })
            || result.fields.iter().collect::<HashSet<_>>().len() != result.fields.len()
        {
            return Err(Invalid::Malformed);
        }
        if result.item.revision != expected.revision
            || result.item.updated_at != expected.updated_at
        {
            return Err(Invalid::Stale);
        }
        Ok(result)
    }
}
#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct CopyValue {
    pub key: String,
    #[serde(rename = "type")]
    pub kind: FieldType,
    pub value: String,
    pub concealed: bool,
    pub expires_at: Option<String>,
}
impl CopyValue {
    pub fn parse(value: Value, field: &str, now: f64) -> Result<(Self, f64), Invalid> {
        let result: Self = serde_json::from_value(value).map_err(|_| Invalid::Malformed)?;
        if result.key != field
            || result.value.len() > 16_384
            || result.concealed
            || result.kind == FieldType::Attachment
        {
            return Err(Invalid::Malformed);
        }
        let expiry = result
            .expires_at
            .as_deref()
            .map(timestamp)
            .transpose()?
            .unwrap_or(now + 30.)
            .min(now + 30.);
        if result.kind == FieldType::Mfa
            && (result.expires_at.is_none()
                || ![6, 8].contains(&result.value.len())
                || !result.value.bytes().all(|c| c.is_ascii_digit()))
        {
            return Err(Invalid::Malformed);
        }
        if expiry <= now {
            return Err(Invalid::Stale);
        }
        Ok((result, expiry))
    }
}

#[cfg(test)]
mod edit_copy_tests {
    use super::*;
    use serde_json::json;
    #[test]
    fn replacement_preserves_metadata_tags_fields_and_policy() {
        let record: Record=serde_json::from_value(json!({"schemaVersion":4,
            "summary":{"id":"00000000-0000-0000-0000-000000000100","label":"Synthetic","category":"login","createdAt":"2026-01-01T00:00:00Z","updatedAt":"2026-01-01T00:00:00Z","storagePolicy":"localOnly"},
            "fields":{"password":"synthetic-only","custom":"unchanged"},"tags":["keep"],"fieldTypes":{"custom":"plaintext"},"metadata":{"future":{"opaque":[1,true,"preserved"]}}})).unwrap();
        let value = record.replacement();
        assert_eq!(value["version"], 4);
        assert_eq!(value["storagePolicy"], "localOnly");
        assert_eq!(value["metadata"], json!(record.metadata));
        assert_eq!(value["tags"], json!(record.tags));
        assert_eq!(value["fieldTypes"], json!(record.field_types));
        assert_eq!(value["fields"], json!(record.fields));
        assert!(value.get("id").is_none());
    }
    #[test]
    fn copy_rejects_seeds_attachments_mismatch_and_expired_values() {
        let value = json!({"key":"otp","type":"mfa","value":"123456","concealed":false,"expiresAt":"2026-01-01T00:00:30Z"});
        let now = timestamp("2026-01-01T00:00:00Z").unwrap();
        assert_eq!(
            CopyValue::parse(value.clone(), "otp", now).unwrap().1,
            now + 30.
        );
        assert!(CopyValue::parse(value.clone(), "password", now).is_err());
        assert!(CopyValue::parse(value.clone(), "otp", now + 30.).is_err());
        for (key, v) in [
            ("value", json!("JBSWY3DPEHPK3PXP")),
            ("type", json!("attachment")),
            ("concealed", json!(true)),
            ("expiresAt", Value::Null),
        ] {
            let mut malformed = value.clone();
            malformed[key] = v;
            assert!(CopyValue::parse(malformed, "otp", now).is_err());
        }
    }
}

fn valid_revision(summary: &Summary, token: &str) -> bool {
    match &summary.revision {
        Some(revision) => token.eq_ignore_ascii_case(revision),
        None => token
            .strip_prefix("legacy-")
            .is_some_and(|hash| hash.len() == 64 && hash.bytes().all(|b| b.is_ascii_hexdigit())),
    }
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct DisplayField {
    pub key: String,
    #[serde(rename = "type")]
    pub kind: FieldType,
    pub value: Option<String>,
    pub concealed: bool,
    pub expires_at: Option<String>,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Presentation {
    pub item: Summary,
    pub fields: Vec<DisplayField>,
    pub tags: Vec<String>,
    pub revision: String,
}
impl Presentation {
    pub fn parse(value: Value, expected: &Summary) -> Result<Self, Invalid> {
        let result: Self = serde_json::from_value(value).map_err(|_| Invalid::Malformed)?;
        result.item.validate()?;
        if !result.item.id.eq_ignore_ascii_case(&expected.id)
            || result.item.category != expected.category
            || !valid_revision(&result.item, &result.revision)
            || result.fields.len() > 32
            || result.tags.len() > 32
            || result.tags.iter().any(|t| t.len() > 128)
        {
            return Err(Invalid::Malformed);
        }
        if result.item.revision != expected.revision
            || result.item.updated_at != expected.updated_at
        {
            return Err(Invalid::Stale);
        }
        let mut keys = HashSet::new();
        for field in &result.fields {
            let default = default_field_type(result.item.category, &field.key);
            let legacy_attachment = result.item.category == Category::Login
                && field.key == "value"
                && field.kind == FieldType::Attachment;
            if field.key.is_empty()
                || field.key.len() > 64
                || field.key.chars().any(char::is_control)
                || !keys.insert(field.key.nfc().collect::<String>())
                || field.value.as_ref().is_some_and(|v| v.len() > 16_384)
                || field.expires_at.is_some()
                || (field.kind.concealed() && (!field.concealed || field.value.is_some()))
                || (default.concealed() && !field.kind.concealed() && !legacy_attachment)
            {
                return Err(Invalid::Malformed);
            }
        }
        Ok(result)
    }
}

#[cfg(test)]
mod presentation_tests {
    use super::*;
    use serde_json::json;
    fn summary() -> Summary {
        serde_json::from_value(json!({"id":"00000000-0000-0000-0000-000000000100","label":"Synthetic","category":"login","createdAt":"2026-01-01T00:00:00Z","updatedAt":"2026-01-01T00:00:00Z"})).unwrap()
    }
    fn value() -> Value {
        json!({"item":summary(),"revision":format!("legacy-{}","0".repeat(64)),"tags":[],"fields":[
            {"key":"password","type":"password","concealed":true},
            {"key":"username","type":"plaintext","concealed":false,"value":"synthetic-user"},
            {"key":"otp","type":"mfa","concealed":true}]})
    }
    #[test]
    fn masked_projection_rejects_leaks_declassification_and_stale_identity() {
        assert!(Presentation::parse(value(), &summary()).is_ok());
        for (key, v) in [
            ("value", json!("synthetic-secret")),
            ("concealed", json!(false)),
            ("type", json!("plaintext")),
            ("expiresAt", json!("2026-01-01T00:00:30Z")),
        ] {
            let mut malformed = value();
            malformed["fields"][0][key] = v;
            assert!(Presentation::parse(malformed, &summary()).is_err());
        }
        let mut malformed = value();
        malformed["item"]["id"] = json!("00000000-0000-0000-0000-000000000101");
        assert!(Presentation::parse(malformed, &summary()).is_err());
        let mut stale = value();
        stale["item"]["updatedAt"] = json!("2026-01-02T00:00:00Z");
        assert!(matches!(
            Presentation::parse(stale, &summary()),
            Err(Invalid::Stale)
        ));
        let mut legacy = value();
        legacy["fields"] = json!([{"key":"value","type":"attachment","value":"synthetic.txt · 5 bytes","concealed":false}]);
        assert!(Presentation::parse(legacy, &summary()).is_ok());
    }
}

#[derive(Clone, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct Deleted {
    pub item: Summary,
    pub original_category: Category,
    pub deleted_at: String,
    pub expires_at: String,
    pub can_restore: bool,
    pub revision: String,
}
impl Deleted {
    pub fn parse(value: Value, expected: &Summary) -> Result<Self, Invalid> {
        let result: Self = serde_json::from_value(value).map_err(|_| Invalid::Malformed)?;
        result.item.validate()?;
        if result.item.category != Category::Deleted
            || result.original_category == Category::Deleted
            || !result.item.id.eq_ignore_ascii_case(&expected.id)
            || !valid_revision(&result.item, &result.revision)
            || !crate::record::valid_retention(timestamp(&result.deleted_at)?, timestamp(&result.expires_at)?)
            || timestamp(&result.deleted_at)? < timestamp(&result.item.created_at)?
        {
            return Err(Invalid::Malformed);
        }
        if result.item.revision != expected.revision
            || result.item.updated_at != expected.updated_at
        {
            return Err(Invalid::Stale);
        }
        Ok(result)
    }
}

#[cfg(test)]
mod deleted_tests {
    use super::*;
    use serde_json::json;
    #[test]
    fn recovery_receipt_rejects_wrong_identity_stale_revisions_and_invalid_retention() {
        let summary:Summary=serde_json::from_value(json!({"id":"00000000-0000-0000-0000-000000000100","label":"Synthetic","category":"deleted","createdAt":"2026-01-01T00:00:00Z","updatedAt":"2026-01-02T00:00:00Z","revision":"00000000-0000-0000-0000-000000000200"})).unwrap();
        let value = json!({"item":summary,"originalCategory":"login","deletedAt":"2026-01-02T00:00:00Z","expiresAt":"2026-02-01T00:00:00Z","canRestore":true,"revision":summary.revision});
        assert!(Deleted::parse(value.clone(), &summary).is_ok());
        for (key, change) in [
            ("originalCategory", json!("deleted")),
            ("expiresAt", json!("2026-02-02T00:00:00Z")),
            ("revision", json!("not-the-revision")),
        ] {
            let mut bad = value.clone();
            bad[key] = change;
            assert!(Deleted::parse(bad, &summary).is_err());
        }
        let mut bad = value.clone();
        bad["item"]["id"] = json!("00000000-0000-0000-0000-000000000101");
        assert!(Deleted::parse(bad, &summary).is_err());
        let mut bad = value;
        bad["item"]["revision"] = json!("00000000-0000-0000-0000-000000000201");
        bad["revision"] = bad["item"]["revision"].clone();
        assert!(matches!(Deleted::parse(bad, &summary), Err(Invalid::Stale)));
    }
}
