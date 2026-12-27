//! Authorization, session and audit policy shared with the Swift host.
//!
//! Pure decisions only. The host performs storage, audit I/O, native
//! authentication and approval prompts, then asks this module what to allow.
//! Default deny: unknown input, invalid grants or unreadable categories/fields
//! never authorize a disclosure, and a readable field never substitutes for a
//! grant. Golden outcomes shared with Swift live in `Tests/Fixtures/parity/`.
use crate::policy::{valid_agent, Category, FieldType};
use crate::record::json::{self, encode_array, encode_object, encode_string, Json};
use crate::record::{date, text, uuid, Code, Result, FOLDER_CATALOG_ID};
use sha2::{Digest, Sha256};
use std::cmp::Ordering;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Audience {
    Exact,
    AnyAgent,
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Lifetime {
    Temporary,
    Extended,
    UntilRevoked,
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Approval {
    Automatic,
    OnUse,
}

/// Swift `String <` ordering (lexicographic over NFC scalars).
pub fn swift_order(a: &str, b: &str) -> Ordering {
    text::canonical(a).chars().cmp(text::canonical(b).chars())
}

/// Swift `Grant`.
#[derive(Clone, Debug)]
pub struct Grant {
    pub version: i64,
    pub id: String,
    pub agent: String,
    pub audience: Audience,
    pub lifetime: Lifetime,
    pub approval: Approval,
    /// Uppercase UUIDs, unique.
    pub item_ids: Vec<String>,
    /// Unique under canonical equivalence.
    pub fields: Vec<String>,
    pub expires_at: Option<f64>,
    pub issued_at: Option<f64>,
}
impl PartialEq for Grant {
    /// Swift synthesized equality: Set<String> fields compare canonically.
    fn eq(&self, other: &Self) -> bool {
        let set = |v: &[String]| {
            let mut v: Vec<String> = v.iter().map(|s| text::canonical(s)).collect();
            v.sort();
            v
        };
        let ids = |v: &[String]| {
            let mut v = v.to_vec();
            v.sort();
            v
        };
        self.version == other.version
            && self.id == other.id
            && text::same(&self.agent, &other.agent)
            && self.audience == other.audience
            && self.lifetime == other.lifetime
            && self.approval == other.approval
            && ids(&self.item_ids) == ids(&other.item_ids)
            && set(&self.fields) == set(&other.fields)
            && self.expires_at == other.expires_at
            && self.issued_at == other.issued_at
    }
}

impl Grant {
    /// `Grant.init(from:)`.
    pub fn from_json(json: &Json) -> Result<Grant> {
        json.only_keys(&[
            "version",
            "id",
            "agent",
            "audience",
            "lifetime",
            "approval",
            "itemIDs",
            "fields",
            "expiresAt",
            "issuedAt",
            "authorizedAt",
        ])?;
        let version = json
            .present("version")
            .map(Json::int)
            .transpose()?
            .unwrap_or(1);
        let id = uuid(json.get("id").ok_or(Code::InvalidInput)?.str()?)?;
        let agent = json
            .get("agent")
            .ok_or(Code::InvalidInput)?
            .str()?
            .to_owned();
        if agent.len() > super::record::json::MAXIMUM_KEY_BYTES {
            return Err(Code::InvalidInput);
        }
        let audience = match json.present("audience").map(Json::str).transpose()? {
            None | Some("exact") => Audience::Exact,
            Some("anyAgent") => Audience::AnyAgent,
            _ => return Err(Code::InvalidInput),
        };
        let lifetime = match json.present("lifetime").map(Json::str).transpose()? {
            None | Some("temporary") => Lifetime::Temporary,
            Some("extended") => Lifetime::Extended,
            Some("untilRevoked") => Lifetime::UntilRevoked,
            _ => return Err(Code::InvalidInput),
        };
        let approval = match json.present("approval").map(Json::str).transpose()? {
            None | Some("automatic") => Approval::Automatic,
            Some("onUse") => Approval::OnUse,
            _ => return Err(Code::InvalidInput),
        };
        let ids = json
            .get("itemIDs")
            .ok_or(Code::InvalidInput)?
            .array()?
            .iter()
            .map(|v| uuid(v.str()?))
            .collect::<Result<Vec<_>>>()?;
        let names = json
            .get("fields")
            .ok_or(Code::InvalidInput)?
            .array()?
            .iter()
            .map(|v| Ok(v.str()?.to_owned()))
            .collect::<Result<Vec<_>>>()?;
        let unique = |values: Vec<String>| {
            let count = values.len();
            let mut sorted = values;
            sorted.sort();
            sorted.dedup();
            sorted.len() == count
        };
        if ids.len() > 100
            || names.len() > 32
            || names
                .iter()
                .any(|name| name.len() > super::record::json::MAXIMUM_KEY_BYTES)
            || !unique(ids.clone())
            || !unique(names.iter().map(|n| text::canonical(n)).collect())
        {
            return Err(Code::InvalidInput);
        }
        let expires_at = json
            .present("expiresAt")
            .map(|v| date::parse(v.str()?))
            .transpose()?;
        let issued = |key| json.present(key).map(|v| date::parse(v.str()?)).transpose();
        let issued_at = if version == 2 {
            if json.get("issuedAt").is_some() {
                return Err(Code::InvalidInput);
            }
            issued("authorizedAt")?
        } else {
            if version == 1 && json.get("authorizedAt").is_some() {
                return Err(Code::InvalidInput);
            }
            issued("issuedAt")?
        };
        Ok(Grant {
            version,
            id,
            agent,
            audience,
            lifetime,
            approval,
            item_ids: ids,
            fields: names,
            expires_at,
            issued_at,
        })
    }
    pub fn decode(bytes: &[u8]) -> Result<Grant> {
        Self::from_json(&json::parse(bytes)?)
    }

    /// `Grant.encode(to:)`: stable wire order for revision-bound plans.
    pub fn encode(&self) -> String {
        let mut ids = self.item_ids.clone();
        ids.sort();
        let mut fields = self.fields.clone();
        fields.sort_by(|a, b| swift_order(a, b));
        let mut members = vec![
            ("version".into(), self.version.to_string()),
            ("id".into(), encode_string(&self.id)),
            ("agent".into(), encode_string(&self.agent)),
            (
                "audience".into(),
                encode_string(if self.audience == Audience::AnyAgent {
                    "anyAgent"
                } else {
                    "exact"
                }),
            ),
            (
                "lifetime".into(),
                encode_string(match self.lifetime {
                    Lifetime::Temporary => "temporary",
                    Lifetime::Extended => "extended",
                    Lifetime::UntilRevoked => "untilRevoked",
                }),
            ),
            (
                "approval".into(),
                encode_string(if self.approval == Approval::OnUse {
                    "onUse"
                } else {
                    "automatic"
                }),
            ),
            (
                "itemIDs".into(),
                encode_array(ids.iter().map(|i| encode_string(i))),
            ),
            (
                "fields".into(),
                encode_array(fields.iter().map(|f| encode_string(f))),
            ),
        ];
        if let Some(t) = self.expires_at {
            members.push(("expiresAt".into(), encode_string(&date::encode(t))));
        }
        if let Some(t) = self.issued_at {
            let key = if self.version == 2 {
                "authorizedAt"
            } else {
                "issuedAt"
            };
            members.push((key.into(), encode_string(&date::encode(t))));
        }
        encode_object(members)
    }

    /// `Grant.valid(at:)`.
    pub fn valid_at(&self, time: f64) -> bool {
        let Some(issued) = self.issued_at else {
            return false;
        };
        let field_ok =
            |f: &String| !f.is_empty() && f != "*" && f.len() <= 64 && !text::has_control(f);
        let basic = matches!(self.version, 1 | 2)
            && issued <= time
            && (self.version == 2
                || (self.audience == Audience::Exact
                    && self.lifetime == Lifetime::Temporary
                    && self.approval == Approval::Automatic))
            && if self.audience == Audience::AnyAgent {
                self.agent == "*"
            } else {
                valid_agent(self.agent.as_bytes())
            }
            && !self.item_ids.is_empty()
            && self.item_ids.len() <= 100
            && !self.fields.is_empty()
            && self.fields.len() <= 32
            && self.fields.iter().all(field_ok);
        if !basic {
            return false;
        }
        if self.lifetime == Lifetime::UntilRevoked {
            return self.expires_at.is_none();
        }
        let Some(expires) = self.expires_at else {
            return false;
        };
        expires > time
            && expires > issued
            && expires - issued
                <= if self.lifetime == Lifetime::Temporary {
                    86_400.0
                } else {
                    31_536_000.0
                }
    }
    /// `Grant.includes(agent:)`.
    pub fn includes(&self, agent: &str) -> bool {
        valid_agent(agent.as_bytes())
            && (self.audience == Audience::AnyAgent || self.agent == agent)
    }
    pub fn covers_field(&self, field: &str) -> bool {
        self.fields.iter().any(|f| text::same(f, field))
    }
    pub fn covers_item(&self, id: &str) -> bool {
        self.item_ids.iter().any(|i| i.eq_ignore_ascii_case(id))
    }

    /// `Grant.init(agent:audience:lifetime:approval:itemIDs:fields:expiresAt:now:)`
    /// with host-supplied identity and issuance time.
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        id: &str,
        agent: Option<&str>,
        audience: Audience,
        lifetime: Lifetime,
        approval: Approval,
        item_ids: Vec<String>,
        fields: Vec<String>,
        expires_at: Option<f64>,
        now: f64,
    ) -> Result<Grant> {
        let agent_ok = match audience {
            Audience::AnyAgent => agent.is_none(),
            Audience::Exact => agent.is_some_and(|a| valid_agent(a.as_bytes())),
        };
        if !agent_ok {
            return Err(Code::InvalidInput);
        }
        let exact_v1 = audience == Audience::Exact
            && lifetime == Lifetime::Temporary
            && approval == Approval::Automatic;
        let mut ids: Vec<String> = item_ids.iter().map(|i| uuid(i)).collect::<Result<_>>()?;
        ids.sort();
        ids.dedup();
        let mut names: Vec<String> = Vec::new();
        for field in fields {
            if !names.iter().any(|n| text::same(n, &field)) {
                names.push(field);
            }
        }
        let grant = Grant {
            version: if exact_v1 { 1 } else { 2 },
            id: uuid(id)?,
            agent: agent.unwrap_or("*").to_owned(),
            audience,
            lifetime,
            approval,
            item_ids: ids,
            fields: names,
            expires_at,
            issued_at: Some(now),
        };
        if grant.valid_at(now) {
            Ok(grant)
        } else {
            Err(Code::InvalidInput)
        }
    }
}

/// Grants an agent may currently use (`AccessController.permitted`).
pub fn permitted<'a>(grants: &'a [Grant], agent: &str, time: f64) -> Result<Vec<&'a Grant>> {
    if !valid_agent(agent.as_bytes()) {
        return Err(Code::Denied);
    }
    Ok(grants
        .iter()
        .filter(|g| g.includes(agent) && g.valid_at(time))
        .collect())
}

/// Metadata an agent may list: granted, agent-readable and never the folder catalog.
pub fn visible(
    grants: &[Grant],
    agent: &str,
    time: f64,
    summaries: &[(String, Category)],
) -> Result<Vec<String>> {
    let allowed = permitted(grants, agent, time)?;
    Ok(summaries
        .iter()
        .filter(|(id, category)| {
            !id.eq_ignore_ascii_case(FOLDER_CATALOG_ID)
                && category.agent_readable()
                && allowed.iter().any(|g| g.covers_item(id))
        })
        .map(|(id, _)| id.clone())
        .collect())
}

/// The grant authorizing one agent field read, before any storage read.
/// An automatic grant is preferred; otherwise the first on-use grant, which the
/// host must have approved for this exact request.
pub fn select_read_grant<'a>(
    grants: &'a [Grant],
    agent: &str,
    time: f64,
    item: &str,
    field: &str,
) -> Result<Option<&'a Grant>> {
    if field.is_empty() || field.len() > 64 {
        return Err(Code::InvalidInput);
    }
    if item.eq_ignore_ascii_case(FOLDER_CATALOG_ID) {
        return Ok(None);
    }
    let candidates: Vec<&Grant> = permitted(grants, agent, time)?
        .into_iter()
        .filter(|g| g.covers_item(item) && g.covers_field(field))
        .collect();
    Ok(candidates
        .iter()
        .find(|g| g.approval == Approval::Automatic)
        .or(candidates.first())
        .copied())
}

/// After the storage read: the same grant must still be permitted and the field
/// must be disclosable to agents. Never rescued by a newly added grant.
pub fn disclosure_allowed(
    authorized: &Grant,
    current: &[Grant],
    agent: &str,
    time: f64,
    category: Category,
    field_type: FieldType,
    system_record: bool,
) -> Result<bool> {
    Ok(!system_record
        && category.agent_readable()
        && field_type.agent_readable()
        && permitted(current, agent, time)?.contains(&authorized))
}

/// `grantPreview` per-item rule. Returns `Expired` for an invalid grant at `time`
/// and `Denied`-equivalent `false` for a non-disclosable item.
pub fn preview_allows(
    fields: &[String],
    category: Category,
    system_record: bool,
    item_fields: &[(String, FieldType)],
) -> bool {
    !system_record
        && category.agent_readable()
        && fields.iter().all(|f| {
            item_fields
                .iter()
                .any(|(k, t)| text::same(k, f) && t.agent_readable())
        })
}

/// `revocationPlan`: grants matching an agent, their shared subset and a
/// revision binding the exact reviewed policy.
pub struct RevocationPlan {
    pub grant_ids: Vec<String>,
    pub shared_ids: Vec<String>,
    pub revision: String,
}
pub fn revocation_plan(agent: &str, grants: &[Grant]) -> Result<RevocationPlan> {
    let mut matching: Vec<&Grant> = grants.iter().filter(|g| g.includes(agent)).collect();
    matching.sort_by(|a, b| a.id.cmp(&b.id));
    if matching.len() > 1000 {
        return Err(Code::InvalidInput);
    }
    let bytes = encode_array(matching.iter().map(|g| g.encode()));
    let mut hash = Sha256::new();
    hash.update(agent.as_bytes());
    hash.update([0]);
    hash.update(bytes.as_bytes());
    let revision = hash.finalize().iter().fold(String::new(), |mut out, b| {
        out.push_str(&format!("{b:02x}"));
        out
    });
    Ok(RevocationPlan {
        grant_ids: matching.iter().map(|g| g.id.clone()).collect(),
        shared_ids: matching
            .iter()
            .filter(|g| g.audience == Audience::AnyAgent)
            .map(|g| g.id.clone())
            .collect(),
        revision,
    })
}

/// On-use approval prompts: at most five per rolling minute of monotonic uptime.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct ApprovalLimiter {
    pub last: f64,
    pub times: Vec<f64>,
}
impl ApprovalLimiter {
    pub fn reserve(&mut self, uptime: f64) -> Result<()> {
        self.last = self.last.max(uptime);
        let last = self.last;
        self.times.retain(|t| last - t < 60.0);
        if self.times.len() >= 5 {
            return Err(Code::RateLimited);
        }
        self.times.push(last);
        Ok(())
    }
}

/// Authorization time never moves backwards and tracks monotonic uptime even
/// if the wall clock is set back.
pub fn authorization_time(
    latest: f64,
    now: f64,
    started_at: f64,
    started_uptime: f64,
    uptime: f64,
) -> f64 {
    latest
        .max(now)
        .max(started_at + (uptime - started_uptime).max(0.0))
}

/// Owner session expiry decision: `Some("lifetime")`, `Some("idle")` or `None`.
pub fn session_expiry(
    unlocked_at: f64,
    last_activity: f64,
    now: f64,
    idle: f64,
    lifetime: f64,
) -> Option<&'static str> {
    if now < unlocked_at || now - unlocked_at >= lifetime {
        Some("lifetime")
    } else if now - last_activity >= idle {
        Some("idle")
    } else {
        None
    }
}
pub fn session_limits_valid(idle: f64, lifetime: f64) -> bool {
    // Shorter host deadlines are valid. Longer idle windows must be one of
    // the explicit owner settings; even the development hour cannot renew.
    ((idle > 0.0 && idle <= 300.0) || [600.0, 900.0, 1800.0, 3600.0].contains(&idle))
        && lifetime > 0.0
        && lifetime <= 3600.0
}
pub const LOCK_REASONS: [&str; 8] = [
    "client",
    "idle",
    "lifetime",
    "sleep",
    "displaySleep",
    "sessionInactive",
    "disconnect",
    "startup",
];
pub fn lock_reason(reason: &str) -> &'static str {
    LOCK_REASONS
        .iter()
        .find(|r| **r == reason)
        .copied()
        .unwrap_or("client")
}

pub const AUDIT_OPERATIONS: [&str; 26] = [
    "list",
    "read",
    "create",
    "update",
    "delete",
    "grant",
    "revoke",
    "grants",
    "audit",
    "auditRotate",
    "environmentPlan",
    "environmentEncrypt",
    "environmentRun",
    "vaultInspect",
    "vaultUnlock",
    "vaultInitialize",
    "vaultStatus",
    "vaultRename",
    "vaultDelete",
    "historyRepair",
    "authentication",
    "generate",
    "backup",
    "restore",
    "importPreview",
    "credentialImport",
];

/// Swift `AuditEvent`, canonical form.
#[derive(Clone, Debug, PartialEq)]
pub struct AuditEvent {
    pub id: String,
    pub time: f64,
    pub actor: String,
    pub operation: String,
    pub item_id: Option<String>,
    pub outcome: String,
    pub request_id: String,
}
impl AuditEvent {
    pub fn from_json(json: &Json) -> Result<AuditEvent> {
        json.only_keys(&[
            "id",
            "time",
            "actor",
            "operation",
            "itemID",
            "outcome",
            "requestID",
        ])?;
        let field = |key| json.get(key).ok_or(Code::InvalidInput);
        let operation = field("operation")?.str()?;
        let outcome = field("outcome")?.str()?;
        if !AUDIT_OPERATIONS.contains(&operation)
            || !["started", "succeeded", "denied", "failed"].contains(&outcome)
        {
            return Err(Code::InvalidInput);
        }
        Ok(AuditEvent {
            id: uuid(field("id")?.str()?)?,
            time: date::parse(field("time")?.str()?)?,
            actor: field("actor")?.str()?.to_owned(),
            operation: operation.to_owned(),
            item_id: json.present("itemID").map(|v| uuid(v.str()?)).transpose()?,
            outcome: outcome.to_owned(),
            request_id: uuid(field("requestID")?.str()?)?,
        })
    }
    pub fn encode(&self) -> String {
        let mut members = vec![
            ("id".into(), encode_string(&self.id)),
            ("time".into(), encode_string(&date::encode(self.time))),
            ("actor".into(), encode_string(&self.actor)),
            ("operation".into(), encode_string(&self.operation)),
            ("outcome".into(), encode_string(&self.outcome)),
            ("requestID".into(), encode_string(&self.request_id)),
        ];
        if let Some(item) = &self.item_id {
            members.push(("itemID".into(), encode_string(item)));
        }
        encode_object(members)
    }
}

/// FileAudit line hash: SHA-256 over the previous hash text and the event bytes.
pub fn audit_digest(event: &AuditEvent, previous: &str) -> String {
    let mut hash = Sha256::new();
    hash.update(previous.as_bytes());
    hash.update(event.encode().as_bytes());
    hash.finalize().iter().fold(String::new(), |mut out, b| {
        out.push_str(&format!("{b:02x}"));
        out
    })
}
pub const AUDIT_GENESIS: &str = "0000000000000000000000000000000000000000000000000000000000000000";

/// Verify a sequence of `AuditLine` JSON rows. Returns the final hash.
/// Hash links detect damage, not an owner rewriting or rolling back history.
pub fn verify_audit_chain(lines: &[&[u8]], start: &str) -> Result<String> {
    let mut previous = start.to_owned();
    for line in lines {
        verify_audit_line(line, &mut previous)?;
    }
    Ok(previous)
}

fn verify_audit_line(line: &[u8], previous: &mut String) -> Result<()> {
    let json = json::parse(line)?;
    json.only_keys(&["version", "event", "previousHash", "hash"])?;
    if json.get("version").ok_or(Code::InvalidInput)?.int()? != 1 {
        return Err(Code::InvalidInput);
    }
    let event = AuditEvent::from_json(json.get("event").ok_or(Code::InvalidInput)?)?;
    let previous_hash = json.get("previousHash").ok_or(Code::InvalidInput)?.str()?;
    let hash = json.get("hash").ok_or(Code::InvalidInput)?.str()?;
    if previous_hash != previous || hash != audit_digest(&event, previous) {
        return Err(Code::Conflict);
    }
    previous.clear();
    previous.push_str(hash);
    Ok(())
}

/// `AuditQuery` validation and matching.
#[derive(Clone, Debug, Default)]
pub struct AuditQuery {
    pub actor: Option<String>,
    pub item_id: Option<String>,
    pub outcome: Option<String>,
    pub since: Option<f64>,
    pub until: Option<f64>,
    pub limit: i64,
}
impl AuditQuery {
    pub fn validate(&self) -> Result<()> {
        let actor_ok = match &self.actor {
            None => true,
            Some(actor) => {
                actor == "human"
                    || actor
                        .strip_prefix("agent:")
                        .is_some_and(|a| valid_agent(a.as_bytes()))
            }
        };
        let range_ok = match (self.since, self.until) {
            (Some(a), Some(b)) => a <= b,
            _ => true,
        };
        if (1..=10_000).contains(&self.limit) && actor_ok && range_ok {
            Ok(())
        } else {
            Err(Code::InvalidInput)
        }
    }
    pub fn matches(&self, row: &AuditEvent) -> bool {
        self.actor.as_ref().is_none_or_eq(&row.actor)
            && self
                .item_id
                .as_ref()
                .map_or(true, |i| Some(i) == row.item_id.as_ref())
            && self.outcome.as_ref().is_none_or_eq(&row.outcome)
            && self.since.map_or(true, |s| row.time >= s)
            && self.until.map_or(true, |u| row.time <= u)
    }
}
trait NoneOrEq {
    fn is_none_or_eq(&self, value: &str) -> bool;
}
impl NoneOrEq for Option<&String> {
    fn is_none_or_eq(&self, value: &str) -> bool {
        self.map_or(true, |v| v == value)
    }
}

/// The audit outcome recorded for a failed body or return validation.
pub fn failure_outcome(code: &str) -> &'static str {
    if code == "denied" {
        "denied"
    } else {
        "failed"
    }
}

/// Native ABI dispatch for authorization operations (`chain_engine_record`
/// operations 20 and above). Inputs are JSON requests; grant values carry
/// their wire form plus exact `issuedAt`/`expiresAt` seconds, because the
/// wire format has whole-second precision while host decisions do not.
pub mod abi {
    use super::*;
    use crate::record::json::Json;
    use crate::record::parse_category;

    pub const OP_GRANT_DECODE: u32 = 20;
    pub const OP_GRANT_VALID: u32 = 21;
    pub const OP_GRANT_NEW: u32 = 22;
    pub const OP_PERMITTED: u32 = 23;
    pub const OP_VISIBLE: u32 = 24;
    pub const OP_READ_GRANT: u32 = 25;
    pub const OP_DISCLOSURE: u32 = 26;
    pub const OP_PREVIEW: u32 = 27;
    pub const OP_REVOCATION_PLAN: u32 = 28;
    pub const OP_LIMITER: u32 = 29;
    pub const OP_AUTH_TIME: u32 = 30;
    pub const OP_SESSION_EXPIRY: u32 = 31;
    pub const OP_SESSION_LIMITS: u32 = 32;
    pub const OP_LOCK_REASON: u32 = 33;
    pub const OP_AUDIT_DIGEST: u32 = 34;
    pub const OP_AUDIT_QUERY: u32 = 35;

    fn number(json: &Json, key: &str) -> Result<f64> {
        let value = json.get(key).ok_or(Code::InvalidInput)?.double()?;
        if value.is_finite() {
            Ok(value)
        } else {
            Err(Code::InvalidInput)
        }
    }
    fn optional_number(json: &Json, key: &str) -> Result<Option<f64>> {
        json.present(key).map(|_| number(json, key)).transpose()
    }
    /// `{"grant": <wire>, "issuedAt": s?, "expiresAt": s?}`.
    fn exact_grant(json: &Json) -> Result<Grant> {
        let mut grant = Grant::from_json(json.get("grant").ok_or(Code::InvalidInput)?)?;
        if grant.issued_at.is_some() {
            grant.issued_at = optional_number(json, "issuedAt")?.or(grant.issued_at);
        }
        if grant.expires_at.is_some() {
            grant.expires_at = optional_number(json, "expiresAt")?.or(grant.expires_at);
        }
        Ok(grant)
    }
    fn grants(json: &Json, key: &str) -> Result<Vec<Grant>> {
        json.get(key)
            .ok_or(Code::InvalidInput)?
            .array()?
            .iter()
            .map(exact_grant)
            .collect()
    }
    fn string<'a>(json: &'a Json, key: &str) -> Result<&'a str> {
        json.get(key).ok_or(Code::InvalidInput)?.str()
    }
    /// Positions of the chosen grants within the request list.
    fn indexes<'a>(all: &[Grant], chosen: impl IntoIterator<Item = &'a Grant>) -> String {
        encode_array(
            chosen
                .into_iter()
                .filter_map(|g| all.iter().position(|a| std::ptr::eq(a, g)))
                .map(|i| i.to_string()),
        )
    }
    fn field_type(name: &str) -> Result<FieldType> {
        Ok(match name {
            "plaintext" => FieldType::Plaintext,
            "password" => FieldType::Password,
            "mfa" => FieldType::Mfa,
            "number" => FieldType::Number,
            "attachment" => FieldType::Attachment,
            _ => return Err(Code::InvalidInput),
        })
    }

    /// Review wire snapshots at their public precision, independently of array order.
    fn wire_grants(row: &Json, key: &str) -> Result<Vec<Grant>> {
        row.get(key)
            .ok_or(Code::InvalidInput)?
            .array()?
            .iter()
            .map(Grant::from_json)
            .collect()
    }
    fn ordered(mut grants: Vec<Grant>) -> Vec<Grant> {
        grants.sort_by(|a, b| a.id.cmp(&b.id));
        grants
    }
    fn dedicated(grants: &[Grant], id: &str, limit: usize) -> bool {
        grants.len() <= limit
            && grants
                .iter()
                .all(|g| g.item_ids.len() == 1 && g.item_ids[0] == id)
            && grants
                .iter()
                .map(|g| &g.id)
                .collect::<std::collections::HashSet<_>>()
                .len()
                == grants.len()
    }
    fn replacement(row: &Json, confirm: bool) -> Result<String> {
        let id = uuid(string(row, "id")?)?;
        let all = wire_grants(row, "all")?;
        let desired = wire_grants(row, "desired")?;
        let current: Vec<_> = all
            .iter()
            .filter(|g| g.item_ids.contains(&id))
            .cloned()
            .collect();
        if !dedicated(&desired, &id, 32) {
            return Err(Code::InvalidInput);
        }
        if confirm {
            if ordered(current) != ordered(desired) {
                return Err(Code::Conflict);
            }
            return Ok(String::new());
        }
        let expected = wire_grants(row, "expected")?;
        validate_item_replacement(&id, &all, &expected, &desired)?;
        Ok(encode_array(
            all.iter()
                .enumerate()
                .filter(|(_, g)| g.item_ids.contains(&id))
                .map(|(index, _)| index.to_string()),
        ))
    }

    pub fn validate_item_replacement(
        id: &str,
        all: &[Grant],
        expected: &[Grant],
        desired: &[Grant],
    ) -> Result<()> {
        if !dedicated(expected, id, 100) || !dedicated(desired, id, 32) {
            return Err(Code::InvalidInput);
        }
        let current = all
            .iter()
            .filter(|grant| grant.covers_item(id))
            .cloned()
            .collect();
        if ordered(current) != ordered(expected.to_vec()) {
            return Err(Code::Conflict);
        }
        if desired
            .iter()
            .any(|want| all.iter().any(|g| g.id == want.id))
        {
            return Err(Code::InvalidInput);
        }
        Ok(())
    }
    fn item_projection(row: &Json) -> Result<String> {
        let id = uuid(string(row, "id")?)?;
        let field = row.present("field").map(Json::str).transpose()?;
        let all = grants(row, "grants")?;
        let time = number(row, "time")?;
        let related: Vec<_> = all.iter().filter(|g| g.item_ids.contains(&id)).collect();
        let active: Vec<_> = related
            .iter()
            .copied()
            .filter(|g| g.valid_at(time))
            .collect();
        let first = active.first().copied();
        let external = related.iter().any(|g| {
            g.item_ids.len() != 1 || g.fields.len() != 1 || Some(g.fields[0].as_str()) != field
        }) || first.is_some_and(|g| {
            active
                .iter()
                .any(|a| a.approval != g.approval || a.expires_at != g.expires_at)
        });
        let editable = first.filter(|_| !external);
        let agents = if editable.is_some() && active.iter().all(|a| a.audience == Audience::Exact) {
            active
                .iter()
                .map(|g| &g.agent)
                .collect::<std::collections::BTreeSet<_>>()
        } else {
            Default::default()
        };
        Ok(encode_object(vec![
            ("enabled".into(), first.is_some().to_string()),
            ("external".into(), external.to_string()),
            (
                "approval".into(),
                editable
                    .map_or(true, |g| g.approval == Approval::OnUse)
                    .to_string(),
            ),
            (
                "expires".into(),
                editable
                    .and_then(|g| g.expires_at)
                    .map_or("null".into(), json::encode_double_exact),
            ),
            (
                "agents".into(),
                encode_array(agents.into_iter().map(|a| encode_string(a))),
            ),
        ]))
    }
    fn item_targets(row: &Json) -> Result<String> {
        match (row.get("external"), row.get("enabled")) {
            (Some(Json::Bool(true)), _) => return Err(Code::Unsupported),
            (Some(Json::Bool(false)), Some(Json::Bool(false))) => return Ok("[]".into()),
            (Some(Json::Bool(false)), Some(Json::Bool(true))) => (),
            _ => return Err(Code::InvalidInput),
        }
        row.present("field").ok_or(Code::Unsupported)?.str()?;
        let names = row
            .get("agents")
            .ok_or(Code::InvalidInput)?
            .array()?
            .iter()
            .map(Json::str)
            .collect::<Result<std::collections::BTreeSet<_>>>()?;
        if names.len() > 32 || names.iter().any(|name| !valid_agent(name.as_bytes())) {
            return Err(Code::InvalidInput);
        }
        if names.is_empty() {
            return Ok("[null]".into());
        }
        Ok(encode_array(names.into_iter().map(encode_string)))
    }
    pub fn run(operation: u32, input: &[u8]) -> Result<Option<String>> {
        if operation == OP_LOCK_REASON {
            return Ok(Some(
                lock_reason(std::str::from_utf8(input).map_err(|_| Code::InvalidInput)?).to_owned(),
            ));
        }
        let json = json::parse(input)?;
        Ok(Some(match operation {
            95 => item_targets(&json)?,
            92 => item_projection(&json)?,
            93 => replacement(&json, false)?,
            94 => replacement(&json, true)?,
            OP_GRANT_DECODE => Grant::from_json(&json)?.encode(),
            OP_GRANT_VALID => exact_grant(&json)?
                .valid_at(number(&json, "time")?)
                .to_string(),
            OP_GRANT_NEW => {
                let list = |key| -> Result<Vec<String>> {
                    json.get(key)
                        .ok_or(Code::InvalidInput)?
                        .array()?
                        .iter()
                        .map(|v| Ok(v.str()?.to_owned()))
                        .collect()
                };
                let agent = json.present("agent").map(Json::str).transpose()?;
                let audience = match string(&json, "audience")? {
                    "exact" => Audience::Exact,
                    "anyAgent" => Audience::AnyAgent,
                    _ => return Err(Code::InvalidInput),
                };
                let lifetime = match string(&json, "lifetime")? {
                    "temporary" => Lifetime::Temporary,
                    "extended" => Lifetime::Extended,
                    "untilRevoked" => Lifetime::UntilRevoked,
                    _ => return Err(Code::InvalidInput),
                };
                let approval = match string(&json, "approval")? {
                    "automatic" => Approval::Automatic,
                    "onUse" => Approval::OnUse,
                    _ => return Err(Code::InvalidInput),
                };
                let grant = Grant::new(
                    string(&json, "id")?,
                    agent,
                    audience,
                    lifetime,
                    approval,
                    list("itemIDs")?,
                    list("fields")?,
                    optional_number(&json, "expiresAt")?,
                    number(&json, "now")?,
                )?;
                grant.version.to_string()
            }
            OP_PERMITTED => {
                let all = grants(&json, "grants")?;
                indexes(
                    &all,
                    permitted(&all, string(&json, "agent")?, number(&json, "time")?)?,
                )
            }
            OP_VISIBLE => {
                let all = grants(&json, "grants")?;
                let summaries = json
                    .get("summaries")
                    .ok_or(Code::InvalidInput)?
                    .array()?
                    .iter()
                    .map(|s| {
                        Ok((
                            uuid(string(s, "id")?)?,
                            parse_category(string(s, "category")?)?,
                        ))
                    })
                    .collect::<Result<Vec<_>>>()?;
                encode_array(
                    visible(
                        &all,
                        string(&json, "agent")?,
                        number(&json, "time")?,
                        &summaries,
                    )?
                    .iter()
                    .map(|i| encode_string(i)),
                )
            }
            OP_READ_GRANT => {
                let all = grants(&json, "grants")?;
                let chosen = select_read_grant(
                    &all,
                    string(&json, "agent")?,
                    number(&json, "time")?,
                    &uuid(string(&json, "item")?)?,
                    string(&json, "field")?,
                )?;
                indexes(&all, chosen)
            }
            OP_DISCLOSURE => {
                let authorized = exact_grant(json.get("authorized").ok_or(Code::InvalidInput)?)?;
                let current = grants(&json, "current")?;
                disclosure_allowed(
                    &authorized,
                    &current,
                    string(&json, "agent")?,
                    number(&json, "time")?,
                    parse_category(string(&json, "category")?)?,
                    field_type(string(&json, "fieldType")?)?,
                    matches!(json.get("system"), Some(Json::Bool(true))),
                )?
                .to_string()
            }
            OP_PREVIEW => {
                let fields = json
                    .get("fields")
                    .ok_or(Code::InvalidInput)?
                    .array()?
                    .iter()
                    .map(|f| Ok(f.str()?.to_owned()))
                    .collect::<Result<Vec<_>>>()?;
                let item_fields = json
                    .get("itemFields")
                    .ok_or(Code::InvalidInput)?
                    .array()?
                    .iter()
                    .map(|row| {
                        let pair = row.array()?;
                        Ok((
                            pair.first().ok_or(Code::InvalidInput)?.str()?.to_owned(),
                            field_type(pair.get(1).ok_or(Code::InvalidInput)?.str()?)?,
                        ))
                    })
                    .collect::<Result<Vec<_>>>()?;
                preview_allows(
                    &fields,
                    parse_category(string(&json, "category")?)?,
                    matches!(json.get("system"), Some(Json::Bool(true))),
                    &item_fields,
                )
                .to_string()
            }
            OP_REVOCATION_PLAN => {
                let all: Vec<Grant> = json
                    .get("grants")
                    .ok_or(Code::InvalidInput)?
                    .array()?
                    .iter()
                    .map(Grant::from_json)
                    .collect::<Result<_>>()?;
                let plan = revocation_plan(string(&json, "agent")?, &all)?;
                encode_object(vec![
                    (
                        "grantIDs".into(),
                        encode_array(plan.grant_ids.iter().map(|i| encode_string(i))),
                    ),
                    (
                        "sharedGrantIDs".into(),
                        encode_array(plan.shared_ids.iter().map(|i| encode_string(i))),
                    ),
                    ("revision".into(), encode_string(&plan.revision)),
                ])
            }
            OP_LIMITER => {
                let mut limiter = ApprovalLimiter {
                    last: number(&json, "last")?,
                    times: json
                        .get("times")
                        .ok_or(Code::InvalidInput)?
                        .array()?
                        .iter()
                        .map(|t| t.double())
                        .collect::<Result<_>>()?,
                };
                limiter.reserve(number(&json, "uptime")?)?;
                encode_object(vec![
                    ("last".into(), json::encode_double_exact(limiter.last)),
                    (
                        "times".into(),
                        encode_array(limiter.times.iter().map(|t| json::encode_double_exact(*t))),
                    ),
                ])
            }
            OP_AUTH_TIME => json::encode_double_exact(authorization_time(
                number(&json, "latest")?,
                number(&json, "now")?,
                number(&json, "startedAt")?,
                number(&json, "startedUptime")?,
                number(&json, "uptime")?,
            )),
            OP_SESSION_EXPIRY => session_expiry(
                number(&json, "unlockedAt")?,
                number(&json, "lastActivity")?,
                number(&json, "now")?,
                number(&json, "idle")?,
                number(&json, "lifetime")?,
            )
            .unwrap_or("")
            .to_owned(),
            OP_SESSION_LIMITS => {
                session_limits_valid(number(&json, "idle")?, number(&json, "lifetime")?).to_string()
            }
            OP_AUDIT_DIGEST => audit_digest(
                &AuditEvent::from_json(json.get("event").ok_or(Code::InvalidInput)?)?,
                string(&json, "previous")?,
            ),
            OP_AUDIT_QUERY => {
                let q = json.get("query").ok_or(Code::InvalidInput)?;
                let query = AuditQuery {
                    actor: q
                        .present("actor")
                        .map(|v| Ok::<_, Code>(v.str()?.to_owned()))
                        .transpose()?,
                    item_id: q.present("itemID").map(|v| uuid(v.str()?)).transpose()?,
                    outcome: q
                        .present("outcome")
                        .map(|v| Ok::<_, Code>(v.str()?.to_owned()))
                        .transpose()?,
                    since: optional_number(q, "since")?,
                    until: optional_number(q, "until")?,
                    limit: q.get("limit").ok_or(Code::InvalidInput)?.int()?,
                };
                query.validate()?;
                let events = json.get("events").ok_or(Code::InvalidInput)?.array()?;
                encode_array(
                    events
                        .iter()
                        .map(|row| {
                            let mut event =
                                AuditEvent::from_json(row.get("event").ok_or(Code::InvalidInput)?)?;
                            event.time = optional_number(row, "time")?.unwrap_or(event.time);
                            Ok(query.matches(&event).to_string())
                        })
                        .collect::<Result<Vec<_>>>()?,
                )
            }
            _ => return Ok(None),
        }))
    }
}

#[cfg(test)]
mod tests {
    use super::abi::*;
    use super::*;
    use crate::record::ffi::{chain_engine_record, STATUS_OK};

    const GRANT: &str = r#"{"id":"00000000-0000-4000-8000-000000000000","agent":"synthetic-agent","itemIDs":["6F9619FF-8B86-D011-B42D-00C04FC964FF"],"fields":["username"],"issuedAt":"2026-01-02T03:04:05Z","expiresAt":"2026-01-02T04:04:05Z"}"#;

    fn call(op: u32, input: &str) -> (u32, String) {
        let mut output = vec![0u8; 4096];
        let mut length = 0;
        let status = unsafe {
            chain_engine_record(
                op,
                input.as_ptr(),
                input.len(),
                output.as_mut_ptr(),
                output.len(),
                &mut length,
            )
        };
        (
            status,
            String::from_utf8_lossy(&output[..length]).into_owned(),
        )
    }

    #[test]
    fn exact_times_decide_validity_at_subsecond_boundaries() {
        let request = |expires: f64, time: f64| {
            format!(
                r#"{{"grant":{GRANT},"issuedAt":1767323045.25,"expiresAt":{expires},"time":{time}}}"#
            )
        };
        assert_eq!(
            call(OP_GRANT_VALID, &request(1_767_326_645.5, 1_767_326_645.4)),
            (STATUS_OK, "true".into())
        );
        assert_eq!(
            call(OP_GRANT_VALID, &request(1_767_326_645.5, 1_767_326_645.5)),
            (STATUS_OK, "false".into())
        );
        // Issued in the future relative to the decision time: denied.
        assert_eq!(
            call(OP_GRANT_VALID, &request(1_767_326_645.5, 1_767_323_045.2)),
            (STATUS_OK, "false".into())
        );
    }

    #[test]
    fn default_deny_and_error_statuses() {
        assert_eq!(
            call(
                OP_PERMITTED,
                &format!(
                    r#"{{"grants":[{{"grant":{GRANT}}}],"agent":"bad agent","time":1767323046}}"#
                )
            )
            .0,
            16 + 5
        );
        assert_eq!(
            call(
                OP_PERMITTED,
                &format!(
                    r#"{{"grants":[{{"grant":{GRANT}}}],"agent":"other-agent","time":1767323046}}"#
                )
            )
            .1,
            "[]"
        );
        assert_eq!(call(OP_READ_GRANT, &format!(r#"{{"grants":[{{"grant":{GRANT}}}],"agent":"synthetic-agent","time":1767323046,"item":"00000000-0000-0000-0000-000000000003","field":"username"}}"#)).1, "[]");
        assert_eq!(call(OP_GRANT_DECODE, r#"{"id":"x"}"#).0, 16);
        let mut limiter = ApprovalLimiter::default();
        for _ in 0..5 {
            limiter.reserve(10.0).unwrap();
        }
        assert_eq!(limiter.reserve(69.9), Err(Code::RateLimited));
        assert!(limiter.reserve(70.0).is_ok());
        assert_eq!(
            call(
                OP_LIMITER,
                r#"{"last":10,"times":[10,10,10,10,10],"uptime":11}"#
            )
            .0,
            16 + 6
        );
        assert_eq!(
            call(OP_LOCK_REASON, "unknown"),
            (STATUS_OK, "client".into())
        );
        assert_eq!(call(99, "{}").0, 1);
    }

    #[test]
    fn audit_chain_detects_damage() {
        let event = r#"{"id":"00000000-1111-4111-8111-111111111111","time":"2026-01-02T03:04:05Z","actor":"human","operation":"read","outcome":"started","requestID":"00000000-2222-4222-8222-222222222222"}"#;
        let parsed = AuditEvent::from_json(&json::parse(event.as_bytes()).unwrap()).unwrap();
        let first = audit_digest(&parsed, AUDIT_GENESIS);
        let line = format!(
            r#"{{"version":1,"event":{event},"previousHash":"{AUDIT_GENESIS}","hash":"{first}"}}"#
        );
        assert_eq!(
            verify_audit_chain(&[line.as_bytes()], AUDIT_GENESIS),
            Ok(first.clone())
        );
        let future = line.replace("\"version\":1", "\"version\":2");
        assert!(verify_audit_chain(&[future.as_bytes()], AUDIT_GENESIS).is_err());
        let tampered = line.replace("\"read\"", "\"delete\"");
        assert_eq!(
            verify_audit_chain(&[tampered.as_bytes()], AUDIT_GENESIS),
            Err(Code::Conflict)
        );
        assert_eq!(
            verify_audit_chain(&[line.as_bytes()], &first),
            Err(Code::Conflict)
        );
    }
}
