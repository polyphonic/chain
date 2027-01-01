//! Sans-I/O MCP stdio server core (tools subset of MCP 2025-06-18/2025-11-25).
//!
//! The host owns file descriptors, buffering, native custody and audit; this
//! module owns the protocol contract: frame classification, request
//! validation, the initialization state machine, the default three-tool surface,
//! tool-call and frame budgets, argument restrictions and response encoding.
//! There is no tool for grant mutation, shell execution or Keychain search, and
//! errors never echo arguments or dependency messages.
use crate::policy::{valid_agent, Category};
use crate::record::json::{self, Json};
use crate::record::{category_name, parse_category, text, uuid, Code, Result};
use std::collections::HashSet;

pub const MAXIMUM_REQUEST_BYTES: usize = 1_048_576;
pub const MAXIMUM_RESPONSE_BYTES: usize = 1_048_576;
pub const TOOL_BUDGET: f64 = 20.0;
pub const FRAME_BUDGET: f64 = 128.0;
pub const FRAME_REFILL_PER_SECOND: f64 = 64.0;
const SERVER_VERSION: &str = "0.5.0-beta.2";
const SCOPED_READ: &str = "chain/scoped-read";
const INSTRUCTIONS: &str = "This server is bound to one vault and one agent. Only active owner grants permit reads. On-use grants require fresh owner approval. Never ask for broader access through tool input.";
const WINDOWS_IMPORTS: &str = "KeePass accepts files and keys up to 16 MiB each.";
const DISCOVERY: &str = "Use chain_list with limit and includeFields=true to find granted fields. Pass the item's id and one fieldScopes[].name as the field to chain_read. Use chain_audit for your receipts.";
pub const TOOLS: [&str; 3] = ["chain_list", "chain_read", "chain_audit"];
const COMMIT: &str = "chain_git_commit";
// The launcher selects one profile. No strings from a client's initialization
// frame or from a vault record are ever put into a tool definition.
pub const PASS_TOOLS: &[(&str, &str)] = &[
    ("chainpass_aws_identity", "Ask the owner to check one AWS profile with STS. Returns only the account number."),
    ("chainpass_https_basic", "Ask the owner to check a protected HTTPS site with Basic authentication. No browser session is created."),
    ("chainpass_vercel_project", "Ask the owner to verify access to one Vercel project."),
    ("chainpass_neon_project", "Ask the owner to verify access to one Neon project."),
    ("chainpass_gcp_project", "Ask the owner to verify access to one Google Cloud project."),
];

fn pass_tool(json: &Json) -> Result<Option<&'static str>> {
    let Some(value) = json.present("passTool") else {
        return Ok(None);
    };
    let name = value.str()?;
    PASS_TOOLS
        .iter()
        .find(|(tool, _)| *tool == name)
        .map(|(tool, _)| Some(*tool))
        .ok_or(Code::InvalidInput)
}

pub(crate) fn commit_subject(message: &str) -> bool {
    !message.is_empty()
        && message.len() <= 120
        && message.trim() == message
        && !message.chars().any(char::is_control)
}

/// `MCPRequestID`: strings up to 256 bytes, or exact integers within ±2^53-1.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum RequestId {
    Text(String),
    Number(i64),
}
impl RequestId {
    pub fn parse(json: &Json) -> Option<RequestId> {
        match json {
            Json::String(text) if text.len() <= 256 => Some(RequestId::Text(text.clone())),
            Json::Number(lexeme) => {
                let value: f64 = lexeme.parse().ok()?;
                (value.is_finite()
                    && value.abs() <= 9_007_199_254_740_991.0
                    && value.trunc() == value)
                    .then_some(RequestId::Number(value as i64))
            }
            _ => None,
        }
    }
    pub fn encode(&self) -> String {
        match self {
            RequestId::Text(text) => serialize_string(text),
            RequestId::Number(value) => value.to_string(),
        }
    }
}

/// Foundation `JSONSerialization` string form: slashes and controls escaped.
pub fn serialize_string(value: &str) -> String {
    let mut out = String::from("\"");
    for c in value.chars() {
        match c {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '/' => out.push_str("\\/"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            '\u{8}' => out.push_str("\\b"),
            '\u{C}' => out.push_str("\\f"),
            c if (c as u32) < 0x20 => out.push_str(&format!("\\u{:04x}", c as u32)),
            c => out.push(c),
        }
    }
    out.push('"');
    out
}
/// `JSONSerialization` with `.sortedKeys` for Chain's ASCII protocol keys.
pub fn serialize(value: &Json) -> String {
    match value {
        Json::Null => "null".into(),
        Json::Bool(v) => v.to_string(),
        Json::Number(lexeme) => match json::integral(lexeme) {
            Some(v) => v.to_string(),
            None => lexeme
                .parse::<f64>()
                .map(json::encode_double)
                .unwrap_or_else(|_| "0".into()),
        },
        Json::String(v) => serialize_string(v),
        Json::Unpaired => "\"\"".into(),
        Json::Array(rows) => format!(
            "[{}]",
            rows.iter().map(serialize).collect::<Vec<_>>().join(",")
        ),
        Json::Object(rows) => {
            let mut rows: Vec<&(String, Json)> = rows.iter().collect();
            rows.sort_by(|a, b| {
                a.0.to_ascii_lowercase()
                    .cmp(&b.0.to_ascii_lowercase())
                    .then_with(|| a.0.cmp(&b.0))
            });
            let parts: Vec<String> = rows
                .iter()
                .map(|(k, v)| format!("{}:{}", serialize_string(k), serialize(v)))
                .collect();
            format!("{{{}}}", parts.join(","))
        }
    }
}
fn object(members: &[(&str, String)]) -> String {
    let mut members: Vec<&(&str, String)> = members.iter().collect();
    members.sort_by(|a, b| {
        a.0.to_ascii_lowercase()
            .cmp(&b.0.to_ascii_lowercase())
            .then_with(|| a.0.cmp(b.0))
    });
    let parts: Vec<String> = members
        .iter()
        .map(|(k, v)| format!("{}:{}", serialize_string(k), v))
        .collect();
    format!("{{{}}}", parts.join(","))
}

/// A token bucket over monotonic uptime that never moves backwards.
pub fn refill(budget: f64, last: f64, now: f64, rate: f64, capacity: f64) -> (f64, f64) {
    let time = last.max(now);
    ((budget + (time - last) * rate).min(capacity), time)
}

/// Transport classification for one newline-delimited frame.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Frame {
    Request {
        id: Option<RequestId>,
        method: Option<String>,
    },
    /// `notifications/cancelled` for a valid request ID (never queued).
    Cancel(RequestId),
    /// A malformed cancellation notification: ignored, never queued.
    Ignored,
}
// MCP requires scalar-valid strings and finite numbers everywhere in a frame;
// the Swift host validates its complete JSONSerialization result too.
// The shared record decoder intentionally models JSONDecoder's
// different behavior for unused values, so keep this stricter boundary local.
fn parse_wire_json(data: &[u8]) -> Result<Json> {
    fn supported(value: &Json) -> bool {
        match value {
            Json::Unpaired => false,
            Json::Number(number) => number.parse::<f64>().is_ok_and(f64::is_finite),
            Json::Array(values) => values.iter().all(supported),
            Json::Object(values) => values.iter().all(|(_, value)| supported(value)),
            _ => true,
        }
    }
    // The shared parser already bounds bytes, nesting and keys. Check every
    // value before classifying cancellation or advancing the protocol state.
    let value = json::parse(data)?;
    if !supported(&value) {
        return Err(Code::InvalidInput);
    }
    Ok(value)
}

pub fn classify(frame: &[u8]) -> Frame {
    let parsed = parse_wire_json(frame)
        .ok()
        .filter(|v| matches!(v, Json::Object(_)));
    let valid = parsed
        .as_ref()
        .and_then(|v| v.get("jsonrpc"))
        .is_some_and(|v| matches!(v, Json::String(s) if s == "2.0"));
    let method = if valid {
        parsed
            .as_ref()
            .and_then(|v| v.get("method"))
            .and_then(|m| m.str().ok())
            .map(str::to_owned)
    } else {
        None
    };
    let object = parsed.as_ref();
    if method.as_deref() == Some("notifications/cancelled")
        && object.and_then(|o| o.get("id")).is_none()
    {
        let params = object
            .and_then(|o| o.get("params"))
            .filter(|p| matches!(p, Json::Object(_)));
        let reason_ok = params.is_some_and(|p| p.get("reason").is_none_or_string());
        return match params
            .and_then(|p| p.get("requestId"))
            .and_then(RequestId::parse)
        {
            Some(id) if reason_ok => Frame::Cancel(id),
            _ => Frame::Ignored,
        };
    }
    let id = if valid {
        object.and_then(|o| o.get("id")).and_then(RequestId::parse)
    } else {
        None
    };
    Frame::Request { id, method }
}
trait OptionalString {
    fn is_none_or_string(&self) -> bool;
}
impl OptionalString for Option<&Json> {
    fn is_none_or_string(&self) -> bool {
        matches!(self, None | Some(Json::String(_)))
    }
}

/// Server state carried by the host between frames.
#[derive(Clone, Debug, PartialEq)]
pub struct State {
    pub initialized: bool,
    pub ready: bool,
    scoped_read: bool,
    // Set by the trusted launcher only. Never negotiated from a client frame.
    git_only: bool,
    pass_tool: Option<&'static str>,
    pub tool_budget: f64,
    pub last_tool_time: f64,
}
impl State {
    /// The launcher has a separate owner channel for staged Git commits.
    /// A client cannot enter or leave this profile through negotiation.
    pub fn git_only(agent: &str, uptime: f64) -> Result<Self> {
        let mut state = Self::new(agent, uptime)?;
        state.git_only = true;
        Ok(state)
    }

    /// A launcher may restrict the connection even if the host omitted the profile.
    pub fn read_only(agent: &str, uptime: f64) -> Result<State> {
        let mut state = Self::new(agent, uptime)?;
        state.scoped_read = true;
        Ok(state)
    }
    pub fn new(agent: &str, uptime: f64) -> Result<State> {
        if !valid_agent(agent.as_bytes()) {
            return Err(Code::InvalidInput);
        }
        Ok(State {
            initialized: false,
            ready: false,
            scoped_read: false,
            git_only: false,
            pass_tool: None,
            tool_budget: TOOL_BUDGET,
            last_tool_time: uptime,
        })
    }
}

/// A validated tool call the host performs through its access controller.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Call {
    List {
        search: Option<String>,
        category: Option<Category>,
        limit: Option<usize>,
        cursor: Option<String>,
        include_fields: bool,
    },
    Read {
        item: String,
        field: String,
    },
    Audit,
    Chainpass(&'static str),
    GitCommit {
        message: String,
    },
}
#[derive(Clone, Debug, PartialEq)]
pub enum Step {
    /// A notification: never answered and never performs a tool call.
    Silent,
    Reply(String),
    /// The host checkpoints, then calls [`start_tool`] with these raw parts.
    Tool {
        id: RequestId,
        name: String,
        arguments: Json,
    },
}

fn error(id: Option<&RequestId>, code: i32, message: &str) -> String {
    let id = id.map_or_else(|| "null".to_owned(), RequestId::encode);
    object(&[
        ("jsonrpc", serialize_string("2.0")),
        ("id", id),
        (
            "error",
            object(&[
                ("code", code.to_string()),
                ("message", serialize_string(message)),
            ]),
        ),
    ])
}
fn result(id: &RequestId, value: String) -> String {
    object(&[
        ("jsonrpc", serialize_string("2.0")),
        ("id", id.encode()),
        ("result", value),
    ])
}
/// Every Swift `ChainError` raw value; anything else is reported as `operationFailed`.
pub const ERROR_CODES: [&str; 18] = [
    "invalidInput",
    "notFound",
    "denied",
    "expired",
    "storageFailure",
    "auditFailure",
    "authenticationRequired",
    "unsupported",
    "dependencyMissing",
    "conflict",
    "processFailed",
    "vaultNotInitialized",
    "terminalRequired",
    "cancelled",
    "confirmationMismatch",
    "syncUnavailable",
    "localCustodyUnsupported",
    "rateLimited",
];
/// The redacted `isError` result for a failed tool call. Only a known error
/// code is ever written; arguments and dependency messages never are.
pub fn tool_error_named(id: &RequestId, code: &str) -> String {
    tool_failure(id, code, None)
}
fn tool_failure(id: &RequestId, code: &str, tool: Option<&str>) -> String {
    let code = if ERROR_CODES.contains(&code) {
        code
    } else {
        "operationFailed"
    };
    let text = object(&[
        ("type", serialize_string("text")),
        ("text", serialize_string(code)),
    ]);
    let (retry, message) = match code {
        _ if PASS_TOOLS.iter().any(|(name, _)| Some(*name) == tool) => ("ownerReview", "Stop. Ask the owner to check the connection and activity before a new request. Never request the credential or retry automatically."),
        "invalidInput" if tool == Some(COMMIT) => ("correctInput", "Send only message: one nonempty line of at most 120 UTF-8 bytes, without surrounding spaces or control characters."),
        "invalidInput" if tool == Some("chain_read") => ("correctInput", "Send only the item UUID as id and the exact granted field name as field."),
        "invalidInput" if tool == Some("chain_audit") => ("correctInput", "Send an empty arguments object: {}."),
        "invalidInput" if tool == Some("chain_list") => ("correctInput", "Check search and category. Use limit 1-100 with cursor or includeFields. Keep the original filters when paging."),
        "denied" | "expired" if tool == Some(COMMIT) => ("ownerReview", "Ask the owner to check device and vault access and both Git approvals. Do not repeat the request automatically."),
        "cancelled" if tool == Some(COMMIT) => ("explicitRequest", "Cancelled. Check git log -1 and git status before requesting another commit."),
        _ if tool == Some(COMMIT) && !matches!(code, "authenticationRequired" | "rateLimited") => ("ownerReview", "Git may have committed. Check git log -1 and git status, then ask the owner to verify the repository and signing link. Do not retry automatically."),
        "denied" | "expired" => ("ownerReview", "Permission may be missing, expired or revoked. Ask the owner to review the existing scope; do not request broader access."),
        "authenticationRequired" => ("ownerAuthentication", "Owner authentication is required. Wait for an explicit owner action; do not loop approval prompts."),
        "rateLimited" => ("backoff", "Wait at least 60 seconds before retrying. A new request must still pass permission and approval checks."),
        "conflict" | "notFound" => ("refresh", "Refresh permitted metadata and select the field again. A new read may require fresh owner approval."),
        "invalidInput" => ("correctInput", "Check the tool schema and bounds; reduce the page size or narrow filters if needed. Do not expand permission scope."),
        "cancelled" => ("explicitRequest", "The operation was cancelled. Retry only after a new explicit request."),
        "auditFailure" | "storageFailure" => ("ownerReview", "Ask the owner to check vault access, free disk space and audit history. Do not retry automatically."),
        "syncUnavailable" | "dependencyMissing" | "vaultNotInitialized" => ("ownerReview", "Ask the owner to check the installed host and selected vault with chain doctor and chain vault list."),
        _ => ("ownerReview", "Ask the owner to check the connection and vault status. Do not retry automatically."),
    };
    let mut guidance = vec![
        ("code", serialize_string(code)),
        ("retry", serialize_string(retry)),
        ("message", serialize_string(message)),
    ];
    if code == "rateLimited" {
        guidance.push(("retryAfterSeconds", "60".into()));
    }
    result(
        id,
        object(&[
            ("isError", "true".into()),
            ("content", format!("[{text}]")),
            ("structuredContent", object(&[("error", object(&guidance))])),
        ]),
    )
}
pub fn tool_error(id: &RequestId, code: Code) -> String {
    tool_error_named(id, code.as_str())
}
pub fn tool_call_error(id: &RequestId, code: Code, name: &str) -> String {
    tool_failure(id, code.as_str(), Some(name))
}
fn content(id: &RequestId, payload: &str) -> Result<String> {
    if payload.len() > MAXIMUM_RESPONSE_BYTES / 2 {
        return Err(Code::InvalidInput);
    }
    Ok(result(
        id,
        object(&[(
            "content",
            format!(
                "[{}]",
                object(&[
                    ("type", serialize_string("text")),
                    ("text", serialize_string(payload))
                ])
            ),
        )]),
    ))
}

fn tools(state: &State) -> String {
    if let Some(name) = state.pass_tool {
        let description = PASS_TOOLS.iter().find(|(n, _)| *n == name).unwrap().1;
        return format!(
            r#"{{"tools":[{{"name":"{name}","description":{},"annotations":{{"readOnlyHint":true,"openWorldHint":true,"idempotentHint":false}},"inputSchema":{{"type":"object","properties":{{}},"additionalProperties":false}}}}]}}"#,
            serialize_string(description)
        );
    }
    if state.git_only {
        return r#"{"tools":[{"name":"chain_git_commit","description":"Request one owner-approved signed commit of staged changes in the configured repository. Git runs local hooks. Check history before retrying a failure.","annotations":{"readOnlyHint":false,"destructiveHint":true,"idempotentHint":false,"openWorldHint":true},"inputSchema":{"type":"object","properties":{"message":{"type":"string","minLength":1,"maxLength":120}},"required":["message"],"additionalProperties":false}}]}"#.into();
    }
    let annotations = object(&[
        ("readOnlyHint", "false".into()),
        ("destructiveHint", "false".into()),
        ("idempotentHint", "false".into()),
        ("openWorldHint", "false".into()),
    ]);
    let categories: Vec<String> = [
        Category::Login,
        Category::Secret,
        Category::ApiKey,
        Category::SecureNote,
        Category::Card,
        Category::WalletRecovery,
        Category::Totp,
        Category::EnvironmentKey,
        Category::VaultPassword,
        Category::Wifi,
        Category::RecoveryCode,
        Category::Deleted,
        Category::Passkey,

        Category::LoyaltyCard,
        Category::DriversLicense,
        Category::IdentityDocument,
        Category::Passport,
        Category::BankAccount,
        Category::ServerConnection,
        Category::DatabaseConnection,
        Category::SoftwareLicense,
    ]
    .iter()
    .map(|c| serialize_string(category_name(*c)))
    .collect();
    let schema = |properties: String, required: Option<&str>| {
        let mut members = vec![
            ("type", serialize_string("object")),
            ("properties", properties),
            ("additionalProperties", "false".into()),
        ];
        if let Some(required) = required {
            members.push(("required", required.into()));
        }
        object(&members)
    };
    let list = object(&[
        ("name", serialize_string("chain_list")),
        ("annotations", annotations.clone()),
        ("description", serialize_string("Find items granted to this agent in this vault. Search matches titles. Set limit (1-100) for pages and pass nextCursor as cursor. With limit and includeFields=true, each item includes fieldScopes with granted names, types, approval and expiry, never values. Appends audit receipts.")),
        ("inputSchema", schema(object(&[
            ("search", object(&[("type", serialize_string("string")), ("maxLength", "256".into())])),
            ("category", object(&[("type", serialize_string("string")), ("enum", format!("[{}]", categories.join(",")))])),
            ("limit", object(&[("type", serialize_string("integer")), ("minimum", "1".into()), ("maximum", "100".into())])),
            ("cursor", object(&[("type", serialize_string("string")), ("format", serialize_string("uuid"))])),
            ("includeFields", object(&[("type", serialize_string("boolean"))])),
        ]), None)),
    ]);
    let read = object(&[
        ("name", serialize_string("chain_read")),
        ("annotations", annotations.clone()),
        ("description", serialize_string("Read one granted field by item id and exact field name. Rechecks permission and may request native owner approval. Returns JSON with a value field in text content. The host or model may log the secret. Appends audit receipts.")),
        ("inputSchema", schema(object(&[
            ("id", object(&[("type", serialize_string("string")), ("format", serialize_string("uuid"))])),
            ("field", object(&[("type", serialize_string("string")), ("minLength", "1".into()), ("maxLength", "64".into())])),
        ]), Some("[\"id\",\"field\"]"))),
    ]);
    if state.scoped_read {
        return object(&[("tools", format!("[{read}]"))]);
    }
    let audit = object(&[
        ("name", serialize_string("chain_audit")),
        ("annotations", annotations),
        (
            "description",
            serialize_string(
                "Read this agent's recent audit receipts. Appends receipts for this query.",
            ),
        ),
        ("inputSchema", schema("{}".into(), None)),
    ]);
    object(&[("tools", format!("[{list},{read},{audit}]"))])
}

fn keys_subset(json: &Json, allowed: &[&str]) -> bool {
    json.object()
        .is_ok_and(|rows| rows.iter().all(|(k, _)| allowed.contains(&k.as_str())))
}

/// `MCPServer.handle` up to the tool dispatch point.
pub fn handle(state: &mut State, data: &[u8]) -> Step {
    dispatch(state, data, false)
}

/// The portable CLI supplies host-specific import guidance. The Swift ABI and
/// shared protocol fixtures keep the original server's exact response bytes.
pub fn handle_portable(state: &mut State, data: &[u8]) -> Step {
    dispatch(state, data, cfg!(windows))
}

fn dispatch(state: &mut State, data: &[u8], windows: bool) -> Step {
    if data.len() > MAXIMUM_REQUEST_BYTES {
        return Step::Reply(error(None, -32600, "Request too large"));
    }
    let Ok(request) = parse_wire_json(data) else {
        return Step::Reply(error(None, -32700, "Parse error"));
    };
    let method = match (&request, request.get("jsonrpc"), request.get("method")) {
        (Json::Object(_), Some(Json::String(v)), Some(Json::String(m))) if v == "2.0" => m.clone(),
        _ => return Step::Reply(error(None, -32600, "Invalid request")),
    };
    let raw_id = request.get("id");
    if raw_id.is_some_and(|id| RequestId::parse(id).is_none()) {
        return Step::Reply(error(None, -32600, "Invalid id"));
    }
    let Some(id) = raw_id.and_then(RequestId::parse) else {
        let params_ok = matches!(request.get("params"), None | Some(Json::Object(_)));
        if state.initialized && method == "notifications/initialized" && params_ok {
            state.ready = true;
        }
        return Step::Silent;
    };
    let params = match request.get("params") {
        None => Json::Object(vec![]),
        Some(p @ Json::Object(_)) => p.clone(),
        Some(_) => return Step::Reply(error(Some(&id), -32602, "Invalid params")),
    };
    match method.as_str() {
        "initialize" => {
            let client = params.get("clientInfo");
            let valid = !state.initialized
                && matches!(params.get("protocolVersion"), Some(Json::String(_)))
                && client.is_some_and(|c| {
                    matches!(c, Json::Object(_))
                        && matches!(c.get("name"), Some(Json::String(_)))
                        && matches!(c.get("version"), Some(Json::String(_)))
                })
                && matches!(params.get("capabilities"), Some(Json::Object(_)));
            if !valid {
                return Step::Reply(error(Some(&id), -32602, "Invalid initialization"));
            }
            let mut capabilities = vec![("tools", object(&[("listChanged", "false".into())]))];
            if let Some(profile) = params
                .get("capabilities")
                .and_then(|caps| caps.get("experimental"))
                .and_then(|experimental| experimental.get(SCOPED_READ))
            {
                if state.git_only
                    || state.pass_tool.is_some()
                    || !keys_subset(profile, &["version"])
                    || profile.get("version").and_then(|v| v.str().ok()) != Some("1")
                {
                    return Step::Reply(error(
                        Some(&id),
                        -32602,
                        "Unsupported scoped-read version",
                    ));
                }
                capabilities.push((
                    "experimental",
                    object(&[(SCOPED_READ, object(&[("version", serialize_string("1"))]))]),
                ));
                state.scoped_read = true;
            }
            state.initialized = true;
            let requested = params
                .get("protocolVersion")
                .and_then(|v| v.str().ok())
                .unwrap_or_default();
            let version = if ["2025-06-18", "2025-11-25"].contains(&requested) {
                requested
            } else {
                "2025-11-25"
            };
            let instructions = if let Some(tool) = state.pass_tool {
                format!("Call {tool} once with {{}} only when requested. The owner must approve each use. Never ask for a credential or retry automatically.")
            } else if state.git_only {
                "Use chain_git_commit to request a signed commit of staged changes. Only a short single-line message is accepted. The owner must approve each request.".into()
            } else {
                let usage = if state.scoped_read {
                    "Use chain_read with the supplied item id and exact field name."
                } else {
                    DISCOVERY
                };
                let limits = if windows {
                    WINDOWS_IMPORTS
                } else {
                    "Keychain up to 16 KiB (16,384 bytes), KeePass up to 16 MiB per file."
                };
                format!("{INSTRUCTIONS} File and key imports are owner-only in the app or terminal: {limits} Never send file contents through MCP. {usage}")
            };
            Step::Reply(result(
                &id,
                object(&[
                    ("protocolVersion", serialize_string(version)),
                    ("capabilities", object(&capabilities)),
                    (
                        "serverInfo",
                        object(&[
                            ("name", serialize_string("chain")),
                            ("version", serialize_string(SERVER_VERSION)),
                        ]),
                    ),
                    ("instructions", serialize_string(&instructions)),
                ]),
            ))
        }
        "ping" => Step::Reply(result(&id, "{}".into())),
        "tools/list" => {
            if !state.ready {
                return Step::Reply(error(Some(&id), -32600, "Initialize first"));
            }
            if !keys_subset(&params, &["_meta"]) {
                return Step::Reply(error(Some(&id), -32602, "Invalid params"));
            }
            Step::Reply(result(&id, tools(state)))
        }
        "tools/call" => {
            if !state.ready {
                return Step::Reply(error(Some(&id), -32600, "Initialize first"));
            }
            if !keys_subset(&params, &["name", "arguments", "_meta"]) {
                return Step::Reply(error(Some(&id), -32602, "Invalid params"));
            }
            let Some(Json::String(name)) = params.get("name") else {
                return Step::Reply(error(Some(&id), -32602, "Missing tool name"));
            };
            let arguments = match params.get("arguments") {
                None => Json::Object(vec![]),
                Some(a @ Json::Object(_)) => a.clone(),
                Some(_) => return Step::Reply(error(Some(&id), -32602, "Invalid arguments")),
            };
            let allowed = if let Some(tool) = state.pass_tool {
                name == tool
            } else if state.git_only {
                name == COMMIT
            } else {
                TOOLS.contains(&name.as_str()) && (!state.scoped_read || name == "chain_read")
            };
            if !allowed {
                if state.pass_tool.is_none()
                    && !state.git_only
                    && matches!(
                        name.as_str(),
                        "chain_attachment_import"
                            | "chain_attachment_add"
                            | "chain_file_import"
                            | "chain_key_import"
                    )
                {
                    let limits = if windows {
                        WINDOWS_IMPORTS
                    } else {
                        "Keychain up to 16 KiB, KeePass up to 16 MiB."
                    };
                    return Step::Reply(error(Some(&id), -32602, &format!("Owner-only import. Use the app or terminal: {limits} Do not send file contents or retry through MCP.")));
                }
                return Step::Reply(error(Some(&id), -32602, "Unknown tool"));
            }
            Step::Tool {
                id,
                name: name.clone(),
                arguments,
            }
        }
        _ => Step::Reply(error(Some(&id), -32601, "Method not found")),
    }
}

/// After the host checkpoint: spend the tool budget, then validate arguments.
pub fn start_tool(state: &mut State, name: &str, arguments: &Json, uptime: f64) -> Result<Call> {
    let (budget, time) = refill(
        state.tool_budget,
        state.last_tool_time,
        uptime,
        1.0,
        TOOL_BUDGET,
    );
    state.tool_budget = budget;
    state.last_tool_time = time;
    if state.tool_budget < 1.0 {
        return Err(Code::RateLimited);
    }
    state.tool_budget -= 1.0;
    let rows = arguments.object()?;
    if let Some(tool) = state.pass_tool {
        return if name == tool && rows.is_empty() {
            Ok(Call::Chainpass(tool))
        } else {
            Err(Code::InvalidInput)
        };
    }
    if state.git_only {
        if name != COMMIT || rows.len() != 1 {
            return Err(Code::InvalidInput);
        }
        let message = arguments.get("message").ok_or(Code::InvalidInput)?.str()?;
        if !commit_subject(message) {
            return Err(Code::InvalidInput);
        }
        return Ok(Call::GitCommit {
            message: message.into(),
        });
    }
    match name {
        "chain_list" => {
            let string = |key| match arguments.get(key) {
                None => Ok(None),
                Some(Json::String(v)) => Ok(Some(v.clone())),
                Some(_) => Err(Code::InvalidInput),
            };
            if !keys_subset(
                arguments,
                &["search", "category", "limit", "cursor", "includeFields"],
            ) {
                return Err(Code::InvalidInput);
            }
            let search = string("search")?;
            let category = string("category")?
                .map(|c| parse_category(&c))
                .transpose()?;
            if search
                .as_ref()
                .is_some_and(|s| s.len() > 256 || text::has_control(s))
            {
                return Err(Code::InvalidInput);
            }
            let limit = arguments.get("limit").map(page_limit).transpose()?;
            let cursor = string("cursor")?.map(|value| uuid(&value)).transpose()?;
            if cursor.is_some() && limit.is_none() {
                return Err(Code::InvalidInput);
            }
            let include_fields = match arguments.get("includeFields") {
                None => false,
                Some(Json::Bool(value)) if limit.is_some() => *value,
                Some(_) => return Err(Code::InvalidInput),
            };
            Ok(Call::List {
                search,
                category,
                limit,
                cursor,
                include_fields,
            })
        }
        "chain_read" => {
            let mut keys: Vec<&str> = rows.iter().map(|(k, _)| k.as_str()).collect();
            keys.sort_unstable();
            let item = arguments.get("id").and_then(|v| v.str().ok()).map(uuid);
            let field = arguments.get("field").and_then(|v| v.str().ok());
            match (keys.as_slice(), item, field) {
                (["field", "id"], Some(Ok(item)), Some(field))
                    if !field.is_empty() && field.len() <= 64 =>
                {
                    Ok(Call::Read {
                        item,
                        field: field.to_owned(),
                    })
                }
                _ => Err(Code::InvalidInput),
            }
        }
        "chain_audit" if rows.is_empty() => Ok(Call::Audit),
        "chain_audit" => Err(Code::InvalidInput),
        _ => Err(Code::InvalidInput),
    }
}

fn page_limit(value: &Json) -> Result<usize> {
    let value = value.double()?;
    if !(1.0..=100.0).contains(&value) || value.fract() != 0.0 {
        return Err(Code::InvalidInput);
    }
    Ok(value as usize)
}

/// Parse the already-authorized snapshot once for the entire page.
fn scope_grants(grants: &Json) -> Result<Vec<(crate::authz::Grant, &Json)>> {
    let rows = grants.array()?;
    if rows.len() > 1000 {
        return Err(Code::InvalidInput);
    }
    rows.iter()
        .map(|wire| Ok((crate::authz::Grant::from_json(wire)?, wire)))
        .collect()
}

/// Granted names and the selected scope, not a record inspection or read guarantee.
fn field_scopes(id: &str, grants: &[(crate::authz::Grant, &Json)]) -> Result<Json> {
    use crate::authz::Approval;
    let matching = grants
        .iter()
        .filter(|(g, _)| g.item_ids.iter().any(|i| i == id))
        .collect::<Vec<_>>();
    let mut names = matching
        .iter()
        .flat_map(|(g, _)| &g.fields)
        .map(|f| text::canonical(f))
        .collect::<Vec<_>>();
    names.sort();
    names.dedup();
    if names.len() > 32 {
        return Err(Code::InvalidInput);
    }
    Ok(Json::Array(
        names
            .into_iter()
            .map(|name| {
                let candidates = matching
                    .iter()
                    .filter(|(g, _)| g.fields.iter().any(|f| text::same(f, &name)))
                    .collect::<Vec<_>>();
                let (grant, wire) = candidates
                    .iter()
                    .find(|(g, _)| g.approval == Approval::Automatic)
                    .or_else(|| candidates.first())
                    .ok_or(Code::Denied)?;
                let spelling = grant
                    .fields
                    .iter()
                    .find(|f| text::same(f, &name))
                    .ok_or(Code::Denied)?;
                Ok(Json::Object(vec![
                    ("name".into(), Json::String(spelling.clone())),
                    ("valueType".into(), Json::String("string".into())),
                    (
                        "approval".into(),
                        Json::String(
                            if grant.approval == Approval::Automatic {
                                "automatic"
                            } else {
                                "onUse"
                            }
                            .into(),
                        ),
                    ),
                    (
                        "expiresAt".into(),
                        wire.get("expiresAt").cloned().unwrap_or(Json::Null),
                    ),
                ]))
            })
            .collect::<Result<Vec<_>>>()?,
    ))
}

/// `String.localizedCaseInsensitiveContains` for list filtering.
fn case_insensitive_contains(haystack: &str, needle: &str) -> bool {
    !needle.is_empty()
        && caseless::default_case_fold_str(&text::canonical(haystack))
            .contains(&caseless::default_case_fold_str(&text::canonical(needle)))
}

/// Finish `chain_list`: filter the host's agent list and require every item to
/// be covered by the permission snapshot taken before the list.
pub fn finish_list(
    id: &RequestId,
    call: &Call,
    items: &Json,
    permitted_ids: &[String],
    grants: &Json,
) -> Result<String> {
    let Call::List {
        search,
        category,
        limit,
        cursor,
        include_fields,
    } = call
    else {
        return Err(Code::InvalidInput);
    };
    if limit.is_some() && items.array()?.len() > 10_000 {
        return Err(Code::InvalidInput);
    }
    let field_grants = if *include_fields {
        scope_grants(grants)?
    } else {
        Vec::new()
    };
    let mut kept = Vec::new();
    for item in items.array()? {
        let category_ok = match category {
            None => true,
            Some(c) => {
                item.get("category")
                    .and_then(|v| v.str().ok())
                    .map(parse_category)
                    == Some(Ok(*c))
            }
        };
        let label = item
            .get("label")
            .and_then(|v| v.str().ok())
            .unwrap_or_default();
        if category_ok && search.as_ref().is_none_or_contains(label) {
            kept.push(item.clone());
        }
    }
    let permitted: HashSet<String> = permitted_ids
        .iter()
        .map(|id| id.to_ascii_uppercase())
        .collect();
    let covered = |item: &Json| {
        item.get("id")
            .and_then(|v| v.str().ok())
            .is_some_and(|i| permitted.contains(&i.to_ascii_uppercase()))
    };
    if !kept.iter().all(covered) {
        return Err(Code::Denied);
    }
    if let Some(limit) = limit {
        let mut ordered = kept
            .into_iter()
            .map(|item| {
                let id = uuid(item.get("id").ok_or(Code::InvalidInput)?.str()?)?;
                Ok((id, item))
            })
            .collect::<Result<Vec<_>>>()?;
        ordered.sort_by(|a, b| a.0.cmp(&b.0));
        if ordered.windows(2).any(|pair| pair[0].0 == pair[1].0) {
            return Err(Code::InvalidInput);
        }
        ordered.retain(|(id, _)| cursor.as_ref().is_none_or_else(|after| id > after));
        let more = ordered.len() > *limit;
        ordered.truncate(*limit);
        let next = if more {
            serialize_string(
                &ordered
                    .last()
                    .ok_or(Code::InvalidInput)?
                    .0
                    .to_ascii_lowercase(),
            )
        } else {
            "null".into()
        };
        let page = Json::Array(
            ordered
                .into_iter()
                .map(|(id, item)| {
                    if !include_fields {
                        return Ok(item);
                    }
                    let Json::Object(mut row) = item else {
                        return Err(Code::InvalidInput);
                    };
                    row.push(("fieldScopes".into(), field_scopes(&id, &field_grants)?));
                    Ok(Json::Object(row))
                })
                .collect::<Result<Vec<_>>>()?,
        );
        return content(
            id,
            &object(&[("items", serialize(&page)), ("nextCursor", next)]),
        );
    }
    if kept.len() > 1000 {
        return Err(Code::InvalidInput);
    }
    content(id, &serialize(&Json::Array(kept)))
}
trait SearchFilter {
    fn is_none_or_contains(&self, label: &str) -> bool;
}
impl SearchFilter for Option<&String> {
    fn is_none_or_contains(&self, label: &str) -> bool {
        self.is_none_or_else(|s| case_insensitive_contains(label, s))
    }
}
trait NoneOrElse<T> {
    fn is_none_or_else(&self, f: impl FnOnce(&T) -> bool) -> bool;
}
impl<T> NoneOrElse<T> for Option<&T> {
    fn is_none_or_else(&self, f: impl FnOnce(&T) -> bool) -> bool {
        self.is_none_or(f)
    }
}
/// Finish `chain_read`: the permission snapshot must cover this exact field.
pub fn finish_read(id: &RequestId, call: &Call, value: &str, covered: bool) -> Result<String> {
    if !matches!(call, Call::Read { .. }) || !covered {
        return Err(Code::Denied);
    }
    content(id, &object(&[("value", serialize_string(value))]))
}
pub fn finish_audit(id: &RequestId, events: &Json) -> Result<String> {
    content(id, &serialize(events))
}

pub fn finish_git_commit(id: &RequestId, oid: &str) -> Result<String> {
    if !matches!(oid.len(), 40 | 64)
        || !oid
            .bytes()
            .all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase())
    {
        return Err(Code::InvalidInput);
    }
    content(id, &object(&[("commit", serialize_string(oid))]))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn chainpass_is_exclusive_and_accepts_no_parameters() {
        let empty = Json::Object(vec![]);
        for &(tool, _) in PASS_TOOLS {
            let mut state = ready();
            assert!(start_tool(&mut state, tool, &empty, 0.).is_err());
            state.pass_tool = Some(tool);
            assert!(
                matches!(start_tool(&mut state, tool, &empty, 0.), Ok(Call::Chainpass(name)) if name == tool)
            );
            let injected = json::parse(br#"{"approved":true}"#).unwrap();
            assert!(start_tool(&mut state, tool, &injected, 0.).is_err());
            for other in ["chain_list", "chain_read", "chain_audit", COMMIT]
                .into_iter()
                .chain(PASS_TOOLS.iter().map(|x| x.0))
                .filter(|&name| name != tool)
            {
                assert!(start_tool(&mut state, other, &empty, 0.).is_err());
                assert!(!tools(&state).contains(other));
            }
        }
    }

    #[test]
    fn scoped_read_v1_negotiates_before_an_exact_field_call() {
        let mut state = State::new("example", 0.).unwrap();
        let init = r#"{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-11-25","capabilities":{"experimental":{"chain/scoped-read":{"version":"1"}}},"clientInfo":{"name":"test","version":"1"}}}"#;
        let bad = init.replace(r#""version":"1""#, r#""version":"2""#);
        assert!(
            matches!(handle(&mut state, bad.as_bytes()), Step::Reply(s) if s.contains("Unsupported scoped-read"))
        );
        assert!(!state.initialized);
        let Step::Reply(initialized) = handle(&mut state, init.as_bytes()) else {
            panic!()
        };
        let reply: serde_json::Value = serde_json::from_str(&initialized).unwrap();
        let guide = reply["result"]["instructions"].as_str().unwrap();
        assert!(guide.contains("chain_read"));
        assert!(!guide.contains("chain_list") && !guide.contains("chain_audit"));
        assert_eq!(
            reply["result"]["capabilities"]["experimental"][SCOPED_READ]["version"],
            "1"
        );
        handle(
            &mut state,
            br#"{"jsonrpc":"2.0","method":"notifications/initialized"}"#,
        );
        let Step::Reply(list) = handle(
            &mut state,
            br#"{"jsonrpc":"2.0","id":2,"method":"tools/list"}"#,
        ) else {
            panic!()
        };
        assert!(
            list.contains("chain_read")
                && !list.contains("chain_list")
                && !list.contains("chain_audit")
        );
        for name in ["chain_list", "chain_audit"] {
            let call = format!(
                r#"{{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{{"name":"{name}"}}}}"#
            );
            assert!(
                matches!(handle(&mut state, call.as_bytes()), Step::Reply(s) if s.contains("Unknown tool"))
            );
        }
    }

    fn frame(text: &str) -> Vec<u8> {
        text.as_bytes().to_vec()
    }
    fn ready() -> State {
        let mut state = State::new("synthetic-agent", 0.0).unwrap();
        let init = r#"{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-11-25","capabilities":{},"clientInfo":{"name":"t","version":"1"}}}"#;
        assert!(matches!(handle(&mut state, &frame(init)), Step::Reply(_)));
        assert_eq!(
            handle(
                &mut state,
                b"{\"jsonrpc\":\"2.0\",\"method\":\"notifications/initialized\"}"
            ),
            Step::Silent
        );
        state
    }

    #[test]
    fn surface_is_exactly_three_tools_and_never_mutation() {
        let mut state = ready();
        let Step::Reply(list) = handle(
            &mut state,
            b"{\"jsonrpc\":\"2.0\",\"id\":2,\"method\":\"tools/list\"}",
        ) else {
            panic!()
        };
        for name in TOOLS {
            assert!(list.contains(name));
        }
        for forbidden in ["grant", "revoke", "shell", "keychain", "exec"] {
            assert!(!list.contains(&format!("chain_{forbidden}")));
        }
        let call = |state: &mut State, name: &str| {
            handle(state, format!(r#"{{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{{"name":"{name}"}}}}"#).as_bytes())
        };
        assert!(
            matches!(call(&mut state, "chain_grant"), Step::Reply(r) if r.contains("Unknown tool"))
        );
        assert!(matches!(call(&mut state, "chain_audit"), Step::Tool { .. }));
    }

    #[test]
    fn list_search_refuses_control_characters_like_the_cli() {
        for input in [
            r#"{"search":"bank\u0000"}"#,
            r#"{"search":"bank\u001b[2J"}"#,
            r#"{"search":"bank\u007f"}"#,
            r#"{"search":"bank\u009b31m"}"#,
        ] {
            assert_eq!(
                start_tool(
                    &mut ready(),
                    "chain_list",
                    &json::parse(input.as_bytes()).unwrap(),
                    0.0
                ),
                Err(Code::InvalidInput),
                "{input}"
            );
        }
        assert!(start_tool(
            &mut ready(),
            "chain_list",
            &json::parse(br#"{"search":"bank"}"#).unwrap(),
            0.0
        )
        .is_ok());
    }

    #[test]
    fn list_page_arguments_are_bounded_and_typed() {
        for input in [
            r#"{"limit":true}"#,
            r#"{"limit":null}"#,
            r#"{"limit":0}"#,
            r#"{"limit":101}"#,
            r#"{"limit":1.5}"#,
            r#"{"limit":"1"}"#,
            r#"{"cursor":"AAAAAAAA-0000-0000-0000-000000000001"}"#,
            r#"{"limit":1,"cursor":null}"#,
            r#"{"limit":1,"cursor":"invalid"}"#,
        ] {
            assert_eq!(
                start_tool(
                    &mut ready(),
                    "chain_list",
                    &json::parse(input.as_bytes()).unwrap(),
                    0.0
                ),
                Err(Code::InvalidInput)
            );
        }
        for input in [
            r#"{"limit":1.0}"#,
            r#"{"limit":1e2}"#,
            r#"{"limit":1.00000000000000000001}"#,
        ] {
            assert!(start_tool(
                &mut ready(),
                "chain_list",
                &json::parse(input.as_bytes()).unwrap(),
                0.0
            )
            .is_ok());
        }
    }

    #[test]
    fn pages_sort_ids_preserve_filters_and_refuse_uncovered_or_duplicate_metadata() {
        let ids = [
            "AAAAAAAA-0000-0000-0000-000000000003",
            "AAAAAAAA-0000-0000-0000-000000000001",
            "AAAAAAAA-0000-0000-0000-000000000002",
        ];
        let items = Json::Array(
            ids.iter()
                .map(|id| {
                    Json::Object(vec![
                        ("id".into(), Json::String((*id).into())),
                        ("label".into(), Json::String("Synthetic".into())),
                        ("category".into(), Json::String("api-key".into())),
                    ])
                })
                .collect(),
        );
        let permitted: Vec<String> = ids.iter().map(|id| id.to_ascii_lowercase()).collect();
        let mut call = Call::List {
            search: Some("synthetic".into()),
            category: Some(Category::ApiKey),
            limit: Some(2),
            cursor: None,
            include_fields: false,
        };
        let payload = |reply: String| {
            let reply = json::parse(reply.as_bytes()).unwrap();
            let text = reply
                .get("result")
                .unwrap()
                .get("content")
                .unwrap()
                .array()
                .unwrap()[0]
                .get("text")
                .unwrap()
                .str()
                .unwrap();
            json::parse(text.as_bytes()).unwrap()
        };
        let first = payload(
            finish_list(
                &RequestId::Number(1),
                &call,
                &items,
                &permitted,
                &Json::Array(vec![]),
            )
            .unwrap(),
        );
        assert_eq!(
            first.get("nextCursor").unwrap().str().unwrap(),
            ids[2].to_ascii_lowercase()
        );
        assert_eq!(
            first.get("items").unwrap().array().unwrap()[0]
                .get("id")
                .unwrap()
                .str()
                .unwrap(),
            ids[1]
        );
        assert_eq!(
            finish_list(
                &RequestId::Number(1),
                &call,
                &items,
                &[],
                &Json::Array(vec![])
            ),
            Err(Code::Denied)
        );
        let duplicate = Json::Array(vec![items.array().unwrap()[0].clone(); 2]);
        assert_eq!(
            finish_list(
                &RequestId::Number(1),
                &call,
                &duplicate,
                &permitted,
                &Json::Array(vec![])
            ),
            Err(Code::InvalidInput)
        );
        if let Call::List { cursor, .. } = &mut call {
            *cursor = Some(ids[2].into());
        }
        let last = payload(
            finish_list(
                &RequestId::Number(1),
                &call,
                &items,
                &permitted,
                &Json::Array(vec![]),
            )
            .unwrap(),
        );
        assert_eq!(last.get("items").unwrap().array().unwrap().len(), 1);
        assert_eq!(last.get("nextCursor"), Some(&Json::Null));
        let too_many = Json::Array(vec![items.array().unwrap()[0].clone(); 10_001]);
        assert_eq!(
            finish_list(
                &RequestId::Number(1),
                &call,
                &too_many,
                &permitted,
                &Json::Array(vec![])
            ),
            Err(Code::InvalidInput)
        );
    }

    #[test]
    fn field_scopes_select_exact_item_and_prefer_automatic_without_values() {
        let field_scopes =
            |id: &str, grants: &Json| super::field_scopes(id, &scope_grants(grants)?);
        let id = "6F9619FF-8B86-D011-B42D-00C04FC964FF";
        let grant = |approval: &str, fields: &[&str]| {
            json::parse(format!(
            r#"{{"version":2,"id":"00000000-0000-4000-8000-000000000000","agent":"synthetic-agent","audience":"exact","lifetime":"untilRevoked","approval":"{approval}","itemIDs":["{id}"],"fields":{},"authorizedAt":"2026-01-02T03:04:05Z"}}"#,
            serialize(&Json::Array(fields.iter().map(|s| Json::String((*s).into())).collect()))
        ).as_bytes()).unwrap()
        };
        let scopes = field_scopes(
            id,
            &Json::Array(vec![
                grant("onUse", &["value", "cafe\u{301}"]),
                grant("automatic", &["value"]),
            ]),
        )
        .unwrap();
        let rows = scopes.array().unwrap();
        assert_eq!(rows.len(), 2);
        assert_eq!(rows[0].get("name").unwrap().str().unwrap(), "cafe\u{301}");
        assert_eq!(rows[0].get("approval").unwrap().str().unwrap(), "onUse");
        assert_eq!(rows[1].get("approval").unwrap().str().unwrap(), "automatic");
        assert_eq!(rows[1].get("valueType").unwrap().str().unwrap(), "string");
        assert_eq!(rows[1].get("expiresAt"), Some(&Json::Null));
        assert_eq!(
            field_scopes(
                "00000000-0000-0000-0000-000000000001",
                &Json::Array(vec![grant("automatic", &["value"])])
            )
            .unwrap(),
            Json::Array(vec![])
        );
    }

    #[test]
    fn malformed_unused_json_cannot_change_state_or_cancel_work() {
        let mut state = State::new("synthetic-agent", 0.0).unwrap();
        state.initialized = true;
        for value in [
            r#""\ud800""#,
            r#""\udfff""#,
            "1e999",
            "-1e309",
            "-1e999",
            r#"["\ud800"]"#,
        ] {
            let notification = format!(
                r#"{{"jsonrpc":"2.0","method":"notifications/initialized","params":{{"unused":{value}}}}}"#
            );
            assert!(
                matches!(handle(&mut state, notification.as_bytes()), Step::Reply(reply) if reply.contains("Parse error"))
            );
            assert!(!state.ready);
            let cancel = format!(
                r#"{{"jsonrpc":"2.0","method":"notifications/cancelled","params":{{"requestId":7,"unused":{value}}}}}"#
            );
            assert_eq!(
                classify(cancel.as_bytes()),
                Frame::Request {
                    id: None,
                    method: None
                }
            );
        }
        let ping = br#"{"jsonrpc":"2.0","id":7,"method":"ping","params":{"valid":"\ud83d\ude00","finite":1e308}}"#;
        assert!(matches!(handle(&mut state, ping), Step::Reply(reply) if reply.contains("result")));
    }

    #[test]
    fn budgets_ids_and_errors_are_bounded() {
        assert!(tool_error_named(&RequestId::Number(1), "cancelled").contains("\"cancelled\""));
        assert!(
            tool_error_named(&RequestId::Number(1), "secret value").contains("\"operationFailed\"")
        );
        let mut state = ready();
        for _ in 0..20 {
            assert_eq!(
                start_tool(&mut state, "chain_audit", &Json::Object(vec![]), 0.0),
                Ok(Call::Audit)
            );
        }
        assert_eq!(
            start_tool(&mut state, "chain_audit", &Json::Object(vec![]), 0.5),
            Err(Code::RateLimited)
        );
        assert_eq!(
            start_tool(&mut state, "chain_audit", &Json::Object(vec![]), 1.5),
            Ok(Call::Audit)
        );
        assert_eq!(
            RequestId::parse(&Json::Number("9007199254740992".into())),
            None
        );
        assert_eq!(
            RequestId::parse(&Json::Number("1.0".into())),
            Some(RequestId::Number(1))
        );
        assert_eq!(RequestId::parse(&Json::Bool(true)), None);
        let denied = tool_error(&RequestId::Number(7), Code::Denied);
        assert!(denied.contains("\"retry\":\"ownerReview\""));
        assert!(denied.contains("\"text\":\"denied\""));
        assert_eq!(classify(br#"{"jsonrpc":"2.0","method":"notifications/cancelled","params":{"requestId":"a"}}"#), Frame::Cancel(RequestId::Text("a".into())));
        assert_eq!(classify(br#"{"jsonrpc":"2.0","method":"notifications/cancelled","params":{"requestId":true}}"#), Frame::Ignored);
        assert_eq!(
            refill(0.0, 10.0, 5.0, 64.0, 128.0),
            (0.0, 10.0),
            "time never moves backwards"
        );
    }
}

/// Native ABI for the MCP core (`chain_engine_record` operations 40 and above).
/// State travels as compact JSON so nothing is retained across calls.
pub mod abi {
    use super::*;
    use crate::record::json::{encode_double_exact, encode_object, encode_string};

    pub const OP_NEW: u32 = 40;
    pub const OP_HANDLE: u32 = 41;
    pub const OP_START_TOOL: u32 = 42;
    pub const OP_FINISH_LIST: u32 = 43;
    pub const OP_FINISH_READ: u32 = 44;
    pub const OP_FINISH_AUDIT: u32 = 45;
    pub const OP_TOOL_ERROR: u32 = 46;
    pub const OP_CLASSIFY: u32 = 47;
    pub const OP_REFILL: u32 = 48;

    fn state_json(state: &State) -> String {
        encode_object(vec![
            ("initialized".into(), state.initialized.to_string()),
            ("ready".into(), state.ready.to_string()),
            ("scopedRead".into(), state.scoped_read.to_string()),
            ("gitOnly".into(), state.git_only.to_string()),
            (
                "passTool".into(),
                state.pass_tool.map_or("null".into(), encode_string),
            ),
            ("toolBudget".into(), encode_double_exact(state.tool_budget)),
            (
                "lastToolTime".into(),
                encode_double_exact(state.last_tool_time),
            ),
        ])
    }
    fn number(json: &Json, key: &str) -> Result<f64> {
        let v = json.get(key).ok_or(Code::InvalidInput)?.double()?;
        if v.is_finite() {
            Ok(v)
        } else {
            Err(Code::InvalidInput)
        }
    }
    fn state(json: &Json) -> Result<State> {
        let flag = |key| matches!(json.get(key), Some(Json::Bool(true)));
        Ok(State {
            initialized: flag("initialized"),
            ready: flag("ready"),
            scoped_read: flag("scopedRead"),
            git_only: flag("gitOnly"),
            pass_tool: pass_tool(json)?,
            tool_budget: number(json, "toolBudget")?,
            last_tool_time: number(json, "lastToolTime")?,
        })
    }
    fn id(json: &Json) -> Result<RequestId> {
        RequestId::parse(json.get("id").ok_or(Code::InvalidInput)?).ok_or(Code::InvalidInput)
    }
    fn call_json(call: &Call) -> String {
        match call {
            Call::List {
                search,
                category,
                limit,
                cursor,
                include_fields,
            } => encode_object(vec![
                ("tool".into(), encode_string("chain_list")),
                ("includeFields".into(), include_fields.to_string()),
                (
                    "search".into(),
                    search.as_deref().map_or("null".into(), encode_string),
                ),
                (
                    "category".into(),
                    category.map_or("null".into(), |c| encode_string(category_name(c))),
                ),
                (
                    "limit".into(),
                    limit.map_or("null".into(), |v| v.to_string()),
                ),
                (
                    "cursor".into(),
                    cursor.as_deref().map_or("null".into(), encode_string),
                ),
            ]),
            Call::Read { item, field } => encode_object(vec![
                ("tool".into(), encode_string("chain_read")),
                ("id".into(), encode_string(item)),
                ("field".into(), encode_string(field)),
            ]),
            Call::Audit => encode_object(vec![("tool".into(), encode_string("chain_audit"))]),
            Call::Chainpass(name) => encode_object(vec![("tool".into(), encode_string(name))]),
            Call::GitCommit { message } => encode_object(vec![
                ("tool".into(), encode_string(COMMIT)),
                ("message".into(), encode_string(message)),
            ]),
        }
    }
    fn call(json: &Json) -> Result<Call> {
        let text = |key| {
            json.present(key)
                .map(|v| v.str().map(str::to_owned))
                .transpose()
        };
        Ok(match json.get("tool").ok_or(Code::InvalidInput)?.str()? {
            "chain_list" => Call::List {
                search: text("search")?,
                category: text("category")?.map(|c| parse_category(&c)).transpose()?,
                limit: json.present("limit").map(page_limit).transpose()?,
                cursor: text("cursor")?.map(|value| uuid(&value)).transpose()?,
                include_fields: match json.get("includeFields") {
                    Some(Json::Bool(value)) => *value,
                    _ => return Err(Code::InvalidInput),
                },
            },
            "chain_read" => Call::Read {
                item: uuid(&text("id")?.ok_or(Code::InvalidInput)?)?,
                field: text("field")?.ok_or(Code::InvalidInput)?,
            },
            "chain_audit" => Call::Audit,
            _ => return Err(Code::InvalidInput),
        })
    }

    pub fn run(operation: u32, input: &[u8]) -> Result<Option<String>> {
        if operation == OP_HANDLE {
            // "<state JSON>\n" followed by the raw frame bytes.
            let split = input
                .iter()
                .position(|&b| b == b'\n')
                .ok_or(Code::InvalidInput)?;
            let mut current = state(&json::parse(&input[..split])?)?;
            let step = handle(&mut current, &input[split + 1..]);
            let (kind, extra) = match step {
                Step::Silent => ("silent", vec![]),
                Step::Reply(reply) => ("reply", vec![("reply".into(), encode_string(&reply))]),
                Step::Tool {
                    id,
                    name,
                    arguments,
                } => (
                    "tool",
                    vec![
                        ("id".into(), id.encode()),
                        ("name".into(), encode_string(&name)),
                        ("arguments".into(), serialize(&arguments)),
                    ],
                ),
            };
            let mut members = vec![
                ("state".into(), state_json(&current)),
                ("step".into(), encode_string(kind)),
            ];
            members.extend(extra);
            return Ok(Some(encode_object(members)));
        }
        if operation == OP_CLASSIFY {
            return Ok(Some(match classify(input) {
                Frame::Request { id, method } => encode_object(vec![
                    ("kind".into(), encode_string("request")),
                    ("id".into(), id.map_or("null".into(), |i| i.encode())),
                    (
                        "method".into(),
                        method.as_deref().map_or("null".into(), encode_string),
                    ),
                ]),
                Frame::Cancel(id) => encode_object(vec![
                    ("kind".into(), encode_string("cancel")),
                    ("id".into(), id.encode()),
                ]),
                Frame::Ignored => encode_object(vec![("kind".into(), encode_string("ignored"))]),
            }));
        }
        let json = json::parse(input)?;
        Ok(Some(match operation {
            OP_NEW => {
                let mut current = State::new(
                    json.get("agent").ok_or(Code::InvalidInput)?.str()?,
                    number(&json, "uptime")?,
                )?;
                current.git_only = matches!(json.get("gitOnly"), Some(Json::Bool(true)));
                current.pass_tool = pass_tool(&json)?;
                if current.git_only && current.pass_tool.is_some() {
                    return Err(Code::InvalidInput);
                }
                state_json(&current)
            }
            OP_START_TOOL => {
                let mut current = state(json.get("state").ok_or(Code::InvalidInput)?)?;
                let outcome = start_tool(
                    &mut current,
                    json.get("name").ok_or(Code::InvalidInput)?.str()?,
                    json.get("arguments").ok_or(Code::InvalidInput)?,
                    number(&json, "uptime")?,
                );
                encode_object(vec![
                    ("state".into(), state_json(&current)),
                    match outcome {
                        Ok(c) => ("call".into(), call_json(&c)),
                        Err(c) => ("error".into(), encode_string(c.as_str())),
                    },
                ])
            }
            OP_FINISH_LIST => {
                let permitted = json
                    .get("permittedIDs")
                    .ok_or(Code::InvalidInput)?
                    .array()?
                    .iter()
                    .map(|v| Ok(v.str()?.to_owned()))
                    .collect::<Result<Vec<_>>>()?;
                finish_list(
                    &id(&json)?,
                    &call(json.get("call").ok_or(Code::InvalidInput)?)?,
                    json.get("items").ok_or(Code::InvalidInput)?,
                    &permitted,
                    json.get("grants").ok_or(Code::InvalidInput)?,
                )?
            }
            OP_FINISH_READ => finish_read(
                &id(&json)?,
                &call(json.get("call").ok_or(Code::InvalidInput)?)?,
                json.get("value").ok_or(Code::InvalidInput)?.str()?,
                matches!(json.get("covered"), Some(Json::Bool(true))),
            )?,
            OP_FINISH_AUDIT => {
                finish_audit(&id(&json)?, json.get("events").ok_or(Code::InvalidInput)?)?
            }
            OP_TOOL_ERROR => tool_failure(
                &id(&json)?,
                json.get("code").ok_or(Code::InvalidInput)?.str()?,
                json.get("tool").and_then(|v| v.str().ok()),
            ),
            OP_REFILL => {
                let (budget, time) = refill(
                    number(&json, "budget")?,
                    number(&json, "last")?,
                    number(&json, "now")?,
                    number(&json, "rate")?,
                    number(&json, "capacity")?,
                );
                encode_object(vec![
                    ("budget".into(), encode_double_exact(budget)),
                    ("time".into(), encode_double_exact(time)),
                ])
            }
            _ => return Ok(None),
        }))
    }
}
