//! Golden parity with the Swift authorization, session and audit rules.
use chain_engine::authz::{self, ApprovalLimiter, AuditEvent, AuditQuery, Grant};
use chain_engine::policy::FieldType;
use chain_engine::record::{json, parse_category, uuid, Code};
use serde_json::{json as j, Value};
use std::path::PathBuf;

const NOW: f64 = 1_767_323_045.0;

fn err(code: Code) -> Value {
    j!({ "error": code.as_str() })
}
fn attempt<T>(result: Result<T, Code>, ok: impl FnOnce(T) -> Value) -> Value {
    result.map_or_else(err, ok)
}
fn s(v: &Value) -> &str {
    v.as_str().unwrap()
}
fn n(v: &Value) -> f64 {
    v.as_f64().unwrap()
}
fn field_type(name: &str) -> FieldType {
    match name {
        "plaintext" => FieldType::Plaintext,
        "password" => FieldType::Password,
        "mfa" => FieldType::Mfa,
        "number" => FieldType::Number,
        _ => FieldType::Attachment,
    }
}

fn outcome(row: &Value) -> Value {
    match s(&row["op"]) {
        "grant" => attempt(Grant::decode(s(&row["input"]).as_bytes()), |g| {
            j!({
                "encoded": g.encode(),
                "valid": row["times"].as_array().unwrap().iter().map(|t| g.valid_at(n(t))).collect::<Vec<_>>(),
                "includes": row["agents"].as_array().unwrap().iter().map(|a| g.includes(s(a))).collect::<Vec<_>>(),
            })
        }),
        "grantNew" => {
            let list = |k: &str| {
                row[k]
                    .as_array()
                    .unwrap()
                    .iter()
                    .map(|v| s(v).to_owned())
                    .collect::<Vec<_>>()
            };
            let audience = if s(&row["audience"]) == "anyAgent" {
                authz::Audience::AnyAgent
            } else {
                authz::Audience::Exact
            };
            let lifetime = match s(&row["lifetime"]) {
                "temporary" => authz::Lifetime::Temporary,
                "extended" => authz::Lifetime::Extended,
                _ => authz::Lifetime::UntilRevoked,
            };
            let approval = if s(&row["approval"]) == "onUse" {
                authz::Approval::OnUse
            } else {
                authz::Approval::Automatic
            };
            attempt(
                Grant::new(
                    "AAAAAAAA-0000-4000-8000-000000000000",
                    row["agent"].as_str(),
                    audience,
                    lifetime,
                    approval,
                    list("itemIDs"),
                    list("fields"),
                    row["ttl"].as_f64().map(|t| NOW + t),
                    NOW,
                ),
                |g| j!(g.version),
            )
        }
        "policy" => {
            let grants: Vec<Grant> = row["grants"]
                .as_array()
                .unwrap()
                .iter()
                .filter_map(|g| Grant::decode(s(g).as_bytes()).ok())
                .collect();
            let (agent, time, field) = (s(&row["agent"]), n(&row["time"]), s(&row["field"]));
            let item = uuid(s(&row["item"])).unwrap();
            let summaries: Vec<(String, _)> = row["summaries"]
                .as_array()
                .unwrap()
                .iter()
                .map(|r| {
                    (
                        s(&r["id"]).to_owned(),
                        parse_category(s(&r["category"])).unwrap(),
                    )
                })
                .collect();
            let category = parse_category(s(&row["category"])).unwrap();
            let kind = field_type(s(&row["fieldType"]));
            let system = row["system"].as_bool().unwrap();
            let ids = |v: Vec<&Grant>| j!(v.iter().map(|g| g.id.clone()).collect::<Vec<_>>());
            j!({
                "count": grants.len(),
                "permitted": attempt(authz::permitted(&grants, agent, time), ids),
                "visible": attempt(authz::visible(&grants, agent, time, &summaries), |v| j!(v)),
                "read": attempt(authz::select_read_grant(&grants, agent, time, &item, field), |g| j!(g.map(|g| g.id.clone()))),
                "disclosure": match grants.first() {
                    None => Value::Null,
                    Some(first) => attempt(authz::disclosure_allowed(first, &grants, agent, time, category, kind, system), |v| j!(v)),
                },
                "preview": match grants.first() {
                    None => Value::Null,
                    Some(first) => j!(authz::preview_allows(&first.fields, category, system,
                        &[("username".into(), FieldType::Plaintext), ("password".into(), kind), ("url".into(), FieldType::Plaintext)])),
                },
                "plan": attempt(authz::revocation_plan(agent, &grants), |p| j!({
                    "grantIDs": p.grant_ids, "sharedGrantIDs": p.shared_ids, "revision": p.revision,
                })),
            })
        }
        "limiter" => {
            let mut limiter = ApprovalLimiter::default();
            j!(row["uptimes"]
                .as_array()
                .unwrap()
                .iter()
                .map(|u| attempt(limiter.reserve(n(u)), |_| j!("ok")))
                .collect::<Vec<_>>())
        }
        "clock" => j!(authz::authorization_time(
            n(&row["latest"]),
            n(&row["now"]),
            n(&row["startedAt"]),
            n(&row["startedUptime"]),
            n(&row["uptime"])
        )),
        "session" => j!(authz::session_expiry(
            n(&row["unlockedAt"]),
            n(&row["lastActivity"]),
            n(&row["now"]),
            n(&row["idle"]),
            n(&row["lifetime"])
        )
        .unwrap_or("")),
        "sessionLimits" => j!(authz::session_limits_valid(
            n(&row["idle"]),
            n(&row["lifetime"])
        )),
        "lockReason" => j!(authz::lock_reason(s(&row["reason"]))),
        "auditDigest" => attempt(
            json::parse(s(&row["event"]).as_bytes()).and_then(|e| AuditEvent::from_json(&e)),
            |e| j!(authz::audit_digest(&e, s(&row["previous"]))),
        ),
        "auditQuery" => {
            let q = &row["query"];
            let query = AuditQuery {
                actor: q["actor"].as_str().map(str::to_owned),
                item_id: q["itemID"].as_str().map(|i| uuid(i).unwrap()),
                outcome: q["outcome"].as_str().map(str::to_owned),
                since: q["since"].as_f64(),
                until: q["until"].as_f64(),
                limit: q["limit"].as_i64().unwrap(),
            };
            attempt(query.validate(), |_| {
                j!(row["events"]
                    .as_array()
                    .unwrap()
                    .iter()
                    .map(|e| {
                        query.matches(
                            &AuditEvent::from_json(&json::parse(s(e).as_bytes()).unwrap()).unwrap(),
                        )
                    })
                    .collect::<Vec<_>>())
            })
        }
        other => panic!("unknown op {other}"),
    }
}

#[test]
fn rust_authorization_matches_swift_golden_outcomes() {
    let root = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../../Tests/Fixtures/parity");
    let input: Value =
        serde_json::from_slice(&std::fs::read(root.join("authz.input.json")).unwrap()).unwrap();
    let expected: Value =
        serde_json::from_slice(&std::fs::read(root.join("authz.expected.json")).unwrap()).unwrap();
    let cases = input["cases"].as_array().unwrap();
    assert!(cases.len() > 500);
    let mut failures = Vec::new();
    for case in cases {
        let id = s(&case["id"]);
        let actual = outcome(case);
        let golden = &expected["outcomes"][id];
        let equal = actual == *golden
            || (actual.is_f64() && golden.is_number() && actual.as_f64() == golden.as_f64());
        if !equal {
            failures.push(format!("{id}\n  rust:  {actual}\n  swift: {golden}"));
        }
    }
    assert!(
        failures.is_empty(),
        "{} of {} cases differ:\n{}",
        failures.len(),
        cases.len(),
        failures.join("\n")
    );
}
