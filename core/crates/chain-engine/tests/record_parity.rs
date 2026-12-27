//! Golden parity with the Swift record implementation. Expected outcomes are
//! recorded from the retired Swift engine (now frozen); every case must match.
use chain_engine::record::{self, csv, json, url, Code, Interchange, Item};
use serde_json::{json as j, Value};
use std::path::PathBuf;

const FIXED_ID: &str = "6F9619FF-8B86-D011-B42D-00C04FC964FF";
const FIXED_REVISION: &str = "11111111-2222-4333-8444-555555555555";
const FIXED_NOW: f64 = 1_767_323_045.0;
const RESTORE_TIME: f64 = 1_772_755_200.0;

fn fixtures() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../../Tests/Fixtures/parity")
}
fn err(code: Code) -> Value {
    j!({ "error": code.as_str() })
}
fn attempt<T>(result: record::Result<T>, ok: impl FnOnce(T) -> Value) -> Value {
    result.map_or_else(err, ok)
}

fn item_outcome(bytes: &[u8]) -> Value {
    let item = match Item::decode(bytes) {
        Ok(item) => item,
        Err(code) => return j!({ "decode": code.as_str() }),
    };
    let status = |r: record::Result<()>| attempt(r, |_| j!("ok"));
    let types: serde_json::Map<String, Value> = item
        .fields
        .keys()
        .map(|k| {
            (
                k.to_owned(),
                j!(record::field_type_name(item.field_type(k))),
            )
        })
        .collect();
    j!({
        "decode": "ok",
        "encoded": item.encode(),
        "revision": item.summary.revision_token(),
        "validate": status(item.validate()),
        "mutation": status(item.validate_mutation()),
        "restorable": status(item.validate_restored()),
        "types": types,
        "favorite": attempt(record::is_favorite(&item), |v| j!(v)),
        "folders": attempt(record::folders(&item), |f| j!(json::encode_array(f.iter().map(record::Folder::encode)))),
        "trash": attempt(record::trash_receipt(&item, RESTORE_TIME), |r| j!(r)),
        "restored": attempt(record::restored(&item, FIXED_REVISION), |r| j!(r.encode())),
    })
}

fn outcome(op: &str, bytes: &[u8], case: &Value) -> Value {
    let text = || String::from_utf8_lossy(bytes).into_owned();
    match op {
        "item" => item_outcome(bytes),
        "record" => attempt(
            Interchange::decode(bytes).and_then(|r| r.item(FIXED_ID, FIXED_REVISION, FIXED_NOW)),
            |item| j!({ "ok": item.encode() }),
        ),
        "search" => attempt(
            Item::decode(bytes)
                .and_then(|item| record::search::matches(&item, case["query"].as_str().unwrap())),
            |v| j!(v),
        ),
        "value" => {
            // Rust receives the host's encoded in-memory value.
            let expected = &case["expected"];
            let Some(encoded) = expected.get("encoded").and_then(Value::as_str) else {
                return expected.clone();
            };
            let item = Item::decode_value(encoded.as_bytes()).expect("structural value");
            // The native ABI must route these helpers through the same lenient parse.
            use chain_engine::record::ffi;
            let abi = |op| ffi::run(op, encoded.as_bytes()).map(|v| v.unwrap_or_default());
            assert_eq!(
                abi(ffi::OP_FAVORITE).ok(),
                record::is_favorite(&item).ok().map(|v| v.to_string())
            );
            assert_eq!(abi(ffi::OP_FOLDERS).is_ok(), record::folders(&item).is_ok());
            assert_eq!(
                abi(ffi::OP_TRASH_MARKER).is_ok(),
                record::trash_marker(&item).is_ok()
            );
            assert_eq!(
                abi(ffi::OP_VALIDATE_RESTORED).is_ok(),
                item.validate_restored().is_ok()
            );
            let search = [b"synthetic\n".as_slice(), encoded.as_bytes()].concat();
            assert_eq!(
                ffi::run(ffi::OP_SEARCH_MATCH, &search).ok().flatten(),
                record::search::matches(&item, "synthetic")
                    .ok()
                    .map(|v| v.to_string())
            );
            j!({
                "encoded": encoded,
                "favorite": attempt(record::is_favorite(&item), |v| j!(v)),
                "folders": attempt(record::folders(&item), |f| j!(json::encode_array(f.iter().map(record::Folder::encode)))),
                "trash": attempt(record::trash_receipt(&item, RESTORE_TIME), |r| j!(r)),
                "restored": attempt(record::restored(&item, FIXED_REVISION), |r| j!(r.encode())),
                "restorable": attempt(item.validate_restored(), |_| j!("ok")),
                "search": attempt(record::search::matches(&item, "synthetic"), |v| j!(v)),
            })
        }
        "website" => attempt(record::validate_website(&text()), |_| j!("ok")),
        "totpURI" => attempt(record::totp_from_uri(&text()), |p| {
            j!({ "secret": p.secret, "algorithm": p.algorithm, "digits": p.digits, "period": p.period,
                 "issuer": p.issuer, "account": p.account, "uri": p.uri() })
        }),
        "url" => match url::parse(&text()) {
            None => j!("nil"),
            Some(p) => j!({
                "scheme": p.scheme, "host": p.host, "user": p.user, "password": p.password, "port": p.port,
                "path": p.path, "query": p.query, "fragment": p.fragment,
                "queryItems": p.query_items.map(|items| items.into_iter().map(|(n, v)| j!([n, v])).collect::<Vec<_>>()),
            }),
        },
        "csv" => {
            let format = csv::Format::parse(case["format"].as_str().unwrap()).unwrap();
            attempt(csv::import(bytes, format), |import| {
                let records: Record<Vec<Value>> = import
                    .records
                    .iter()
                    .map(|(row, r)| {
                        r.item(FIXED_ID, FIXED_REVISION, FIXED_NOW)
                            .map(|i| j!({ "row": row, "item": i.encode() }))
                    })
                    .collect();
                match records {
                    Ok(records) => j!({ "records": records, "invalid": import.invalid }),
                    Err(code) => err(code),
                }
            })
        }
        other => panic!("unknown op {other}"),
    }
}
type Record<T> = record::Result<T>;

fn base64(text: &str) -> Vec<u8> {
    let alphabet = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut bits = 0u32;
    let mut count = 0;
    let mut out = Vec::new();
    for b in text.bytes().filter(|&b| b != b'=') {
        bits = (bits << 6) | alphabet.iter().position(|&a| a == b).unwrap() as u32;
        count += 6;
        if count >= 8 {
            count -= 8;
            out.push((bits >> count) as u8);
        }
    }
    out
}

#[test]
fn rust_record_engine_matches_swift_golden_outcomes() {
    let input: Value =
        serde_json::from_slice(&std::fs::read(fixtures().join("records.input.json")).unwrap())
            .unwrap();
    let expected: Value =
        serde_json::from_slice(&std::fs::read(fixtures().join("records.expected.json")).unwrap())
            .unwrap();
    let cases = input["cases"].as_array().unwrap();
    assert!(cases.len() > 500);
    let mut failures = Vec::new();
    for case in cases {
        let id = case["id"].as_str().unwrap();
        let bytes = match case.get("inputBase64") {
            Some(b) => base64(b.as_str().unwrap()),
            None => case["input"].as_str().unwrap().as_bytes().to_vec(),
        };
        let golden = &expected["outcomes"][id];
        let mut case = case.clone();
        case["expected"] = golden.clone();
        let actual = outcome(case["op"].as_str().unwrap(), &bytes, &case);
        // Swift omits nil values from these outcome dictionaries; compare likewise.
        let normalize = |v: &Value| match v {
            Value::Object(map) => Value::Object(
                map.iter()
                    .filter(|(_, v)| !v.is_null())
                    .map(|(k, v)| (k.clone(), v.clone()))
                    .collect(),
            ),
            v => v.clone(),
        };
        if normalize(&actual) != normalize(golden) {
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
