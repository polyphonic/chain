//! Golden parity for the MCP core: exact response bytes for synthetic sessions.
use chain_engine::mcp::{self, Call, State, Step};
use chain_engine::record::json::Json;
use chain_engine::record::Code;
use serde_json::Value;
use std::path::PathBuf;

#[test]
fn rust_mcp_core_matches_swift_golden_sessions() {
    let root = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../../Tests/Fixtures/parity");
    let input: Value =
        serde_json::from_slice(&std::fs::read(root.join("mcp.input.json")).unwrap()).unwrap();
    let expected: Value =
        serde_json::from_slice(&std::fs::read(root.join("mcp.expected.json")).unwrap()).unwrap();
    let mut failures = Vec::new();
    for (index, (session, golden)) in input["sessions"]
        .as_array()
        .unwrap()
        .iter()
        .zip(expected["responses"].as_array().unwrap())
        .enumerate()
    {
        let mut state = State::new("synthetic-agent", 0.0).unwrap();
        for (frame, (text, want)) in session
            .as_array()
            .unwrap()
            .iter()
            .zip(golden.as_array().unwrap())
            .enumerate()
        {
            let actual = match mcp::handle(&mut state, text.as_str().unwrap().as_bytes()) {
                Step::Silent => "silent".to_owned(),
                Step::Reply(reply) => reply,
                Step::Tool {
                    id,
                    name,
                    arguments,
                } => match mcp::start_tool(&mut state, &name, &arguments, 0.0) {
                    Err(code) => mcp::tool_call_error(&id, code, &name),
                    // The synthetic store is empty and holds no grants.
                    Ok(call @ Call::List { .. }) => mcp::finish_list(
                        &id,
                        &call,
                        &Json::Array(vec![]),
                        &[],
                        &Json::Array(vec![]),
                    )
                    .unwrap(),
                    Ok(Call::Read { .. }) => mcp::tool_error(&id, Code::Denied),
                    Ok(Call::Audit) => panic!("audit success is not deterministic"),
                    Ok(Call::GitCommit { .. } | Call::Chainpass(_)) => {
                        panic!("dedicated operations are unavailable to default clients")
                    }
                },
            };
            if actual != want.as_str().unwrap() {
                failures.push(format!(
                    "session {index} frame {frame}\n  rust:  {actual}\n  swift: {}",
                    want.as_str().unwrap()
                ));
            }
        }
    }
    assert!(
        failures.is_empty(),
        "{} frames differ:\n{}",
        failures.len(),
        failures.join("\n")
    );
}
