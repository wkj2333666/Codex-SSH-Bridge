#![cfg(all(unix, feature = "antigravity"))]

use std::os::unix::fs::PermissionsExt;
use std::process::Stdio;
use std::time::Duration;

use serde_json::{Value, json};
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
use tokio::process::Command;

#[tokio::test]
async fn binary_exposes_antigravity_tools_and_rejects_codex_patch() {
    let private = tempfile::tempdir().unwrap();
    let config = private.path().join("config.toml");
    std::fs::write(&config, "version = 2\n").unwrap();
    std::fs::set_permissions(&config, std::fs::Permissions::from_mode(0o600)).unwrap();

    let mut child = Command::new(env!("CARGO_BIN_EXE_codex-ssh-bridge"))
        .arg("mcp")
        .env("CODEX_SSH_BRIDGE_CONFIG", config)
        .env("XDG_RUNTIME_DIR", private.path())
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .kill_on_drop(true)
        .spawn()
        .unwrap();
    let mut input = child.stdin.take().unwrap();
    let mut output = BufReader::new(child.stdout.take().unwrap()).lines();
    let requests = [
        json!({"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-11-25","capabilities":{},"clientInfo":{"name":"antigravity-smoke","version":"1"}}}),
        json!({"jsonrpc":"2.0","method":"notifications/initialized"}),
        json!({"jsonrpc":"2.0","id":2,"method":"tools/list"}),
        json!({"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"remote_apply_patch","arguments":{"host":"dev","patch":"*** Begin Patch\n*** End Patch"}}}),
        json!({"jsonrpc":"2.0","id":4,"method":"tools/call","params":{"name":"remote_edit","arguments":{"host":"dev","path":"/tmp/file","edits":[]}}}),
    ];
    for request in requests {
        input
            .write_all(format!("{request}\n").as_bytes())
            .await
            .unwrap();
    }
    let mut responses = Vec::new();
    for _ in 0..4 {
        let line = tokio::time::timeout(Duration::from_secs(5), output.next_line())
            .await
            .unwrap()
            .unwrap()
            .unwrap();
        responses.push(serde_json::from_str::<Value>(&line).unwrap());
    }
    let list = responses
        .iter()
        .find(|response| response["id"] == 2)
        .unwrap();
    let tools = list["result"]["tools"].as_array().unwrap();
    let fields = |name: &str| {
        &tools.iter().find(|tool| tool["name"] == name).unwrap()["inputSchema"]["properties"]
    };
    assert!(fields("remote_read").get("paths").is_some());
    assert!(fields("remote_write").get("path").is_some());
    assert!(fields("remote_list").get("path").is_some());
    assert!(fields("remote_edit").get("edits").is_some());
    assert!(fields("remote_run").get("wait_ms").is_some());
    assert!(fields("remote_run").get("persistent").is_some());
    assert!(fields("remote_run").get("shell").is_some());
    assert!(fields("remote_run").get("timeout_ms").is_some());
    assert!(fields("remote_run").get("stdin").is_some());
    assert!(fields("remote_forward_port").get("remote_port").is_some());
    assert!(
        tools
            .iter()
            .all(|tool| tool["name"].as_str().unwrap().starts_with("remote_"))
    );
    assert!(
        tools
            .iter()
            .all(|tool| tool["name"] != "remote_apply_patch")
    );

    let unknown_patch = responses
        .iter()
        .find(|response| response["id"] == 3)
        .unwrap();
    assert_eq!(unknown_patch["error"]["code"], -32602);

    let invalid_edit = responses
        .iter()
        .find(|response| response["id"] == 4)
        .unwrap();
    assert_eq!(invalid_edit["result"]["isError"], true);
    assert!(
        invalid_edit["result"]["content"][0]["text"]
            .as_str()
            .unwrap()
            .contains("edits")
    );
    drop(input);
    assert!(
        tokio::time::timeout(Duration::from_secs(5), child.wait())
            .await
            .unwrap()
            .unwrap()
            .success()
    );
}
