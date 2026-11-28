#![cfg(all(unix, feature = "antigravity"))]

use std::os::unix::fs::PermissionsExt;
use std::process::Stdio;
use std::time::Duration;

use serde_json::{Value, json};
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
use tokio::process::Command;

#[tokio::test]
async fn binary_exposes_antigravity_tools_and_rejects_codex_arguments() {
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
        json!({"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"view_file","arguments":{"host":"dev","paths":["/tmp/file"]}}}),
    ];
    for request in requests {
        input
            .write_all(format!("{request}\n").as_bytes())
            .await
            .unwrap();
    }
    let mut responses = Vec::new();
    for _ in 0..3 {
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
    assert!(fields("view_file").get("AbsolutePath").is_some());
    assert!(fields("view_file").get("IsSkillFile").is_none());
    assert!(fields("write_to_file").get("Description").is_none());
    assert!(fields("write_to_file").get("IsArtifact").is_none());
    assert!(fields("replace_file_content").get("Instruction").is_none());
    assert!(fields("run_command").get("WaitMsBeforeAsync").is_some());
    assert!(fields("run_command").get("shell").is_some());
    assert!(fields("run_command").get("timeout_ms").is_some());
    assert!(fields("run_command").get("stdin").is_some());
    assert!(fields("run_command").get("RequestedTerminalID").is_none());
    assert!(
        fields("multi_replace_file_content")
            .get("ReplacementChunks")
            .is_some()
    );
    assert!(fields("remote_forward_port").get("remote_port").is_some());
    assert!(
        tools
            .iter()
            .all(|tool| tool["name"] != "remote_apply_patch" && tool["name"] != "remote_run")
    );
    let rejected = responses
        .iter()
        .find(|response| response["id"] == 3)
        .unwrap();
    assert_eq!(rejected["result"]["isError"], true);
    assert!(
        rejected["result"]["content"][0]["text"]
            .as_str()
            .unwrap()
            .contains("view_file")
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
