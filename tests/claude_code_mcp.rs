#![cfg(all(unix, feature = "claude-code"))]

use std::os::unix::fs::PermissionsExt;
use std::process::Stdio;
use std::time::Duration;

use serde_json::{Value, json};
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
use tokio::process::Command;

#[tokio::test]
async fn binary_exposes_claude_code_tools_and_rejects_codex_patch() {
    let private = tempfile::tempdir().unwrap();
    let config = private.path().join("config.toml");
    std::fs::write(&config, "version = 2\n").unwrap();
    std::fs::set_permissions(&config, std::fs::Permissions::from_mode(0o600)).unwrap();

    let mut child = Command::new(env!("CARGO_BIN_EXE_codex-ssh-bridge"))
        .arg("mcp")
        .env("HOME", private.path())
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
        json!({
            "jsonrpc": "2.0",
            "id": 1,
            "method": "initialize",
            "params": {
                "protocolVersion": "2025-11-25",
                "capabilities": {},
                "clientInfo": {"name": "claude-code-smoke", "version": "1"}
            }
        }),
        json!({"jsonrpc": "2.0", "method": "notifications/initialized"}),
        json!({"jsonrpc": "2.0", "id": 2, "method": "tools/list"}),
        json!({
            "jsonrpc": "2.0",
            "id": 3,
            "method": "tools/call",
            "params": {
                "name": "remote_apply_patch",
                "arguments": {"host": "dev", "patch": "*** Begin Patch\n*** End Patch"}
            }
        }),
        json!({
            "jsonrpc": "2.0",
            "id": 4,
            "method": "tools/call",
            "params": {
                "name": "remote_edit",
                "arguments": {
                    "host": "dev", "path": "/tmp/file", "old_string": "alpha", "new_string": "alpha"
                }
            }
        }),
        json!({
            "jsonrpc": "2.0",
            "id": 5,
            "method": "tools/call",
            "params": {
                "name": "remote_edit",
                "arguments": {
                    "host": "dev", "path": "/tmp/file", "old_string": "alpha", "new_string": "beta",
                    "unexpected": true
                }
            }
        }),
    ];
    for request in requests {
        input
            .write_all(format!("{request}\n").as_bytes())
            .await
            .unwrap();
    }

    let mut responses = Vec::new();
    for _ in 0..5 {
        let line = tokio::time::timeout(Duration::from_secs(5), output.next_line())
            .await
            .unwrap()
            .unwrap()
            .unwrap();
        responses.push(serde_json::from_str::<Value>(&line).unwrap());
    }
    let response = |id: i64| {
        responses
            .iter()
            .find(|response| response["id"] == id)
            .unwrap_or_else(|| panic!("missing response {id}: {responses:?}"))
    };
    assert_eq!(response(1)["result"]["protocolVersion"], "2025-11-25");
    let tools = response(2)["result"]["tools"].as_array().unwrap();
    assert_eq!(tools.len(), 26);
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
    for name in [
        "remote_skills",
        "remote_mcp_list",
        "remote_mcp_call",
        "remote_mcp_close",
    ] {
        assert!(
            tools.iter().any(|tool| tool["name"] == name),
            "missing {name}"
        );
    }

    let tool = |name: &str| tools.iter().find(|tool| tool["name"] == name).unwrap();
    let edit = &tool("remote_edit")["inputSchema"]["properties"];
    for field in ["host", "path", "old_string", "new_string", "replace_all"] {
        assert!(edit.get(field).is_some(), "remote_edit omits {field}");
    }
    for field in ["edits", "start_line"] {
        assert!(edit.get(field).is_none(), "remote_edit exposes {field}");
    }
    let run = &tool("remote_run")["inputSchema"]["properties"];
    for field in ["run_in_background", "shell", "timeout_ms", "stdin"] {
        assert!(run.get(field).is_some(), "remote_run omits {field}");
    }
    for field in ["wait_ms", "persistent"] {
        assert!(run.get(field).is_none(), "remote_run exposes {field}");
    }
    assert!(
        !tool("remote_view_image")["description"]
            .as_str()
            .unwrap()
            .contains("code-mode")
    );

    assert_eq!(response(3)["error"]["code"], -32602);
    for id in [4, 5] {
        let result = &response(id)["result"];
        assert_eq!(result["isError"], true, "{}", response(id));
        assert_eq!(
            result["structuredContent"]["error"]["code"], "INVALID_ARGUMENT",
            "{result}"
        );
    }

    drop(input);
    assert!(
        tokio::time::timeout(Duration::from_secs(5), child.wait())
            .await
            .unwrap()
            .unwrap()
            .success()
    );
}

#[test]
fn install_and_uninstall_exit_with_claude_code_guidance() {
    let home = tempfile::tempdir().unwrap();
    for subcommand in ["install", "uninstall"] {
        let output = std::process::Command::new(env!("CARGO_BIN_EXE_codex-ssh-bridge"))
            .arg(subcommand)
            .env("HOME", home.path())
            .output()
            .unwrap();
        let stderr = String::from_utf8_lossy(&output.stderr);
        assert_eq!(output.status.code(), Some(2), "{subcommand}: {stderr}");
        assert!(stderr.contains("Claude Code"), "{subcommand}: {stderr}");
    }
}
