#![allow(
    clippy::result_large_err,
    reason = "the crate's public BridgeResult intentionally stores BridgeError inline"
)]

use std::collections::{BTreeMap, HashSet};
use std::time::Duration;

use serde::{Deserialize, Serialize, de::DeserializeOwned};
use serde_json::Value;
use tokio_util::sync::CancellationToken;

use crate::error::BridgeResult;
use crate::output::InternalSpoolOwner;
use crate::ssh::{FixedOperationKind, FixedRunRequest, RootedPathInputs};

use super::protocol::{context, parse_u64, protocol_error};
use super::{RemoteBridge, RemoteContext, attach_fixed_result_context};

const STDOUT_LIMIT: u64 = 26 * 1024 * 1024;
const CLAUDE_FILE_LIMIT: u64 = 16 * 1024 * 1024;
const CONFIG_FILE_LIMIT: u64 = 2 * 1024 * 1024;
const FILE_KEYS: [&str; 5] = [
    "bridge_override",
    "project_mcp_json",
    "claude_json",
    "codex_toml",
    "gemini_json",
];

const DISCOVER_SCRIPT: &str = r#"
set +x
LC_ALL=C
export LC_ALL
cwd=$1
if base64 -d </dev/null >/dev/null 2>&1; then decode=-d
elif base64 -D </dev/null >/dev/null 2>&1; then decode=-D
else exit 2
fi

warn() { printf 'WARN\000%s: %s\000' "$key" "$1"; }

read_config() {
    key=$1
    file=$2
    max_bytes=$3
    [ -e "$file" ] || [ -L "$file" ] || return 0
    if [ ! -f "$file" ] || [ ! -r "$file" ]; then
        warn unreadable
        return
    fi

    # Take one bounded snapshot in memory. Base64 preserves arbitrary bytes
    # in the shell variable without putting config values in process argv.
    # A failed read or encoding adds a marker outside the base64 alphabet.
    data=$(
        exec 3>&1
        { head -c "$((max_bytes + 1))" 2>/dev/null <"$file" || printf '!' >&3; } |
            { base64 2>/dev/null || printf '!' >&3; } | tr -d '\r\n'
    ) || data='!'
    case "$data" in *'!'*) warn unreadable; return ;; esac
    size=$((${#data} / 4 * 3))
    case "$data" in *==) size=$((size - 2)) ;; *=) size=$((size - 1)) ;; esac
    if [ "$size" -gt "$max_bytes" ]; then
        warn oversized
        return
    fi
    printf 'FILE\000%s\000%s\000' "$key" "$size"
    command printf '%s' "$data" | base64 "$decode" 2>/dev/null || exit 2
}

if [ -n "${HOME-}" ]; then
    read_config bridge_override "$HOME/.config/codex-ssh-bridge/mcp.json" 2097152
fi
if [ -n "$cwd" ]; then
    read_config project_mcp_json "${cwd%/}/.mcp.json" 2097152
fi
if [ -n "${HOME-}" ]; then
    read_config claude_json "$HOME/.claude.json" 16777216
    read_config codex_toml "$HOME/.codex/config.toml" 2097152
    read_config gemini_json "$HOME/.gemini/config/mcp_config.json" 2097152
fi
"#;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum RemoteMcpTransportKind {
    Stdio,
    Http,
    Sse,
}

/// Intentionally does not implement Serialize. The launch environment stays internal.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct DiscoveredMcpServer {
    pub name: String,
    pub transport: RemoteMcpTransportKind,
    pub source: String,
    pub command: Option<String>,
    pub args: Vec<String>,
    pub env: BTreeMap<String, String>,
    pub cwd: Option<String>,
    pub startup_timeout_ms: Option<u64>,
    pub tool_timeout_ms: Option<u64>,
}

#[derive(Debug, Clone)]
pub(crate) struct DiscoveredMcpConfig {
    pub context: RemoteContext,
    pub servers: BTreeMap<String, DiscoveredMcpServer>,
    pub warnings: Vec<String>,
}

pub(crate) async fn discover(
    bridge: &RemoteBridge,
    host: &str,
    cwd: Option<&str>,
    cancel: CancellationToken,
) -> BridgeResult<DiscoveredMcpConfig> {
    let config = bridge.runner.config();
    config.require_discovered_alias(host)?;
    if let Some(cwd) = cwd {
        super::validate_path(cwd)?;
        if !cwd.starts_with('/') {
            return Err(super::absolute_path_required());
        }
    }
    let owner = InternalSpoolOwner::new();
    let result = bridge
        .execute_readonly_fixed(
            FixedRunRequest {
                kind: FixedOperationKind::ReadOnlyInMemory,
                host: host.to_owned(),
                script: DISCOVER_SCRIPT,
                args: vec![cwd.unwrap_or_default().to_owned()],
                stdin: None,
                rooted_paths: RootedPathInputs::default(),
                required_capabilities: &[],
                stdout_limit: STDOUT_LIMIT,
                stderr_limit: 16 * 1024,
                timeout: Duration::from_millis(config.limits().command_timeout_ms),
                cleanup: owner.registration(),
            },
            cancel,
        )
        .await?;
    let attach = |error| attach_fixed_result_context(error, host, &result);
    let bytes = result
        .in_memory_stdout
        .as_deref()
        .ok_or_else(|| attach(protocol_error("MCP config capture is missing")))?;
    let parsed = parse_discovered_configs(bytes, cwd).map_err(attach)?;
    Ok(DiscoveredMcpConfig {
        context: context(
            host.to_owned(),
            result.capability.physical_root.clone(),
            &result.shell,
            result.helper_mode,
        ),
        servers: parsed.servers,
        warnings: parsed.warnings,
    })
}

type ServerEntries = BTreeMap<String, Value>;

#[derive(Deserialize)]
struct JsonConfig {
    #[serde(default, rename = "mcpServers")]
    mcp_servers: ServerEntries,
}

#[derive(Deserialize)]
struct BridgeOverride {
    #[serde(default, rename = "mcpServers")]
    mcp_servers: ServerEntries,
    #[serde(default)]
    disabled: Vec<String>,
}

#[derive(Deserialize)]
struct ClaudeConfig {
    #[serde(default, rename = "mcpServers")]
    mcp_servers: ServerEntries,
    #[serde(default)]
    projects: BTreeMap<String, JsonConfig>,
}

#[derive(Deserialize)]
struct CodexConfig {
    #[serde(default)]
    mcp_servers: ServerEntries,
}

#[derive(Deserialize)]
struct ServerConfig {
    command: Option<String>,
    #[serde(default)]
    args: Vec<String>,
    #[serde(default)]
    env: BTreeMap<String, String>,
    cwd: Option<String>,
    url: Option<String>,
    #[serde(rename = "type")]
    kind: Option<String>,
    startup_timeout_sec: Option<f64>,
    tool_timeout_sec: Option<f64>,
}

#[derive(Debug, Default)]
struct ParsedConfigs {
    servers: BTreeMap<String, DiscoveredMcpServer>,
    warnings: Vec<String>,
}

fn parse_discovered_configs(mut bytes: &[u8], cwd: Option<&str>) -> BridgeResult<ParsedConfigs> {
    let mut parsed = ParsedConfigs::default();
    let mut files = BTreeMap::new();
    while !bytes.is_empty() {
        match field(&mut bytes)? {
            b"WARN" => parsed.warnings.push(sanitized_warning(field(&mut bytes)?)),
            b"FILE" => {
                let key = field(&mut bytes)?;
                let key = FILE_KEYS
                    .iter()
                    .copied()
                    .find(|known| known.as_bytes() == key)
                    .ok_or_else(|| protocol_error("MCP config file key is invalid"))?;
                let limit = if key == "claude_json" {
                    CLAUDE_FILE_LIMIT
                } else {
                    CONFIG_FILE_LIMIT
                };
                let size = parse_u64(field(&mut bytes)?)?;
                if size > limit {
                    return Err(protocol_error("MCP config payload is oversized"));
                }
                let (payload, rest) = bytes
                    .split_at_checked(size as usize)
                    .ok_or_else(|| protocol_error("MCP config payload is incomplete"))?;
                if files.insert(key, payload).is_some() {
                    return Err(protocol_error("MCP config file record is repeated"));
                }
                bytes = rest;
            }
            _ => return Err(protocol_error("MCP config record type is invalid")),
        }
    }

    let mut disabled = HashSet::new();
    if let Some(bytes) = files.get("bridge_override") {
        match json_object::<BridgeOverride>(bytes) {
            Some(config) => {
                disabled.extend(config.disabled);
                parsed.merge(config.mcp_servers, "bridge_override", &mut disabled);
            }
            None => parsed.malformed("bridge_override"),
        }
    }
    if let Some(bytes) = files.get("project_mcp_json") {
        parsed.merge_json(bytes, "project_mcp_json", &mut disabled);
    }
    if let Some(bytes) = files.get("claude_json") {
        match json_object::<ClaudeConfig>(bytes) {
            Some(mut config) => {
                if let Some(project) = cwd.and_then(|cwd| config.projects.remove(cwd)) {
                    parsed.merge(project.mcp_servers, "claude_project", &mut disabled);
                }
                parsed.merge(config.mcp_servers, "claude_user", &mut disabled);
            }
            None => parsed.malformed("claude_json"),
        }
    }
    if let Some(bytes) = files.get("codex_toml") {
        match std::str::from_utf8(bytes)
            .ok()
            .and_then(|text| toml::from_str::<CodexConfig>(text).ok())
        {
            Some(config) => parsed.merge(config.mcp_servers, "codex_user", &mut disabled),
            None => parsed.malformed("codex_toml"),
        }
    }
    if let Some(bytes) = files.get("gemini_json") {
        parsed.merge_json(bytes, "gemini_user", &mut disabled);
    }
    Ok(parsed)
}

impl ParsedConfigs {
    fn malformed(&mut self, file: &str) {
        self.warnings.push(format!("malformed MCP config: {file}"));
    }

    fn merge_json(&mut self, bytes: &[u8], source: &str, disabled: &mut HashSet<String>) {
        match json_object::<JsonConfig>(bytes) {
            Some(config) => self.merge(config.mcp_servers, source, disabled),
            None => self.malformed(source),
        }
    }

    fn merge(&mut self, entries: ServerEntries, source: &str, disabled: &mut HashSet<String>) {
        for (name, value) in entries {
            if self.servers.contains_key(&name) || disabled.contains(&name) {
                continue;
            }
            let is_disabled = if source == "codex_user" {
                value.get("enabled").and_then(Value::as_bool) == Some(false)
            } else {
                value.get("disabled").and_then(Value::as_bool) == Some(true)
            };
            if is_disabled {
                disabled.insert(name);
                continue;
            }
            let config = value
                .is_object()
                .then(|| serde_json::from_value::<ServerConfig>(value).ok())
                .flatten();
            match config {
                Some(config) => {
                    if let Some(server) = config.server(name, source) {
                        self.servers.insert(server.name.clone(), server);
                    }
                }
                None => self
                    .warnings
                    .push(format!("invalid MCP server entry: {source}")),
            }
        }
    }
}

fn json_object<T: DeserializeOwned>(bytes: &[u8]) -> Option<T> {
    if bytes.iter().find(|byte| !byte.is_ascii_whitespace()) != Some(&b'{') {
        return None;
    }
    serde_json::from_slice(bytes).ok()
}

impl ServerConfig {
    fn server(self, name: String, source: &str) -> Option<DiscoveredMcpServer> {
        use RemoteMcpTransportKind::{Http, Sse, Stdio};

        if self.args.iter().any(|arg| {
            let arg = arg.to_ascii_lowercase();
            arg.contains("codex-ssh-bridge") || arg.contains("cc-ssh-bridge")
        }) {
            return None;
        }
        let transport = if let Some(command) = &self.command {
            let basename = command
                .rsplit(['/', '\\'])
                .next()
                .unwrap_or(command)
                .to_ascii_lowercase();
            if command.is_empty()
                || basename.starts_with("codex-ssh-bridge")
                || basename.starts_with("cc-ssh-bridge")
            {
                return None;
            }
            Stdio
        } else {
            let url = self.url.as_deref().filter(|url| !url.is_empty())?;
            if self
                .kind
                .as_deref()
                .is_some_and(|kind| kind.eq_ignore_ascii_case("sse"))
                || url_path(url).ends_with("/sse")
            {
                Sse
            } else {
                Http
            }
        };
        Some(DiscoveredMcpServer {
            name,
            transport,
            source: source.to_owned(),
            command: self.command,
            args: self.args,
            env: self.env,
            cwd: self.cwd,
            startup_timeout_ms: timeout_ms(self.startup_timeout_sec, 120.0),
            tool_timeout_ms: timeout_ms(self.tool_timeout_sec, 3600.0),
        })
    }
}

fn url_path(url: &str) -> &str {
    let without_query = url.split(['?', '#']).next().unwrap_or(url);
    without_query
        .split_once("://")
        .map_or(without_query, |(_, authority_and_path)| {
            authority_and_path
                .find('/')
                .map_or("", |start| &authority_and_path[start..])
        })
}

fn timeout_ms(seconds: Option<f64>, max: f64) -> Option<u64> {
    seconds
        .filter(|seconds| seconds.is_finite())
        .map(|seconds| (seconds.clamp(1.0, max) * 1000.0).round() as u64)
}

fn field<'a>(bytes: &mut &'a [u8]) -> BridgeResult<&'a [u8]> {
    let end = memchr::memchr(0, bytes)
        .ok_or_else(|| protocol_error("MCP config field is not NUL terminated"))?;
    let (value, rest) = bytes.split_at(end);
    *bytes = &rest[1..];
    Ok(value)
}

fn sanitized_warning(bytes: &[u8]) -> String {
    if let Ok(warning) = std::str::from_utf8(bytes)
        && let Some((file, reason)) = warning.split_once(": ")
        && FILE_KEYS.contains(&file)
    {
        match reason {
            "unreadable" => return format!("unreadable MCP config: {file}"),
            "oversized" => return format!("oversized MCP config: {file}"),
            _ => {}
        }
    }
    "remote MCP config could not be read".to_owned()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn file(bytes: &mut Vec<u8>, key: &str, content: &str) {
        bytes.extend_from_slice(format!("FILE\0{key}\0{}\0", content.len()).as_bytes());
        bytes.extend_from_slice(content.as_bytes());
    }

    #[test]
    fn merges_all_sources_in_precedence_order() {
        let mut bytes = Vec::new();
        // Wire order does not control precedence.
        file(
            &mut bytes,
            "gemini_json",
            r#"{"mcpServers":{"gemini":{"command":"g"},"codex":{"command":"shadow"},"all":{"command":"shadow"}}}"#,
        );
        file(
            &mut bytes,
            "codex_toml",
            r#"
[mcp_servers.codex]
command = "c"
[mcp_servers.claude]
command = "shadow"
"#,
        );
        file(
            &mut bytes,
            "claude_json",
            r#"{
            "mcpServers":{"claude":{"command":"u"},"project":{"command":"shadow"}},
            "projects":{
                "/work":{"mcpServers":{"project":{"command":"p"},"mcp-json":{"command":"shadow"}}},
                "/other":{"mcpServers":{"other":{"command":"other"}}}
            }
        }"#,
        );
        file(
            &mut bytes,
            "project_mcp_json",
            r#"{"mcpServers":{"mcp-json":{"command":"j"},"all":{"command":"shadow"}}}"#,
        );
        file(
            &mut bytes,
            "bridge_override",
            r#"{"mcpServers":{"all":{"command":"override"}}}"#,
        );
        let parsed = parse_discovered_configs(&bytes, Some("/work")).unwrap();
        let found: Vec<_> = parsed
            .servers
            .values()
            .map(|server| {
                (
                    server.name.as_str(),
                    server.source.as_str(),
                    server.command.as_deref().unwrap(),
                )
            })
            .collect();
        assert_eq!(
            found,
            [
                ("all", "bridge_override", "override"),
                ("claude", "claude_user", "u"),
                ("codex", "codex_user", "c"),
                ("gemini", "gemini_user", "g"),
                ("mcp-json", "project_mcp_json", "j"),
                ("project", "claude_project", "p"),
            ]
        );
        assert!(parsed.warnings.is_empty());
        let user_only = parse_discovered_configs(&bytes, None).unwrap();
        assert_eq!(user_only.servers["project"].source, "claude_user");
    }

    #[test]
    fn honors_global_and_per_source_disable_flags() {
        let mut bytes = Vec::new();
        file(
            &mut bytes,
            "bridge_override",
            r#"{
            "disabled":["global","from-override"],
            "mcpServers":{"from-override":{"command":"mcp"}}
        }"#,
        );
        file(
            &mut bytes,
            "project_mcp_json",
            r#"{"mcpServers":{
            "json-off":{"disabled":true},
            "project-on":{"command":"mcp"}
        }}"#,
        );
        file(
            &mut bytes,
            "codex_toml",
            r#"
[mcp_servers.toml-off]
enabled = false
command = "mcp"
[mcp_servers.project-on]
enabled = false
"#,
        );
        file(
            &mut bytes,
            "gemini_json",
            r#"{"mcpServers":{
            "global":{"command":"mcp"},
            "json-off":{"command":"mcp"},
            "toml-off":{"command":"mcp"},
            "gemini-on":{"command":"gemini","disabled":false}
        }}"#,
        );
        let parsed = parse_discovered_configs(&bytes, Some("/project")).unwrap();
        assert_eq!(
            parsed
                .servers
                .keys()
                .map(String::as_str)
                .collect::<Vec<_>>(),
            ["gemini-on", "project-on"]
        );
    }

    #[test]
    fn filters_bridge_commands_and_arguments() {
        let mut bytes = Vec::new();
        file(
            &mut bytes,
            "bridge_override",
            r#"{"mcpServers":{
            "unix":{"command":"~/bin/Codex-SSH-Bridge-antigravity"},
            "windows":{"command":"C:\\bin\\CC-SSH-Bridge.exe"},
            "argument":{"command":"node","args":["--include=/etc/CoDeX-SsH-BrIdGe.mjs"]},
            "compat":{"command":"node","args":["cc-ssh-bridge-wrapper"]},
            "ok":{"command":"/opt/codex-ssh-bridge/bin/node","args":["other.mjs"]}
        }}"#,
        );
        let parsed = parse_discovered_configs(&bytes, None).unwrap();
        assert_eq!(
            parsed
                .servers
                .keys()
                .map(String::as_str)
                .collect::<Vec<_>>(),
            ["ok"]
        );
    }

    #[test]
    fn classifies_command_and_url_path_and_preserves_launch_fields() {
        let mut bytes = Vec::new();
        file(
            &mut bytes,
            "codex_toml",
            r#"
[mcp_servers.process]
command = "~/bin/server"
args = ["--flag", "value with spaces"]
cwd = "~/work"
url = "https://host/sse"
startup_timeout_sec = 1.375
tool_timeout_sec = 7200
[mcp_servers.process.env]
TOKEN = "private"
"#,
        );
        file(
            &mut bytes,
            "gemini_json",
            r#"{"mcpServers":{
            "by-path":{"url":"https://host/api/sse?token=example#part"},
            "by-type":{"url":"https://host/events","type":"sse"},
            "http":{"url":"https://host/mcp","headers":{"Authorization":"private"}},
            "hostname":{"url":"https://sse"},
            "query":{"url":"https://host/mcp?next=/sse"},
            "fragment":{"url":"https://host/mcp#/sse"}
        }}"#,
        );
        let parsed = parse_discovered_configs(&bytes, None).unwrap();
        assert_eq!(
            parsed.servers["process"],
            DiscoveredMcpServer {
                name: "process".to_owned(),
                transport: RemoteMcpTransportKind::Stdio,
                source: "codex_user".to_owned(),
                command: Some("~/bin/server".to_owned()),
                args: vec!["--flag".to_owned(), "value with spaces".to_owned()],
                env: BTreeMap::from([("TOKEN".to_owned(), "private".to_owned())]),
                cwd: Some("~/work".to_owned()),
                startup_timeout_ms: Some(1375),
                tool_timeout_ms: Some(3_600_000),
            }
        );
        for name in ["by-path", "by-type"] {
            assert_eq!(parsed.servers[name].transport, RemoteMcpTransportKind::Sse);
        }
        for name in ["http", "hostname", "query", "fragment"] {
            assert_eq!(parsed.servers[name].transport, RemoteMcpTransportKind::Http);
        }
        assert!(parsed.servers["http"].env.is_empty());
    }

    #[test]
    fn clamps_json_timeout_values_and_accepts_fractions() {
        let mut bytes = Vec::new();
        file(
            &mut bytes,
            "bridge_override",
            r#"{"mcpServers":{
            "short":{"command":"mcp","startup_timeout_sec":0,"tool_timeout_sec":-5},
            "long":{"command":"mcp","startup_timeout_sec":121,"tool_timeout_sec":3601},
            "fractional":{"command":"mcp","startup_timeout_sec":2,"tool_timeout_sec":3.125}
        }}"#,
        );
        let parsed = parse_discovered_configs(&bytes, None).unwrap();
        let timeout = |name: &str| {
            let server = &parsed.servers[name];
            (server.startup_timeout_ms, server.tool_timeout_ms)
        };
        assert_eq!(timeout("short"), (Some(1000), Some(1000)));
        assert_eq!(timeout("long"), (Some(120_000), Some(3_600_000)));
        assert_eq!(timeout("fractional"), (Some(2000), Some(3125)));
    }

    #[test]
    fn handles_malformed_sources_without_leaking_configuration() {
        let mut bytes = b"WARN\0claude_json: oversized\0WARN\0project_mcp_json: unreadable\0WARN\0SECRET_WARN\0".to_vec();
        file(&mut bytes, "bridge_override", "{\"SECRET_JSON\":\0");
        file(&mut bytes, "codex_toml", "SECRET_TOML = ?");
        file(
            &mut bytes,
            "gemini_json",
            r#"{"mcpServers":{
            "working":{"command":"mcp","env":{"PRIVATE_ENV":"working"}},
            "invalid":["PRIVATE_SERVER"]
        }}"#,
        );
        let parsed = parse_discovered_configs(&bytes, None).unwrap();
        assert_eq!(
            parsed
                .servers
                .keys()
                .map(String::as_str)
                .collect::<Vec<_>>(),
            ["working"]
        );
        assert_eq!(
            parsed.warnings,
            [
                "oversized MCP config: claude_json",
                "unreadable MCP config: project_mcp_json",
                "remote MCP config could not be read",
                "malformed MCP config: bridge_override",
                "malformed MCP config: codex_toml",
                "invalid MCP server entry: gemini_user",
            ]
        );
        let error = parse_discovered_configs(b"FILE\0claude_json\x0020\0SECRET_TRUNCATED", None)
            .unwrap_err();
        assert!(!error.message.contains("SECRET_TRUNCATED"));
    }
}
