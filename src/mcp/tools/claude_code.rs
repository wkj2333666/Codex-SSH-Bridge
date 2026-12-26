#![allow(clippy::result_large_err, reason = "the MCP renderer uses BridgeError")]

use crate::BridgeError;
use crate::mcp::render;
use crate::remote::claude_edit::ClaudeFileEdit;

use super::*;

const MAX_EDIT_BYTES: usize = 4_194_304;
const MAX_COMMAND_BYTES: usize = 8_388_608;
const MAX_TIMEOUT_MS: u64 = 3_600_000;
const MAX_STDIN_BYTES: usize = 5_592_408;
const REPLACED: &[&str] = &["remote_apply_patch", "remote_run"];

#[derive(Clone)]
pub struct ClaudeCodeMcpTools {
    bridge: RemoteMcpTools,
}

impl ClaudeCodeMcpTools {
    pub fn new(bridge: Arc<RemoteBridge>) -> Self {
        Self {
            bridge: RemoteMcpTools::new(bridge),
        }
    }

    async fn invoke(
        &self,
        name: String,
        arguments: Value,
        context: ToolCallContext,
    ) -> CallToolResult {
        let parsed = match parse(&name, arguments) {
            Ok(parsed) => parsed,
            Err(error) => return render::render_error(error, context.wire_budget),
        };
        match parsed {
            Invocation::Bridge { tool, args } => self.bridge.call(tool, args, context).await,
            Invocation::Edit { host, path, edit } => {
                let bridge = Arc::clone(&self.bridge.bridge);
                let result = bridge
                    .apply_claude_edit(host, path, edit, context.cancel.clone())
                    .await;
                render::apply_patch(bridge, result, context.wire_budget, context.cancel).await
            }
            Invocation::Job(request) => {
                let result = self.bridge.bridge.job_start(request, context.cancel).await;
                render::job_start(result, context.wire_budget)
            }
        }
    }
}

impl ToolService for ClaudeCodeMcpTools {
    fn definitions(&self) -> &[ToolDefinition] {
        static DEFINITIONS: OnceLock<Vec<ToolDefinition>> = OnceLock::new();
        DEFINITIONS.get_or_init(definitions)
    }

    fn call(&self, name: String, arguments: Value, context: ToolCallContext) -> ToolFuture {
        let tools = self.clone();
        Box::pin(async move { tools.invoke(name, arguments, context).await })
    }

    fn shutdown(&self) -> ShutdownFuture<'_> {
        self.bridge.shutdown()
    }
}

fn definitions() -> Vec<ToolDefinition> {
    let mut tools = tool_definitions()
        .iter()
        .filter(|tool| !REPLACED.contains(&tool.name.as_str()))
        .cloned()
        .collect::<Vec<_>>();
    if let Some(image) = tools
        .iter_mut()
        .find(|tool| tool.name == "remote_view_image")
    {
        image.description = "Read a PNG or JPEG at an absolute remote path as native MCP image content. Do not print Base64 or treat the remote path as a local attachment.".into();
    }
    let write = annotations(false, true, false, true);
    tools.extend([
        definition(
            "remote_edit",
            "Edit remote file",
            "Perform an exact literal string replacement in a UTF-8 file at an absolute remote path. old_string must differ from new_string and, unless replace_all is true, must match exactly once in the file.",
            object(
                json!({
                    "host": host_schema(),
                    "path": path_schema(),
                    "old_string": string_schema(1, MAX_EDIT_BYTES),
                    "new_string": {"type":"string", "maxLength":MAX_EDIT_BYTES},
                    "replace_all": {"type":"boolean", "default":false}
                }),
                &["host", "path", "old_string", "new_string"],
            ),
            write,
        ),
        definition(
            "remote_run",
            "Run remote command",
            "Run a command on the specified SSH host from an absolute cwd. Omitted shell means Bash; pass shell=\"sh\" or \"login\" when needed. When run_in_background is true, starts a durable remote Job immediately (requires the remote binary helper) and returns its job_id; inspect with remote_job_status and remote_job_logs, or stop with remote_job_cancel.",
            object(
                json!({
                    "host": host_schema(),
                    "command": string_schema(1, MAX_COMMAND_BYTES),
                    "cwd": path_schema(),
                    "shell": {"type":"string", "enum":["bash", "sh", "login"], "default":"bash"},
                    "timeout_ms": {"type":"integer", "minimum":1, "maximum":MAX_TIMEOUT_MS},
                    "stdin": object(
                        json!({
                            "encoding": {"type":"string", "enum":["utf8", "base64"]},
                            "value": {"type":"string", "maxLength":MAX_STDIN_BYTES}
                        }),
                        &["encoding", "value"],
                    ),
                    "run_in_background": {"type":"boolean", "default":false}
                }),
                &["host", "command", "cwd"],
            ),
            write,
        ),
    ]);
    tools
}

enum Invocation {
    Bridge {
        tool: String,
        args: Value,
    },
    Edit {
        host: String,
        path: String,
        edit: ClaudeFileEdit,
    },
    Job(RemoteJobStartRequest),
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct EditArgs {
    host: String,
    path: String,
    old_string: String,
    new_string: String,
    #[serde(default)]
    replace_all: bool,
}

fn parse(name: &str, value: Value) -> Result<Invocation, BridgeError> {
    match name {
        "remote_apply_patch" => Err(invalid(
            "tool remote_apply_patch is not exposed by the Claude Code build; use remote_edit",
        )),
        "remote_edit" => parse_edit(value),
        "remote_run" => parse_run(value),
        _ => Ok(Invocation::Bridge {
            tool: name.into(),
            args: value,
        }),
    }
}

fn parse_edit(value: Value) -> Result<Invocation, BridgeError> {
    if !value.is_object() {
        return Err(invalid("invalid remote_edit arguments"));
    }
    let EditArgs {
        host,
        path,
        old_string,
        new_string,
        replace_all,
    } = deserialize(value).map_err(|()| invalid("invalid remote_edit arguments"))?;
    validate_host(&host).map_err(|_| invalid("host must be a valid SSH alias"))?;
    if path.contains('\0') || validate_path(&path).is_err() {
        return Err(invalid("path must be a valid absolute remote path"));
    }
    if old_string.is_empty() || old_string.len() > MAX_EDIT_BYTES {
        return Err(invalid(format!(
            "old_string must contain between 1 and {MAX_EDIT_BYTES} bytes"
        )));
    }
    if new_string.len() > MAX_EDIT_BYTES {
        return Err(invalid(format!(
            "new_string must contain at most {MAX_EDIT_BYTES} bytes"
        )));
    }
    if old_string == new_string {
        return Err(invalid("new_string must differ from old_string"));
    }
    if old_string.contains('\0') || new_string.contains('\0') {
        return Err(invalid("replacement content must not contain NUL bytes"));
    }
    Ok(Invocation::Edit {
        host,
        path,
        edit: ClaudeFileEdit {
            old_string,
            new_string,
            replace_all,
        },
    })
}

fn parse_run(mut value: Value) -> Result<Invocation, BridgeError> {
    let args = value
        .as_object_mut()
        .ok_or_else(|| invalid("invalid remote_run arguments"))?;
    match args.remove("run_in_background") {
        None | Some(Value::Bool(false)) => {
            return Ok(Invocation::Bridge {
                tool: "remote_run".into(),
                args: value,
            });
        }
        Some(Value::Bool(true)) => {}
        Some(_) => return Err(invalid("run_in_background must be a boolean")),
    }

    let RunArgs {
        host,
        command,
        cwd,
        shell,
        timeout_ms,
        stdin,
    } = deserialize(value).map_err(|()| invalid("invalid remote_run arguments"))?;
    validate_host(&host).map_err(|_| invalid("host must be a valid SSH alias"))?;
    if cwd.contains('\0') || validate_path(&cwd).is_err() {
        return Err(invalid("cwd must be a valid absolute remote path"));
    }
    if command.is_empty() || command.len() > MAX_COMMAND_BYTES || command.contains('\0') {
        return Err(invalid(
            "command must be non-empty, <= 8 MiB, and free of NUL bytes",
        ));
    }
    validate_optional_range(timeout_ms, 1, MAX_TIMEOUT_MS)
        .map_err(|_| invalid(format!("timeout_ms must be between 1 and {MAX_TIMEOUT_MS}")))?;
    if stdin
        .as_ref()
        .is_some_and(|stdin| stdin.value.len() > MAX_STDIN_BYTES)
    {
        return Err(invalid(format!(
            "stdin.value must contain at most {MAX_STDIN_BYTES} bytes"
        )));
    }
    Ok(Invocation::Job(RemoteJobStartRequest {
        host,
        command,
        cwd,
        shell: map_run_shell(shell),
        stdin: stdin.map(|stdin| RunStdin {
            encoding: map_encoding(stdin.encoding),
            value: stdin.value,
        }),
        timeout_ms,
        label: None,
    }))
}

fn invalid(detail: impl Into<String>) -> BridgeError {
    BridgeError::invalid_argument(detail)
}

#[cfg(test)]
mod tests {
    use crate::ErrorCode;

    use super::*;

    #[test]
    fn definitions_expose_the_claude_code_surface() {
        let tools = definitions();
        assert_eq!(tools.len(), 26);
        assert!(tools.iter().all(|tool| tool.name.starts_with("remote_")));
        assert!(!tools.iter().any(|tool| tool.name == "remote_apply_patch"));
        for name in [
            "remote_skills",
            "remote_mcp_list",
            "remote_mcp_call",
            "remote_mcp_close",
        ] {
            assert!(tools.iter().any(|tool| tool.name == name), "missing {name}");
        }

        let tool = |name: &str| tools.iter().find(|tool| tool.name == name).unwrap();
        assert_eq!(
            tool("remote_view_image").description,
            "Read a PNG or JPEG at an absolute remote path as native MCP image content. Do not print Base64 or treat the remote path as a local attachment."
        );

        let edit = &tool("remote_edit").input_schema;
        assert_eq!(edit["additionalProperties"], false);
        assert_eq!(
            edit["required"],
            json!(["host", "path", "old_string", "new_string"])
        );
        assert_eq!(
            edit["properties"],
            json!({
                "host": host_schema(),
                "path": path_schema(),
                "old_string": {"type":"string", "minLength":1, "maxLength":4_194_304},
                "new_string": {"type":"string", "maxLength":4_194_304},
                "replace_all": {"type":"boolean", "default":false}
            })
        );

        let run = &tool("remote_run").input_schema;
        let mut expected = tool_definitions()
            .iter()
            .find(|tool| tool.name == "remote_run")
            .unwrap()
            .input_schema
            .clone();
        expected["properties"]["run_in_background"] = json!({"type":"boolean", "default":false});
        assert_eq!(*run, expected);
    }

    fn assert_invalid(name: &str, args: Value) -> BridgeError {
        let error = parse(name, args).err().expect("expected invalid arguments");
        assert_eq!(error.code, ErrorCode::InvalidArgument);
        error
    }

    #[test]
    fn parse_edit_preserves_literal_strings_and_defaults_to_one_match() {
        let mut args = json!({
            "host":"dev", "path":"/file", "old_string":" text\r\n", "new_string":""
        });
        let Invocation::Edit { host, path, edit } = parse("remote_edit", args.clone()).unwrap()
        else {
            panic!("expected an edit invocation");
        };
        assert_eq!(host, "dev");
        assert_eq!(path, "/file");
        assert_eq!(edit.old_string, " text\r\n");
        assert!(edit.new_string.is_empty());
        assert!(!edit.replace_all);

        args["replace_all"] = json!(true);
        assert!(matches!(
            parse("remote_edit", args).unwrap(),
            Invocation::Edit { edit, .. } if edit.replace_all
        ));
    }

    #[test]
    fn parse_edit_rejects_invalid_arguments() {
        let valid = json!({"host":"dev", "path":"/file", "old_string":"old", "new_string":"new"});
        for (field, value) in [
            ("host", json!("-dev")),
            ("path", json!("relative")),
            ("path", json!("/file\0")),
            ("old_string", json!("")),
            ("new_string", json!("old")),
            ("old_string", json!("old\0")),
            ("new_string", json!("new\0")),
            ("old_string", json!("é".repeat(MAX_EDIT_BYTES / 2 + 1))),
            ("new_string", json!("é".repeat(MAX_EDIT_BYTES / 2 + 1))),
            ("replace_all", json!("true")),
            ("extra", json!(true)),
        ] {
            let mut args = valid.clone();
            args[field] = value;
            assert_invalid("remote_edit", args);
        }
        assert_invalid("remote_edit", json!(["dev", "/file", "old", "new"]));
        assert_invalid(
            "remote_edit",
            json!({"host":"dev", "path":"/file", "old_string":"old"}),
        );
    }

    #[test]
    fn parse_run_routes_sync_and_background_calls() {
        let payload = json!({
            "host":"dev", "command":"cat", "cwd":"/tmp", "shell":"sh", "timeout_ms":250,
            "stdin":{"encoding":"base64", "value":"YQ=="}
        });
        let mut explicit_sync = payload.clone();
        explicit_sync["run_in_background"] = json!(false);
        for args in [payload.clone(), explicit_sync] {
            let Invocation::Bridge { tool, args } = parse("remote_run", args).unwrap() else {
                panic!("expected the synchronous bridge tool");
            };
            assert_eq!(tool, "remote_run");
            assert_eq!(args, payload);
            assert!(parse_tool_arguments(&tool, args).is_ok());
        }

        let mut background = payload;
        background["run_in_background"] = json!(true);
        let Invocation::Job(request) = parse("remote_run", background).unwrap() else {
            panic!("expected a job invocation");
        };
        assert_eq!(request.host, "dev");
        assert_eq!(request.command, "cat");
        assert_eq!(request.cwd, "/tmp");
        assert_eq!(request.shell, RunShell::Sh);
        assert_eq!(request.timeout_ms, Some(250));
        assert_eq!(request.label, None);
        assert_eq!(
            request.stdin,
            Some(RunStdin {
                encoding: WriteEncoding::Base64,
                value: "YQ==".into(),
            })
        );
    }

    #[test]
    fn parse_background_run_checks_timeout_bounds_and_argument_shape() {
        let valid = json!({"host":"dev", "command":"true", "cwd":"/", "run_in_background":true});
        for timeout in [1, MAX_TIMEOUT_MS] {
            let mut args = valid.clone();
            args["timeout_ms"] = json!(timeout);
            assert!(matches!(
                parse("remote_run", args).unwrap(),
                Invocation::Job(request) if request.shell == RunShell::Bash && request.timeout_ms == Some(timeout)
            ));
        }
        for (field, value) in [
            ("timeout_ms", json!(0)),
            ("timeout_ms", json!(MAX_TIMEOUT_MS + 1)),
            ("host", json!("-dev")),
            ("cwd", json!("tmp")),
            ("cwd", json!("/tmp\0")),
            ("command", json!("")),
            ("command", json!("true\0")),
            ("command", json!("é".repeat(MAX_COMMAND_BYTES / 2 + 1))),
            ("shell", json!("fish")),
            (
                "stdin",
                json!({"encoding":"utf8", "value":"", "extra":true}),
            ),
            (
                "stdin",
                json!({"encoding":"utf8", "value":"é".repeat(MAX_STDIN_BYTES / 2 + 1)}),
            ),
            ("extra", json!(true)),
            ("run_in_background", json!("true")),
            ("run_in_background", Value::Null),
        ] {
            let mut args = valid.clone();
            args[field] = value;
            assert_invalid("remote_run", args);
        }
    }

    #[test]
    fn parse_rejects_the_replaced_patch_tool() {
        let error = assert_invalid("remote_apply_patch", json!({}));
        assert!(error.message.contains("use remote_edit"));
    }
}
