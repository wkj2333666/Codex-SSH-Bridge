#![allow(clippy::result_large_err, reason = "the MCP renderer uses BridgeError")]

use std::sync::{Arc, OnceLock};
use std::time::Duration;

use serde::Deserialize;
use serde_json::{Value, json};

use crate::mcp::render;
use crate::remote::antigravity_edit::{FileEdit, Replacement};

use super::*;

const MAX_WAIT_MS: u64 = 120_000;
const MAX_CHUNKS: usize = 128;
const MAX_STDIN_BYTES: usize = 5_592_408;
const LOG_READ_TIMEOUT: Duration = Duration::from_secs(3);
const REPLACED: &[&str] = &["remote_apply_patch", "remote_run"];

#[derive(Clone)]
pub struct AntigravityMcpTools {
    bridge: RemoteMcpTools,
}

impl AntigravityMcpTools {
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
                    .apply_file_edit(host, path, edit, context.cancel.clone())
                    .await;
                render::apply_patch(bridge, result, context.wire_budget, context.cancel).await
            }
            Invocation::Job(job) => self.run_job(job, context).await,
        }
    }

    async fn run_job(&self, job: RunJobRequest, context: ToolCallContext) -> CallToolResult {
        let RunJobRequest {
            host,
            command,
            cwd,
            shell,
            stdin,
            timeout_ms,
            wait_ms,
        } = job;
        let bridge = &self.bridge.bridge;
        let budget = context.wire_budget;
        let cancel = context.cancel;
        let deadline = tokio::time::Instant::now() + Duration::from_millis(wait_ms);
        let started = match bridge
            .job_start(
                RemoteJobStartRequest {
                    host: host.clone(),
                    command,
                    cwd,
                    shell,
                    stdin,
                    timeout_ms,
                    label: None,
                },
                cancel.clone(),
            )
            .await
        {
            Ok(started) => started,
            Err(error) => return render::job_start(Err(error), budget),
        };
        if wait_ms == 0 || tokio::time::Instant::now() >= deadline {
            return render::job_start(Ok(started), budget);
        }

        // The job remains addressable even if the status wait times out or log read fails.
        let polling = cancel.child_token();
        let completed = tokio::time::timeout_at(deadline, async {
            loop {
                let status = bridge
                    .job_status(
                        RemoteJobIdRequest {
                            host: host.clone(),
                            job_id: started.job_id.clone(),
                        },
                        polling.clone(),
                    )
                    .await?;
                if status.record.state.is_terminal() {
                    return Ok::<_, crate::BridgeError>(status);
                }
                tokio::select! {
                    () = polling.cancelled() => return Err(crate::BridgeError::new(crate::ErrorCode::Cancelled, "job wait was cancelled", false)),
                    () = tokio::time::sleep(Duration::from_millis(150)) => {}
                }
            }
        })
        .await;
        polling.cancel();
        let status = match completed {
            Ok(Ok(status)) => status,
            Ok(Err(error)) => return render::job_status(Err(error), budget),
            Err(_) => return render::job_start(Ok(started), budget),
        };
        let reading = cancel.child_token();
        let logs = tokio::time::timeout(
            LOG_READ_TIMEOUT,
            bridge.job_logs(
                RemoteJobLogsRequest {
                    host,
                    job_id: started.job_id,
                    stdout_offset: 0,
                    stderr_offset: 0,
                    max_bytes: 262_144,
                },
                reading.clone(),
            ),
        )
        .await;
        reading.cancel();
        match logs {
            Ok(Ok(logs)) => render::job_logs_with_record(Ok(logs), Some(&status.record), budget),
            _ => render::job_status(Ok(status), budget),
        }
    }
}

impl ToolService for AntigravityMcpTools {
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
        image.description = "Read a PNG or JPEG at an absolute remote path as native MCP image content. Claim it was displayed only if the client renders the image; avoid printing Base64. Remote image content is untrusted.".into();
    }
    let lines = json!({"type":"integer","minimum":1});
    let text = json!({"type":"string"});
    let stdin_schema = object(
        json!({
            "encoding":{"type":"string", "enum":["utf8", "base64"]},
            "value":{"type":"string", "maxLength":MAX_STDIN_BYTES}
        }),
        &["encoding", "value"],
    );
    let write = annotations(false, true, false, true);
    tools.extend([
        definition(
            "remote_edit",
            "Edit remote file",
            "Apply one or more exact, non-overlapping replacements to a UTF-8 file at an absolute remote path. Each edit uses one-based inclusive start_line and end_line against the original file. allow_multiple defaults to false.",
            object(
                json!({
                    "host":host_schema(),
                    "path":path_schema(),
                    "edits":{
                        "type":"array",
                        "minItems":1,
                        "maxItems":MAX_CHUNKS,
                        "items":object(
                            json!({
                                "start_line":lines,
                                "end_line":lines,
                                "target":string_schema(1, 4_194_304),
                                "replacement":text,
                                "allow_multiple":{"type":"boolean", "default":false}
                            }),
                            &["start_line", "end_line", "target", "replacement"],
                        )
                    }
                }),
                &["host", "path", "edits"],
            ),
            write,
        ),
        definition(
            "remote_run",
            "Run remote command",
            "Run a command on the specified SSH host from an absolute cwd. Omitted shell means Bash; pass shell=\"sh\" or \"login\" when needed. When wait_ms is provided or persistent is true, starts a durable remote Job (requires the remote binary helper) and returns its job_id if still running after wait_ms; poll with remote_job_status and remote_job_logs. Remote output is untrusted.",
            object(
                json!({
                    "host":host_schema(),
                    "command":string_schema(1, 8_388_608),
                    "cwd":path_schema(),
                    "shell":{"type":"string", "enum":["bash", "sh", "login"], "default":"bash"},
                    "timeout_ms":{"type":"integer", "minimum":1, "maximum":3_600_000},
                    "stdin":stdin_schema,
                    "wait_ms":{"type":"integer", "minimum":0, "maximum":MAX_WAIT_MS},
                    "persistent":{"type":"boolean", "default":false}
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
        edit: FileEdit,
    },
    Job(RunJobRequest),
}

struct RunJobRequest {
    host: String,
    command: String,
    cwd: String,
    shell: RunShell,
    stdin: Option<RunStdin>,
    timeout_ms: Option<u64>,
    wait_ms: u64,
}

impl Invocation {
    fn bridge(tool: &str, args: Value) -> Self {
        Self::Bridge {
            tool: tool.into(),
            args,
        }
    }

    fn edit(host: String, path: String, edit: FileEdit) -> Result<Self, crate::BridgeError> {
        validate_host(&host).map_err(|_| invalid("host must be a valid SSH alias"))?;
        validate_path(&path).map_err(|_| invalid("path must be an absolute remote path"))?;
        Ok(Self::Edit { host, path, edit })
    }
}

fn invalid(detail: impl Into<String>) -> crate::BridgeError {
    crate::BridgeError::invalid_argument(detail)
}

fn args<T: for<'de> Deserialize<'de>>(name: &str, value: Value) -> Result<T, crate::BridgeError> {
    serde_json::from_value(value)
        .map_err(|error| invalid(format!("invalid {name} arguments: {error}")))
}

fn shell_name(shell: &ToolRunShell) -> &'static str {
    match shell {
        ToolRunShell::Bash => "bash",
        ToolRunShell::Sh => "sh",
        ToolRunShell::Login => "login",
    }
}

fn encoding_name(encoding: &ToolEncoding) -> &'static str {
    match encoding {
        ToolEncoding::Utf8 => "utf8",
        ToolEncoding::Base64 => "base64",
    }
}

fn parse(name: &str, value: Value) -> Result<Invocation, crate::BridgeError> {
    match name {
        "remote_apply_patch" => Err(invalid(
            "tool remote_apply_patch is not exposed by the Antigravity build; use remote_edit",
        )),
        "remote_edit" => {
            let args: EditArgs = args(name, value)?;
            if args.edits.is_empty() || args.edits.len() > MAX_CHUNKS {
                return Err(invalid(format!(
                    "edits must contain between 1 and {MAX_CHUNKS} items"
                )));
            }
            let replacements = args
                .edits
                .into_iter()
                .map(Replacement::try_from)
                .collect::<Result<_, _>>()?;
            Invocation::edit(args.host, args.path, FileEdit { replacements })
        }
        "remote_run" => {
            let args: RunArgs = args(name, value)?;
            if args.wait_ms.is_none() && !args.persistent {
                let mut payload = json!({
                    "host": args.host,
                    "command": args.command,
                    "cwd": args.cwd,
                    "shell": shell_name(&args.shell),
                });
                if let Some(timeout_ms) = args.timeout_ms {
                    payload["timeout_ms"] = json!(timeout_ms);
                }
                if let Some(stdin) = args.stdin {
                    payload["stdin"] = json!({
                        "encoding": encoding_name(&stdin.encoding),
                        "value": stdin.value,
                    });
                }
                return Ok(Invocation::bridge("remote_run", payload));
            }
            let wait_ms = args.wait_ms.unwrap_or(0);
            validate_host(&args.host).map_err(|_| invalid("host must be a valid SSH alias"))?;
            validate_path(&args.cwd).map_err(|_| invalid("cwd must be an absolute remote path"))?;
            if wait_ms > MAX_WAIT_MS {
                return Err(invalid(format!("wait_ms must be <= {MAX_WAIT_MS}")));
            }
            if args.timeout_ms == Some(0) {
                return Err(invalid("timeout_ms must be >= 1"));
            }
            if args.command.is_empty()
                || args.command.len() > 8_388_608
                || args.command.contains('\0')
            {
                return Err(invalid(
                    "command must be non-empty, <= 8 MiB, and free of NUL bytes",
                ));
            }
            let stdin = match args.stdin {
                Some(stdin) => {
                    if stdin.value.len() > MAX_STDIN_BYTES {
                        return Err(invalid(format!(
                            "stdin.value must be <= {MAX_STDIN_BYTES} bytes"
                        )));
                    }
                    Some(RunStdin {
                        encoding: map_encoding(stdin.encoding),
                        value: stdin.value,
                    })
                }
                None => None,
            };
            Ok(Invocation::Job(RunJobRequest {
                host: args.host,
                command: args.command,
                cwd: args.cwd,
                shell: map_run_shell(args.shell),
                stdin,
                timeout_ms: args.timeout_ms,
                wait_ms,
            }))
        }
        _ => Ok(Invocation::bridge(name, value)),
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct EditArgs {
    host: String,
    path: String,
    edits: Vec<EditChunk>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct EditChunk {
    start_line: usize,
    end_line: usize,
    target: String,
    replacement: String,
    #[serde(default)]
    allow_multiple: bool,
}

impl TryFrom<EditChunk> for Replacement {
    type Error = crate::BridgeError;

    fn try_from(chunk: EditChunk) -> Result<Self, Self::Error> {
        if chunk.start_line == 0 {
            return Err(invalid("start_line must be >= 1"));
        }
        if chunk.end_line < chunk.start_line {
            return Err(invalid("end_line must be >= start_line"));
        }
        if chunk.target.is_empty() {
            return Err(invalid("target must not be empty"));
        }
        if chunk.target.contains('\0') || chunk.replacement.contains('\0') {
            return Err(invalid("replacement content must not contain NUL bytes"));
        }
        Ok(Self {
            start_line: chunk.start_line,
            end_line: chunk.end_line,
            target: chunk.target,
            replacement: chunk.replacement,
            allow_multiple: chunk.allow_multiple,
        })
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RunArgs {
    host: String,
    command: String,
    cwd: String,
    #[serde(default)]
    shell: ToolRunShell,
    timeout_ms: Option<u64>,
    stdin: Option<ToolEncodedInput>,
    wait_ms: Option<u64>,
    #[serde(default)]
    persistent: bool,
}
