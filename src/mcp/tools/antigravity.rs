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
const REPLACED: &[&str] = &[
    "remote_list",
    "remote_read",
    "remote_write",
    "remote_apply_patch",
    "remote_run",
];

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
            Invocation::Job {
                host,
                command,
                cwd,
                wait_ms,
            } => self.run_job(host, command, cwd, wait_ms, context).await,
        }
    }

    async fn run_job(
        &self,
        host: String,
        command: String,
        cwd: String,
        wait_ms: u64,
        context: ToolCallContext,
    ) -> CallToolResult {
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
                    shell: RunShell::Bash,
                    stdin: None,
                    timeout_ms: None,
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

        // The job remains addressable even if the status or log read fails.
        let polling = cancel.child_token();
        let completed = tokio::time::timeout_at(deadline, async {
            loop {
                let status = bridge.job_status(RemoteJobIdRequest {
                    host: host.clone(), job_id: started.job_id.clone(),
                }, polling.clone()).await?;
                if status.record.state.is_terminal() {
                    return Ok::<_, crate::BridgeError>(status);
                }
                tokio::select! {
                    () = polling.cancelled() => return Err(crate::BridgeError::new(crate::ErrorCode::Cancelled, "job wait was cancelled", false)),
                    () = tokio::time::sleep(Duration::from_millis(150)) => {}
                }
            }
        }).await;
        polling.cancel();
        let Ok(Ok(status)) = completed else {
            return render::job_start(Ok(started), budget);
        };
        let reading = cancel.child_token();
        let logs = tokio::time::timeout_at(
            deadline,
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
    let lint_ids = json!({"type":"array","items":{"type":"string"}});
    let metadata = json!({"type":"object"});
    let read = annotations(true, false, true, true);
    let write = annotations(false, true, false, true);
    tools.extend([
        definition("list_dir", "List remote directory", "List entries in DirectoryPath on the specified SSH host.", object(json!({
            "host":host_schema(), "DirectoryPath":path_schema()
        }), &["host","DirectoryPath"]), read),
        definition("view_file", "View remote file", "Read one remote file. StartLine and EndLine are inclusive, one-based, and the output is bounded.", object(json!({
            "host":host_schema(),"AbsolutePath":path_schema(),"StartLine":lines,"EndLine":lines,"IsSkillFile":{"type":"boolean"}
        }), &["host","AbsolutePath"]), read),
        definition("write_to_file", "Write remote file", "Write UTF-8 content to a remote file. Set Overwrite to allow replacing an existing file. Antigravity artifacts are handled by the client.", object(json!({
            "host":host_schema(),"TargetFile":path_schema(),"Overwrite":{"type":"boolean"},"CodeContent":text,"Description":text,
            "IsArtifact":{"type":"boolean"},"ArtifactMetadata":metadata
        }), &["host","TargetFile","Overwrite","CodeContent","Description"]), write),
        definition("replace_file_content", "Replace remote file content", "Replace an exact literal match within inclusive StartLine and EndLine. AllowMultiple controls whether all matches within the range may be replaced.", object(json!({
            "host":host_schema(),"TargetFile":path_schema(),"Instruction":text,"Description":text,"StartLine":lines,"EndLine":lines,
            "TargetContent":string_schema(1,4_194_304),"ReplacementContent":text,"AllowMultiple":{"type":"boolean"},"TargetLintErrorIds":lint_ids
        }), &["host","TargetFile","Instruction","Description","StartLine","EndLine","TargetContent","ReplacementContent","AllowMultiple"]), write),
        definition("multi_replace_file_content", "Replace multiple remote file blocks", "Apply exact, non-overlapping replacements to one original file as one edit. Each chunk uses one-based inclusive line bounds.", object(json!({
            "host":host_schema(),"TargetFile":path_schema(),"Instruction":text,"Description":text,"TargetLintErrorIds":lint_ids,"ArtifactMetadata":metadata,
            "ReplacementChunks":{"type":"array","minItems":1,"maxItems":MAX_CHUNKS,"items":object(json!({
                "StartLine":lines,"EndLine":lines,"TargetContent":string_schema(1,4_194_304),"ReplacementContent":text,"AllowMultiple":{"type":"boolean"}
            }), &["StartLine","EndLine","TargetContent","ReplacementContent"])}
        }), &["host","TargetFile","Instruction","Description","ReplacementChunks"]), write),
        definition("run_command", "Run remote command", "Run Bash on the selected SSH host at an absolute Cwd. With WaitMsBeforeAsync or RunPersistent, start a durable Job and return its job_id if still running after the wait. Poll it with remote_job_status and remote_job_logs. An existing client terminal cannot be selected.", object(json!({
            "host":host_schema(),"CommandLine":string_schema(1,8_388_608),"Cwd":path_schema(),
            "WaitMsBeforeAsync":{"type":"integer","minimum":0,"maximum":MAX_WAIT_MS},"RunPersistent":{"type":"boolean"},"RequestedTerminalID":text
        }), &["host","CommandLine","Cwd"]), write),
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
    Job {
        host: String,
        command: String,
        cwd: String,
        wait_ms: u64,
    },
}

impl Invocation {
    fn bridge(tool: &str, args: Value) -> Self {
        Self::Bridge {
            tool: tool.into(),
            args,
        }
    }

    fn edit(host: String, path: String, edit: FileEdit) -> Result<Self, crate::BridgeError> {
        validate_host(&host)
            .and_then(|_| validate_path(&path))
            .map_err(|_| invalid())?;
        Ok(Self::Edit { host, path, edit })
    }
}

fn invalid() -> crate::BridgeError {
    crate::BridgeError::invalid_argument("invalid Antigravity SSH Bridge tool arguments")
}

fn args<T: for<'de> Deserialize<'de>>(value: Value) -> Result<T, crate::BridgeError> {
    deserialize(value).map_err(|()| invalid())
}

fn parse(name: &str, value: Value) -> Result<Invocation, crate::BridgeError> {
    match name {
        "list_dir" => {
            let args: List = args(value)?;
            Ok(Invocation::bridge(
                "remote_list",
                json!({"host":args.host,"path":args.directory,"depth":1,"include_hidden":true}),
            ))
        }
        "view_file" => {
            let args: View = args(value)?;
            let first = args.start_line.unwrap_or(1);
            let count = args
                .end_line
                .map(|end| {
                    end.checked_sub(first)
                        .and_then(|count| count.checked_add(1))
                        .ok_or_else(invalid)
                })
                .transpose()?;
            if first == 0 {
                return Err(invalid());
            }
            Ok(Invocation::bridge(
                "remote_read",
                json!({"host":args.host,"paths":[args.path],"start_line":first,"max_lines":count.map(|count| count.min(100_000))}),
            ))
        }
        "write_to_file" => {
            let args: Write = args(value)?;
            reject_artifact(args.is_artifact || args.artifact_metadata.is_some())?;
            Invocation::edit(
                args.host,
                args.path,
                FileEdit::Write {
                    content: args.content,
                    overwrite: args.overwrite,
                },
            )
        }
        "replace_file_content" => {
            let args: Replace = args(value)?;
            let chunk = Chunk {
                start_line: args.start_line,
                end_line: args.end_line,
                target_content: args.target,
                replacement_content: args.replacement,
                allow_multiple: args.allow_multiple,
            };
            Invocation::edit(
                args.host,
                args.path,
                FileEdit::Replace(vec![chunk.try_into()?]),
            )
        }
        "multi_replace_file_content" => {
            let args: MultiReplace = args(value)?;
            reject_artifact(args.artifact_metadata.is_some())?;
            if args.chunks.is_empty() || args.chunks.len() > MAX_CHUNKS {
                return Err(invalid());
            }
            let chunks = args
                .chunks
                .into_iter()
                .map(Replacement::try_from)
                .collect::<Result<_, _>>()?;
            Invocation::edit(args.host, args.path, FileEdit::Replace(chunks))
        }
        "run_command" => {
            let args: Run = args(value)?;
            if args.terminal_id.is_some_and(|id| !id.is_empty()) {
                return Err(crate::BridgeError::invalid_argument(
                    "RequestedTerminalID is only available for Antigravity client terminals",
                ));
            }
            if args.wait_ms.is_none() && !args.persistent {
                return Ok(Invocation::bridge(
                    "remote_run",
                    json!({"host":args.host,"command":args.command,"cwd":args.cwd}),
                ));
            }
            let wait_ms = args.wait_ms.unwrap_or(0);
            validate_host(&args.host)
                .and_then(|_| validate_path(&args.cwd))
                .map_err(|_| invalid())?;
            if wait_ms > MAX_WAIT_MS
                || args.command.is_empty()
                || args.command.len() > 8_388_608
                || args.command.contains('\0')
            {
                return Err(invalid());
            }
            Ok(Invocation::Job {
                host: args.host,
                command: args.command,
                cwd: args.cwd,
                wait_ms,
            })
        }
        _ if REPLACED.contains(&name) => Err(invalid()),
        _ => Ok(Invocation::bridge(name, value)),
    }
}

fn reject_artifact(requested: bool) -> Result<(), crate::BridgeError> {
    if requested {
        return Err(crate::BridgeError::invalid_argument(
            "Antigravity artifacts must be written through the client workspace",
        ));
    }
    Ok(())
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct List {
    host: String,
    #[serde(rename = "DirectoryPath")]
    directory: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct View {
    host: String,
    #[serde(rename = "AbsolutePath")]
    path: String,
    #[serde(rename = "StartLine")]
    start_line: Option<u64>,
    #[serde(rename = "EndLine")]
    end_line: Option<u64>,
    #[serde(rename = "IsSkillFile")]
    _is_skill_file: Option<bool>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Write {
    host: String,
    #[serde(rename = "TargetFile")]
    path: String,
    #[serde(rename = "CodeContent")]
    content: String,
    #[serde(rename = "Overwrite")]
    overwrite: bool,
    #[serde(rename = "Description")]
    _description: String,
    #[serde(rename = "IsArtifact", default)]
    is_artifact: bool,
    #[serde(rename = "ArtifactMetadata")]
    artifact_metadata: Option<Value>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Replace {
    host: String,
    #[serde(rename = "TargetFile")]
    path: String,
    #[serde(rename = "Instruction")]
    _instruction: String,
    #[serde(rename = "Description")]
    _description: String,
    #[serde(rename = "TargetLintErrorIds")]
    _lint_ids: Option<Vec<String>>,
    #[serde(rename = "StartLine")]
    start_line: usize,
    #[serde(rename = "EndLine")]
    end_line: usize,
    #[serde(rename = "TargetContent")]
    target: String,
    #[serde(rename = "ReplacementContent")]
    replacement: String,
    #[serde(rename = "AllowMultiple")]
    allow_multiple: bool,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct MultiReplace {
    host: String,
    #[serde(rename = "TargetFile")]
    path: String,
    #[serde(rename = "Instruction")]
    _instruction: String,
    #[serde(rename = "Description")]
    _description: String,
    #[serde(rename = "TargetLintErrorIds")]
    _lint_ids: Option<Vec<String>>,
    #[serde(rename = "ArtifactMetadata")]
    artifact_metadata: Option<Value>,
    #[serde(rename = "ReplacementChunks")]
    chunks: Vec<Chunk>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields, rename_all = "PascalCase")]
struct Chunk {
    start_line: usize,
    end_line: usize,
    target_content: String,
    replacement_content: String,
    #[serde(default)]
    allow_multiple: bool,
}

impl TryFrom<Chunk> for Replacement {
    type Error = crate::BridgeError;

    fn try_from(chunk: Chunk) -> Result<Self, Self::Error> {
        if chunk.start_line == 0
            || chunk.end_line < chunk.start_line
            || chunk.target_content.is_empty()
            || chunk.target_content.contains('\0')
            || chunk.replacement_content.contains('\0')
        {
            return Err(invalid());
        }
        Ok(Self {
            start_line: chunk.start_line,
            end_line: chunk.end_line,
            target: chunk.target_content,
            replacement: chunk.replacement_content,
            allow_multiple: chunk.allow_multiple,
        })
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Run {
    host: String,
    #[serde(rename = "CommandLine")]
    command: String,
    #[serde(rename = "Cwd")]
    cwd: String,
    #[serde(rename = "WaitMsBeforeAsync")]
    wait_ms: Option<u64>,
    #[serde(rename = "RunPersistent", default)]
    persistent: bool,
    #[serde(rename = "RequestedTerminalID")]
    terminal_id: Option<String>,
}
