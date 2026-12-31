use std::sync::{Arc, OnceLock};

use serde::Deserialize;
use serde_json::{Value, json};

use crate::job_protocol::JobId;
use crate::output::StreamKind;
use crate::remote::{
    ApplyPatchRequest, CloseForwardRequest, DiscardEditsRequest, EditStatusRequest,
    ForwardPortRequest, ListRequest, OutputReadRequest, ReadRequest, RemoteBridge,
    RemoteJobIdRequest, RemoteJobListRequest, RemoteJobLogsRequest, RemoteJobStartRequest,
    RemoteMcpCallRequest, RemoteMcpCloseRequest, RemoteMcpListRequest, RemoteRunRequest,
    RemoteSkillsRequest, RunShell, RunStdin, SearchRequest, StatRequest, SyncEditsRequest,
    ViewImageRequest, WriteEncoding, WriteMode, WriteRequest,
};

use super::{
    CallToolResult, ShutdownFuture, ToolAnnotations, ToolCallContext, ToolDefinition, ToolFuture,
    ToolService,
};

#[cfg(feature = "antigravity")]
mod antigravity;
#[cfg(feature = "antigravity")]
pub use antigravity::AntigravityMcpTools;
#[cfg(feature = "claude-code")]
mod claude_code;
#[cfg(feature = "claude-code")]
pub use claude_code::ClaudeCodeMcpTools;

#[derive(Clone)]
pub struct RemoteMcpTools {
    bridge: Arc<RemoteBridge>,
}

impl RemoteMcpTools {
    pub fn new(bridge: Arc<RemoteBridge>) -> Self {
        Self { bridge }
    }
}

impl ToolService for RemoteMcpTools {
    fn definitions(&self) -> &[ToolDefinition] {
        tool_definitions()
    }

    fn call(&self, name: String, arguments: Value, context: ToolCallContext) -> ToolFuture {
        let parsed = match parse_tool_arguments(&name, arguments) {
            Ok(parsed) => parsed,
            Err(result) => return Box::pin(async move { result }),
        };
        let bridge = Arc::clone(&self.bridge);
        Box::pin(async move {
            let ToolCallContext {
                cancel,
                wire_budget,
            } = context;
            match parsed {
                ParsedToolArguments::Hosts(_) => {
                    let result = bridge.hosts().await;
                    super::render::hosts(bridge, result, wire_budget, cancel).await
                }
                ParsedToolArguments::Skills(arguments) => {
                    let result = bridge.skills(arguments, cancel.clone()).await;
                    super::render::remote_skills(bridge, result, wire_budget, cancel).await
                }
                ParsedToolArguments::McpList(arguments) => {
                    let result = bridge.mcp_list(arguments, cancel.clone()).await;
                    super::render::remote_mcp_list(bridge, result, wire_budget, cancel).await
                }
                ParsedToolArguments::McpCall(arguments) => {
                    let result = bridge.mcp_call(arguments, cancel.clone()).await;
                    super::render::remote_mcp_call(bridge, result, wire_budget, cancel).await
                }
                ParsedToolArguments::McpClose(arguments) => {
                    let result = bridge.mcp_close(arguments).await;
                    super::render::remote_mcp_close(result, wire_budget)
                }
                ParsedToolArguments::ForwardPort(arguments) => {
                    let result = bridge.forward_port(arguments, cancel).await;
                    super::render::forward_port(result, wire_budget)
                }
                ParsedToolArguments::ListForwards(_) => {
                    super::render::list_forwards(bridge.list_forwards(), wire_budget)
                }
                ParsedToolArguments::CloseForward(arguments) => {
                    let forward_id = arguments.forward_id.clone();
                    let closed = bridge.close_forward(arguments).await;
                    super::render::close_forward(&forward_id, closed, wire_budget)
                }
                ParsedToolArguments::List(arguments) => {
                    let result = bridge
                        .list(
                            ListRequest {
                                host: arguments.host,
                                path: Some(arguments.path),
                                depth: arguments.depth,
                                include_hidden: arguments.include_hidden,
                                max_entries: arguments.max_entries,
                            },
                            cancel.clone(),
                        )
                        .await;
                    super::render::list(bridge, result, wire_budget, cancel).await
                }
                ParsedToolArguments::Stat(arguments) => {
                    let result = bridge
                        .stat(
                            StatRequest {
                                host: arguments.host,
                                paths: arguments.paths,
                            },
                            cancel.clone(),
                        )
                        .await;
                    super::render::stat(bridge, result, wire_budget, cancel).await
                }
                ParsedToolArguments::Search(arguments) => {
                    let result = bridge
                        .search(
                            SearchRequest {
                                host: arguments.host,
                                query: arguments.query,
                                path: Some(arguments.path),
                                globs: arguments.globs,
                                max_results: arguments.max_results,
                                binary: arguments.binary,
                            },
                            cancel.clone(),
                        )
                        .await;
                    super::render::search(bridge, result, wire_budget, cancel).await
                }
                ParsedToolArguments::Read(arguments) => {
                    let result = bridge
                        .read(
                            ReadRequest {
                                host: arguments.host,
                                paths: arguments.paths,
                                start_line: arguments.start_line,
                                max_lines: arguments.max_lines,
                                max_bytes: arguments.max_bytes,
                            },
                            cancel.clone(),
                        )
                        .await;
                    super::render::read(bridge, result, wire_budget, cancel).await
                }
                ParsedToolArguments::ViewImage(arguments) => {
                    // Leave space for JSON metadata and base64 expansion.
                    let image_bytes = wire_budget.result_bytes.saturating_sub(1024) / 4 * 3;
                    let result = bridge.view_image(arguments, cancel, image_bytes).await;
                    super::render::view_image(result, wire_budget)
                }
                ParsedToolArguments::OutputRead(arguments) => {
                    let output_ref = arguments.output_ref;
                    let result = bridge
                        .output_read(
                            OutputReadRequest {
                                output_ref: output_ref.clone(),
                                stream: map_stream(arguments.stream),
                                offset: arguments.offset,
                                max_bytes: arguments.max_bytes.unwrap_or(262_144),
                            },
                            cancel.clone(),
                        )
                        .await;
                    super::render::output_read(&output_ref, result, wire_budget)
                }
                ParsedToolArguments::EditStatus(arguments) => {
                    let result = bridge
                        .edit_status(EditStatusRequest {
                            host: arguments.host,
                        })
                        .await;
                    super::render::edit_status(result, wire_budget)
                }
                ParsedToolArguments::SyncEdits(arguments) => {
                    let result = bridge
                        .sync_edits(SyncEditsRequest {
                            host: arguments.host,
                        })
                        .await;
                    super::render::sync_edits(result, wire_budget)
                }
                ParsedToolArguments::DiscardEdits(arguments) => {
                    let result = bridge
                        .discard_edits(DiscardEditsRequest {
                            host: arguments.host,
                        })
                        .await;
                    super::render::discard_edits(result, wire_budget)
                }
                ParsedToolArguments::ApplyPatch(arguments) => {
                    let result = bridge
                        .apply_patch(
                            ApplyPatchRequest {
                                host: arguments.host,
                                patch: arguments.patch,
                            },
                            cancel.clone(),
                        )
                        .await;
                    super::render::apply_patch(bridge, result, wire_budget, cancel).await
                }
                ParsedToolArguments::Write(arguments) => {
                    let result = bridge
                        .write(
                            WriteRequest {
                                host: arguments.host,
                                path: arguments.path,
                                content: arguments.content,
                                encoding: map_encoding(arguments.encoding),
                                mode: map_write_mode(arguments.mode),
                            },
                            cancel.clone(),
                        )
                        .await;
                    super::render::write(bridge, result, wire_budget, cancel).await
                }
                ParsedToolArguments::Run(arguments) => {
                    let result = bridge
                        .run(
                            RemoteRunRequest {
                                host: arguments.host,
                                command: arguments.command,
                                cwd: Some(arguments.cwd),
                                shell: map_run_shell(arguments.shell),
                                timeout_ms: arguments.timeout_ms,
                                stdin: arguments.stdin.map(|stdin| RunStdin {
                                    encoding: map_encoding(stdin.encoding),
                                    value: stdin.value,
                                }),
                            },
                            cancel.clone(),
                        )
                        .await;
                    super::render::run(bridge, result, wire_budget, cancel).await
                }
                ParsedToolArguments::JobStart(arguments) => {
                    let result = bridge
                        .job_start(
                            RemoteJobStartRequest {
                                host: arguments.host,
                                command: arguments.command,
                                cwd: arguments.cwd,
                                shell: map_run_shell(arguments.shell),
                                stdin: arguments.stdin.map(|stdin| RunStdin {
                                    encoding: map_encoding(stdin.encoding),
                                    value: stdin.value,
                                }),
                                timeout_ms: arguments.timeout_ms,
                                label: arguments.label,
                            },
                            cancel,
                        )
                        .await;
                    super::render::job_start(result, wire_budget)
                }
                ParsedToolArguments::JobStatus(arguments) => {
                    let result = bridge.job_status(job_id_request(arguments), cancel).await;
                    super::render::job_status(result, wire_budget)
                }
                ParsedToolArguments::JobLogs(arguments) => {
                    let result = bridge
                        .job_logs(
                            RemoteJobLogsRequest {
                                host: arguments.host,
                                job_id: parse_job_id(&arguments.job_id),
                                stdout_offset: arguments.stdout_offset,
                                stderr_offset: arguments.stderr_offset,
                                max_bytes: arguments.max_bytes.unwrap_or(262_144),
                            },
                            cancel,
                        )
                        .await;
                    super::render::job_logs(result, wire_budget)
                }
                ParsedToolArguments::JobCancel(arguments) => {
                    let result = bridge.job_cancel(job_id_request(arguments), cancel).await;
                    super::render::job_status(result, wire_budget)
                }
                ParsedToolArguments::JobList(arguments) => {
                    let result = bridge
                        .job_list(
                            RemoteJobListRequest {
                                host: arguments.host,
                                max_jobs: arguments.max_jobs.unwrap_or(100),
                            },
                            cancel,
                        )
                        .await;
                    super::render::job_list(result, wire_budget)
                }
                ParsedToolArguments::JobDelete(arguments) => {
                    let result = bridge.job_delete(job_id_request(arguments), cancel).await;
                    super::render::job_delete(result, wire_budget)
                }
            }
        })
    }

    fn shutdown(&self) -> ShutdownFuture<'_> {
        Box::pin(async move { self.bridge.shutdown().await })
    }
}

fn map_encoding(encoding: ToolEncoding) -> WriteEncoding {
    match encoding {
        ToolEncoding::Utf8 => WriteEncoding::Utf8,
        ToolEncoding::Base64 => WriteEncoding::Base64,
    }
}

fn map_stream(stream: ToolStream) -> StreamKind {
    match stream {
        ToolStream::Stdout => StreamKind::Stdout,
        ToolStream::Stderr => StreamKind::Stderr,
    }
}

fn map_run_shell(shell: ToolRunShell) -> RunShell {
    match shell {
        ToolRunShell::Bash => RunShell::Bash,
        ToolRunShell::Sh => RunShell::Sh,
        ToolRunShell::Login => RunShell::Login,
    }
}

fn map_write_mode(mode: ToolWriteMode) -> WriteMode {
    match mode {
        ToolWriteMode::Create {} => WriteMode::Create,
        ToolWriteMode::Replace { expected_sha256 } => WriteMode::Replace { expected_sha256 },
    }
}

fn job_id_request(arguments: JobIdArgs) -> RemoteJobIdRequest {
    RemoteJobIdRequest {
        host: arguments.host,
        job_id: parse_job_id(&arguments.job_id),
    }
}

fn parse_job_id(value: &str) -> JobId {
    JobId::parse(value).expect("validated MCP Job IDs are exact lowercase hexadecimal")
}

const HOST_PATTERN: &str = "^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$";
const OUTPUT_REF_PATTERN: &str = "^[0-9a-f]{32}$";
const JOB_ID_PATTERN: &str = "^[0-9a-f]{32}$";
const SHA256_PATTERN: &str = "^[0-9a-f]{64}$";

pub fn tool_definitions() -> &'static [ToolDefinition] {
    static DEFINITIONS: OnceLock<Vec<ToolDefinition>> = OnceLock::new();
    DEFINITIONS.get_or_init(build_tool_definitions)
}

fn build_tool_definitions() -> Vec<ToolDefinition> {
    vec![
        definition(
            "remote_hosts",
            "Remote hosts",
            "List SSH aliases discovered from local OpenSSH configuration and cached context without probing or making network connections. All returned paths are remote.",
            object(json!({}), &[]),
            annotations(true, false, true, false),
        ),
        definition(
            "remote_skills",
            "List remote skills",
            "Discover installed skills on one SSH host. Include an absolute cwd to discover project skills. Query matches skill names and descriptions case-insensitively. Use remote_read on the returned SKILL.md path.",
            object(
                json!({
                    "host": host_schema(),
                    "cwd": path_schema(),
                    "query": string_schema(1, 256),
                    "max_skills": {"type":"integer", "minimum":1, "maximum":512, "default":128}
                }),
                &["host"],
            ),
            annotations(true, false, true, true),
        ),
        definition(
            "remote_mcp_list",
            "Discover remote MCP servers and tools",
            "List MCP servers configured on one SSH host without starting them. Specify server to list its tools. With a server, query filters names and descriptions case-insensitively, tools selects exact names for full schemas, and refresh fetches the current catalog.",
            object(
                json!({
                    "host": host_schema(),
                    "cwd": path_schema(),
                    "server": string_schema(1, 128),
                    "query": string_schema(1, 256),
                    "tools": {"type":"array", "minItems":1, "maxItems":32, "items":string_schema(1, 256)},
                    "refresh": {"type":"boolean", "default":false}
                }),
                &["host"],
            ),
            annotations(true, false, true, true),
        ),
        definition(
            "remote_mcp_call",
            "Call a remote MCP tool",
            "Invoke a tool on a persistent stdio, Streamable HTTP, or SSE MCP server on one SSH host. Use remote_mcp_list to discover its input schema. The optional timeout overrides the server's tool timeout.",
            object(
                json!({
                    "host": host_schema(),
                    "server": string_schema(1, 128),
                    "tool": string_schema(1, 256),
                    "arguments": {"type":"object"},
                    "cwd": path_schema(),
                    "timeout_ms": {"type":"integer", "minimum":1, "maximum":3_600_000}
                }),
                &["host", "server", "tool"],
            ),
            annotations(false, true, false, true),
        ),
        definition(
            "remote_mcp_close",
            "Close remote MCP sessions",
            "Close the active session for one server on an SSH host. Omit server to close all active MCP sessions on that host.",
            object(
                json!({"host": host_schema(), "server": string_schema(1, 128)}),
                &["host"],
            ),
            annotations(false, true, true, true),
        ),
        definition(
            "remote_list",
            "List remote files",
            "List entries under an absolute remote path. Paths are remote; never infer a path from a previous task or host default.",
            object(
                json!({
                    "host": host_schema(),
                    "path": path_schema(),
                    "depth": {"type":"integer", "minimum":1, "maximum":32, "default":1},
                    "include_hidden": {"type":"boolean", "default":false},
                    "max_entries": {"type":"integer", "minimum":1, "maximum":10_000, "default":1_000}
                }),
                &["host", "path"],
            ),
            annotations(true, false, true, true),
        ),
        definition(
            "remote_stat",
            "Stat remote paths",
            "Read metadata for absolute remote paths. All paths and results are remote.",
            object(
                json!({
                    "host": host_schema(),
                    "paths": {
                        "type":"array", "minItems":1, "maxItems":256,
                        "items":path_schema()
                    }
                }),
                &["host", "paths"],
            ),
            annotations(true, false, true, true),
        ),
        definition(
            "remote_search",
            "Search remote files",
            "Search content under an absolute remote path. Paths are remote; never infer a path from a previous task or host default.",
            object(
                json!({
                    "host": host_schema(),
                    "query": string_schema(1, 65_536),
                    "path": path_schema(),
                    "globs": {
                        "type":"array", "maxItems":128, "default":[],
                        "items":string_schema(1, 4_096)
                    },
                    "max_results": {"type":"integer", "minimum":1, "maximum":10_000, "default":100},
                    "binary": {"type":"boolean", "default":false}
                }),
                &["host", "query", "path"],
            ),
            annotations(true, false, true, true),
        ),
        definition(
            "remote_read",
            "Read remote files",
            "Read bounded content from absolute remote paths. All paths and results are remote.",
            object(
                json!({
                    "host": host_schema(),
                    "paths": {
                        "type":"array", "minItems":1, "maxItems":32,
                        "items":path_schema()
                    },
                    "start_line": {"type":"integer", "minimum":1, "default":1},
                    "max_lines": {"type":"integer", "minimum":1, "maximum":100_000, "default":2_000},
                    "max_bytes": {"type":"integer", "minimum":1, "maximum":1_048_576}
                }),
                &["host", "paths"],
            ),
            annotations(true, false, true, true),
        ),
        definition(
            "remote_view_image",
            "View a remote image",
            "View a PNG or JPEG at an absolute remote path as native image content. To show the image to the user in Codex, invoke this tool in code-mode and forward each returned image block with image(block) in the same execution; forward text blocks with text(block.text). A direct MCP call may show only JSON in the tool card. Do not print the complete result or Base64, or claim the image was displayed without emitting it. If image output is unavailable, explain that limitation. Sources stream to temporary disk within output/spool budgets, independently of text read limits. Default high fits a 1536-pixel box and adapts to the response budget; original preserves pixel dimensions or reports a size error. Decoding is limited to 16 megapixels.",
            object(
                json!({
                    "host": host_schema(),
                    "path": path_schema(),
                    "detail": {"type":"string", "enum":["high", "original"], "default":"high"}
                }),
                &["host", "path"],
            ),
            annotations(true, false, true, true),
        ),
        definition(
            "remote_forward_port",
            "Forward a remote port",
            "Listen on 127.0.0.1 on the machine running this bridge and forward TCP connections through the selected SSH alias to its 127.0.0.1:remote_port. If Codex runs on pi and host is tkmain, the listener is on pi, not on the user's laptop. Omit local_port to allocate a free port. Forward the returned local_port through the desktop client separately. This does not start the application: state listening only confirms the local listener and target_reachable is null (not checked). Survives this call and ends on close or MCP shutdown.",
            object(
                json!({
                    "host":host_schema(),
                    "remote_port":{"type":"integer", "minimum":1, "maximum":65535},
                    "local_port":{"type":"integer", "minimum":1, "maximum":65535}
                }),
                &["host", "remote_port"],
            ),
            annotations(false, false, false, true),
        ),
        definition(
            "remote_list_forwards",
            "List port forwards",
            "List TCP forwards owned by this bridge process. Local listeners belong to the bridge host, not necessarily the user's device. Target application reachability is not checked.",
            object(json!({}), &[]),
            annotations(true, false, true, false),
        ),
        definition(
            "remote_close_forward",
            "Close a port forward",
            "Close a forward owned by this bridge process, including its active TCP connections. Repeated close returns closed false. Does not stop the remote application.",
            object(
                json!({"forward_id":{"type":"string", "minLength":1, "maxLength":64}}),
                &["forward_id"],
            ),
            annotations(false, true, true, false),
        ),
        definition(
            "remote_output_read",
            "Read retained remote output",
            "Page through retained remote output by opaque reference.",
            object(
                json!({
                    "output_ref": {"type":"string", "pattern":OUTPUT_REF_PATTERN},
                    "stream": {"type":"string", "enum":["stdout", "stderr"]},
                    "offset": {"type":"integer", "minimum":0, "default":0},
                    "max_bytes": {"type":"integer", "minimum":1, "maximum":1_048_576, "default":262_144}
                }),
                &["output_ref", "stream"],
            ),
            annotations(true, false, true, false),
        ),
        definition(
            "remote_edit_status",
            "Inspect remote edit cache",
            "Inspect local buffered edit state for one SSH alias without touching the remote host.",
            object(json!({"host": host_schema()}), &["host"]),
            annotations(true, false, true, false),
        ),
        definition(
            "remote_sync_edits",
            "Synchronize remote edit cache",
            "Retry synchronization of buffered edits for one SSH alias. If synchronization fails, the barrier command or observation still does not run.",
            object(json!({"host": host_schema()}), &["host"]),
            annotations(false, true, false, true),
        ),
        definition(
            "remote_discard_edits",
            "Discard remote edit cache",
            "Discard local buffered or uncertain edits for one SSH alias so later observations fetch the remote state again.",
            object(json!({"host": host_schema()}), &["host"]),
            annotations(false, true, false, false),
        ),
        definition(
            "remote_apply_patch",
            "Apply remote patch",
            "Apply one native Codex apply_patch envelope across remote files. Every source and Move to path must be absolute. Files are prepared before mutation and committed sequentially; partial progress is reported if a later mutation fails. All paths and results are remote.",
            object(
                json!({
                    "host": host_schema(),
                    "patch": {
                        "type":"string",
                        "minLength":1,
                        "maxLength":4_194_304,
                        "description":"Native Codex apply_patch syntax beginning with *** Begin Patch. Every source and Move to path must be absolute."
                    }
                }),
                &["host", "patch"],
            ),
            annotations(false, true, false, true),
        ),
        definition(
            "remote_write",
            "Write remote file",
            "Create or conditionally replace a file at an absolute remote path. All paths and results are remote.",
            object(
                json!({
                    "host": host_schema(),
                    "path": path_schema(),
                    "content": {"type":"string", "maxLength":5_592_408},
                    "encoding": {"type":"string", "enum":["utf8", "base64"]},
                    "mode": {
                        "oneOf":[
                            object(json!({"kind":{"const":"create"}}), &["kind"]),
                            object(
                                json!({
                                    "kind":{"const":"replace"},
                                    "expected_sha256": {
                                        "type":"string", "minLength":64, "maxLength":64,
                                        "pattern":SHA256_PATTERN
                                    }
                                }),
                                &["kind"],
                            )
                        ]
                    }
                }),
                &["host", "path", "content", "encoding", "mode"],
            ),
            annotations(false, true, false, true),
        ),
        definition(
            "remote_run",
            "Run remote command",
            "Run a command on a remote host from an explicit absolute cwd. This tool is always mutating. Omitted shell means Bash; request sh explicitly when Bash syntax is not available.",
            object(
                json!({
                    "host": host_schema(),
                    "command": string_schema(1, 8_388_608),
                    "cwd": path_schema(),
                    "shell": {"type":"string", "enum":["bash", "sh", "login"], "default":"bash"},
                    "timeout_ms": {"type":"integer", "minimum":1, "maximum":3_600_000},
                    "stdin": object(
                        json!({
                            "encoding":{"type":"string", "enum":["utf8", "base64"]},
                            "value":{"type":"string", "maxLength":5_592_408}
                        }),
                        &["encoding", "value"],
                    )
                }),
                &["host", "command", "cwd"],
            ),
            annotations(false, true, false, true),
        ),
        definition(
            "remote_job_start",
            "Start remote job",
            "Start a durable remote job from an explicit absolute cwd. The job survives this MCP call and local bridge disconnection. Omitted shell means Bash.",
            object(
                json!({
                    "host":host_schema(),
                    "command":string_schema(1, 8_388_608),
                    "cwd":path_schema(),
                    "shell":{"type":"string", "enum":["bash", "sh", "login"], "default":"bash"},
                    "timeout_ms":{"type":"integer", "minimum":1},
                    "stdin":object(
                        json!({
                            "encoding":{"type":"string", "enum":["utf8", "base64"]},
                            "value":{"type":"string", "maxLength":5_592_408}
                        }),
                        &["encoding", "value"],
                    ),
                    "label":{"type":"string", "maxLength":256}
                }),
                &["host", "command", "cwd"],
            ),
            annotations(false, false, false, true),
        ),
        definition(
            "remote_job_status",
            "Inspect remote job",
            "Read durable status for one opaque remote job ID.",
            object(
                json!({"host":host_schema(), "job_id":job_id_schema()}),
                &["host", "job_id"],
            ),
            annotations(true, false, true, true),
        ),
        definition(
            "remote_job_logs",
            "Read remote job logs",
            "Read bounded incremental stdout and stderr pages for one opaque remote job ID.",
            object(
                json!({
                    "host":host_schema(),
                    "job_id":job_id_schema(),
                    "stdout_offset":{"type":"integer", "minimum":0, "default":0},
                    "stderr_offset":{"type":"integer", "minimum":0, "default":0},
                    "max_bytes":{"type":"integer", "minimum":1, "maximum":1_048_576, "default":262_144}
                }),
                &["host", "job_id"],
            ),
            annotations(true, false, true, true),
        ),
        definition(
            "remote_job_cancel",
            "Cancel remote job",
            "Cancel one verified remote job process group. The operation is idempotent.",
            object(
                json!({"host":host_schema(), "job_id":job_id_schema()}),
                &["host", "job_id"],
            ),
            annotations(false, true, true, true),
        ),
        definition(
            "remote_job_list",
            "List remote jobs",
            "List newest durable remote job summaries without command or stdin content.",
            object(
                json!({
                    "host":host_schema(),
                    "max_jobs":{"type":"integer", "minimum":1, "maximum":1_000, "default":100}
                }),
                &["host"],
            ),
            annotations(true, false, true, true),
        ),
        definition(
            "remote_job_delete",
            "Delete remote job",
            "Delete retained files for one verified terminal remote job. Active or uncertain jobs are refused.",
            object(
                json!({"host":host_schema(), "job_id":job_id_schema()}),
                &["host", "job_id"],
            ),
            annotations(false, true, true, true),
        ),
    ]
}

fn definition(
    name: &str,
    title: &str,
    description: &str,
    input_schema: Value,
    annotations: ToolAnnotations,
) -> ToolDefinition {
    ToolDefinition {
        name: name.to_owned(),
        title: title.to_owned(),
        description: description.to_owned(),
        input_schema,
        annotations,
    }
}

fn annotations(
    read_only_hint: bool,
    destructive_hint: bool,
    idempotent_hint: bool,
    open_world_hint: bool,
) -> ToolAnnotations {
    ToolAnnotations {
        read_only_hint,
        destructive_hint,
        idempotent_hint,
        open_world_hint,
    }
}

fn object(properties: Value, required: &[&str]) -> Value {
    json!({
        "type":"object",
        "properties":properties,
        "required":required,
        "additionalProperties":false
    })
}

fn string_schema(minimum: usize, maximum: usize) -> Value {
    json!({"type":"string", "minLength":minimum, "maxLength":maximum})
}

fn host_schema() -> Value {
    json!({
        "type":"string", "minLength":1, "maxLength":128,
        "pattern":HOST_PATTERN
    })
}

fn path_schema() -> Value {
    json!({
        "type":"string",
        "minLength":1,
        "maxLength":65_536,
        "pattern":"^/"
    })
}

fn job_id_schema() -> Value {
    json!({
        "type":"string",
        "minLength":32,
        "maxLength":32,
        "pattern":JOB_ID_PATTERN
    })
}

#[allow(dead_code, reason = "Task 7 consumes the typed arguments")]
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct HostsArgs {}

#[allow(dead_code, reason = "Task 7 consumes the typed arguments")]
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct ListArgs {
    host: String,
    path: String,
    depth: Option<u32>,
    include_hidden: Option<bool>,
    max_entries: Option<usize>,
}

#[allow(dead_code, reason = "Task 7 consumes the typed arguments")]
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct StatArgs {
    host: String,
    paths: Vec<String>,
}

#[allow(dead_code, reason = "Task 7 consumes the typed arguments")]
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct SearchArgs {
    host: String,
    query: String,
    path: String,
    #[serde(default)]
    globs: Vec<String>,
    max_results: Option<usize>,
    binary: Option<bool>,
}

#[allow(dead_code, reason = "Task 7 consumes the typed arguments")]
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct ReadArgs {
    host: String,
    paths: Vec<String>,
    start_line: Option<u64>,
    max_lines: Option<u64>,
    max_bytes: Option<usize>,
}

#[allow(dead_code, reason = "Task 7 consumes the typed arguments")]
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct OutputReadArgs {
    output_ref: String,
    stream: ToolStream,
    #[serde(default)]
    offset: u64,
    max_bytes: Option<usize>,
}

#[allow(dead_code, reason = "Task 7 consumes the typed arguments")]
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct EditStatusArgs {
    host: String,
}

#[allow(dead_code, reason = "Task 7 consumes the typed arguments")]
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct SyncEditsArgs {
    host: String,
}

#[allow(dead_code, reason = "Task 7 consumes the typed arguments")]
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct DiscardEditsArgs {
    host: String,
}

#[allow(dead_code, reason = "Task 7 consumes the typed arguments")]
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct ApplyPatchArgs {
    host: String,
    patch: String,
}

#[allow(dead_code, reason = "Task 7 consumes the typed arguments")]
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct WriteArgs {
    host: String,
    path: String,
    content: String,
    encoding: ToolEncoding,
    mode: ToolWriteMode,
}

#[allow(dead_code, reason = "Task 7 consumes the typed arguments")]
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct RunArgs {
    host: String,
    command: String,
    cwd: String,
    #[serde(default)]
    shell: ToolRunShell,
    timeout_ms: Option<u64>,
    stdin: Option<ToolEncodedInput>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct JobStartArgs {
    host: String,
    command: String,
    cwd: String,
    #[serde(default)]
    shell: ToolRunShell,
    timeout_ms: Option<u64>,
    stdin: Option<ToolEncodedInput>,
    label: Option<String>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct JobIdArgs {
    host: String,
    job_id: String,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct JobLogsArgs {
    host: String,
    job_id: String,
    #[serde(default)]
    stdout_offset: u64,
    #[serde(default)]
    stderr_offset: u64,
    max_bytes: Option<usize>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct JobListArgs {
    host: String,
    max_jobs: Option<usize>,
}

#[allow(dead_code, reason = "Task 7 consumes the typed arguments")]
#[derive(Debug, Deserialize)]
#[serde(rename_all = "lowercase")]
enum ToolEncoding {
    Utf8,
    Base64,
}

#[allow(dead_code, reason = "Task 7 consumes the typed arguments")]
#[derive(Debug, Deserialize)]
#[serde(rename_all = "lowercase")]
enum ToolStream {
    Stdout,
    Stderr,
}

#[allow(dead_code, reason = "Task 7 consumes the typed arguments")]
#[derive(Debug, Default, Deserialize)]
#[serde(rename_all = "lowercase")]
enum ToolRunShell {
    #[default]
    Bash,
    Sh,
    Login,
}

#[allow(dead_code, reason = "Task 7 consumes the typed arguments")]
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct ToolEncodedInput {
    encoding: ToolEncoding,
    value: String,
}

#[allow(dead_code, reason = "Task 7 consumes the typed arguments")]
#[derive(Debug, Deserialize)]
#[serde(tag = "kind", rename_all = "lowercase", deny_unknown_fields)]
enum ToolWriteMode {
    Create {},
    Replace { expected_sha256: Option<String> },
}

#[allow(dead_code, reason = "Task 7 consumes the typed arguments")]
#[derive(Debug)]
enum ParsedToolArguments {
    Hosts(HostsArgs),
    Skills(RemoteSkillsRequest),
    McpList(RemoteMcpListRequest),
    McpCall(RemoteMcpCallRequest),
    McpClose(RemoteMcpCloseRequest),
    ForwardPort(ForwardPortRequest),
    ListForwards(HostsArgs),
    CloseForward(CloseForwardRequest),
    List(ListArgs),
    Stat(StatArgs),
    Search(SearchArgs),
    Read(ReadArgs),
    ViewImage(ViewImageRequest),
    OutputRead(OutputReadArgs),
    EditStatus(EditStatusArgs),
    SyncEdits(SyncEditsArgs),
    DiscardEdits(DiscardEditsArgs),
    ApplyPatch(ApplyPatchArgs),
    Write(WriteArgs),
    Run(RunArgs),
    JobStart(JobStartArgs),
    JobStatus(JobIdArgs),
    JobLogs(JobLogsArgs),
    JobCancel(JobIdArgs),
    JobList(JobListArgs),
    JobDelete(JobIdArgs),
}

#[derive(Debug, Clone, Copy)]
enum ArgumentValidationCategory {
    Shape,
    Constraint,
}

#[allow(dead_code, reason = "Task 7 dispatches parsed arguments")]
fn parse_tool_arguments(
    name: &str,
    arguments: Value,
) -> Result<ParsedToolArguments, CallToolResult> {
    if !arguments.is_object() {
        return Err(invalid_arguments(name, ArgumentValidationCategory::Shape));
    }
    let parsed = match name {
        "remote_hosts" => deserialize(arguments).map(ParsedToolArguments::Hosts),
        "remote_skills" => deserialize_non_null(arguments).map(ParsedToolArguments::Skills),
        "remote_mcp_list" => deserialize_non_null(arguments).map(ParsedToolArguments::McpList),
        "remote_mcp_call" => deserialize_non_null(arguments).map(ParsedToolArguments::McpCall),
        "remote_mcp_close" => deserialize_non_null(arguments).map(ParsedToolArguments::McpClose),
        "remote_forward_port" => deserialize(arguments).map(ParsedToolArguments::ForwardPort),
        "remote_list_forwards" => deserialize(arguments).map(ParsedToolArguments::ListForwards),
        "remote_close_forward" => deserialize(arguments).map(ParsedToolArguments::CloseForward),
        "remote_list" => deserialize(arguments).map(ParsedToolArguments::List),
        "remote_stat" => deserialize(arguments).map(ParsedToolArguments::Stat),
        "remote_search" => deserialize(arguments).map(ParsedToolArguments::Search),
        "remote_read" => deserialize(arguments).map(ParsedToolArguments::Read),
        "remote_view_image" => deserialize(arguments).map(ParsedToolArguments::ViewImage),
        "remote_output_read" => deserialize(arguments).map(ParsedToolArguments::OutputRead),
        "remote_edit_status" => deserialize(arguments).map(ParsedToolArguments::EditStatus),
        "remote_sync_edits" => deserialize(arguments).map(ParsedToolArguments::SyncEdits),
        "remote_discard_edits" => deserialize(arguments).map(ParsedToolArguments::DiscardEdits),
        "remote_apply_patch" => deserialize(arguments).map(ParsedToolArguments::ApplyPatch),
        "remote_write" => deserialize(arguments).map(ParsedToolArguments::Write),
        "remote_run" => deserialize(arguments).map(ParsedToolArguments::Run),
        "remote_job_start" => deserialize(arguments).map(ParsedToolArguments::JobStart),
        "remote_job_status" => deserialize(arguments).map(ParsedToolArguments::JobStatus),
        "remote_job_logs" => deserialize(arguments).map(ParsedToolArguments::JobLogs),
        "remote_job_cancel" => deserialize(arguments).map(ParsedToolArguments::JobCancel),
        "remote_job_list" => deserialize(arguments).map(ParsedToolArguments::JobList),
        "remote_job_delete" => deserialize(arguments).map(ParsedToolArguments::JobDelete),
        _ => return Err(invalid_arguments(name, ArgumentValidationCategory::Shape)),
    }
    .map_err(|()| invalid_arguments(name, ArgumentValidationCategory::Shape))?;

    validate_parsed_arguments(&parsed).map_err(|category| invalid_arguments(name, category))?;
    Ok(parsed)
}

fn deserialize<T: for<'de> Deserialize<'de>>(arguments: Value) -> Result<T, ()> {
    serde_json::from_value(arguments).map_err(|_| ())
}

fn deserialize_non_null<T: for<'de> Deserialize<'de>>(arguments: Value) -> Result<T, ()> {
    if arguments
        .as_object()
        .is_some_and(|fields| fields.values().any(Value::is_null))
    {
        return Err(());
    }
    deserialize(arguments)
}

fn validate_parsed_arguments(
    arguments: &ParsedToolArguments,
) -> Result<(), ArgumentValidationCategory> {
    use ArgumentValidationCategory::Constraint;
    match arguments {
        ParsedToolArguments::Hosts(_) | ParsedToolArguments::ListForwards(_) => Ok(()),
        ParsedToolArguments::Skills(arguments) => {
            validate_host(&arguments.host)?;
            validate_optional_cwd(arguments.cwd.as_deref())?;
            if let Some(query) = &arguments.query {
                validate_mcp_filter(query)?;
            }
            validate_optional_range(arguments.max_skills, 1, 512)
        }
        ParsedToolArguments::McpList(arguments) => {
            validate_host(&arguments.host)?;
            validate_optional_cwd(arguments.cwd.as_deref())?;
            let Some(server) = &arguments.server else {
                return if arguments.query.is_some()
                    || arguments.tools.is_some()
                    || arguments.refresh
                {
                    Err(Constraint)
                } else {
                    Ok(())
                };
            };
            validate_mcp_name(server, 128)?;
            if let Some(query) = &arguments.query {
                validate_mcp_filter(query)?;
            }
            if let Some(tools) = &arguments.tools {
                if !(1..=32).contains(&tools.len()) {
                    return Err(Constraint);
                }
                tools
                    .iter()
                    .try_for_each(|tool| validate_mcp_filter(tool))?;
            }
            Ok(())
        }
        ParsedToolArguments::McpCall(arguments) => {
            validate_host(&arguments.host)?;
            validate_mcp_name(&arguments.server, 128)?;
            validate_mcp_name(&arguments.tool, 256)?;
            if arguments
                .arguments
                .as_ref()
                .is_some_and(|value| !value.is_object())
            {
                return Err(Constraint);
            }
            validate_optional_cwd(arguments.cwd.as_deref())?;
            validate_optional_range(arguments.timeout_ms, 1, 3_600_000)
        }
        ParsedToolArguments::McpClose(arguments) => {
            validate_host(&arguments.host)?;
            if let Some(server) = &arguments.server {
                validate_mcp_name(server, 128)?;
            }
            Ok(())
        }
        ParsedToolArguments::ForwardPort(arguments) => {
            validate_host(&arguments.host)?;
            if arguments.remote_port == 0 || arguments.local_port == Some(0) {
                return Err(Constraint);
            }
            Ok(())
        }
        ParsedToolArguments::CloseForward(arguments) => {
            validate_chars(&arguments.forward_id, 1, 64)
        }
        ParsedToolArguments::List(arguments) => {
            validate_host(&arguments.host)?;
            validate_path(&arguments.path)?;
            validate_optional_range(arguments.depth, 1, 32)?;
            validate_optional_range(arguments.max_entries, 1, 10_000)
        }
        ParsedToolArguments::Stat(arguments) => {
            validate_host(&arguments.host)?;
            validate_paths(&arguments.paths, 256)
        }
        ParsedToolArguments::Search(arguments) => {
            validate_host(&arguments.host)?;
            validate_chars(&arguments.query, 1, 65_536)?;
            validate_path(&arguments.path)?;
            if arguments.globs.len() > 128 {
                return Err(Constraint);
            }
            for glob in &arguments.globs {
                validate_chars(glob, 1, 4_096)?;
            }
            validate_optional_range(arguments.max_results, 1, 10_000)
        }
        ParsedToolArguments::Read(arguments) => {
            validate_host(&arguments.host)?;
            validate_paths(&arguments.paths, 32)?;
            validate_optional_minimum(arguments.start_line, 1)?;
            validate_optional_range(arguments.max_lines, 1, 100_000)?;
            let start_line = arguments.start_line.unwrap_or(1);
            let max_lines = arguments.max_lines.unwrap_or(2_000);
            if start_line.checked_add(max_lines - 1).is_none() {
                return Err(Constraint);
            }
            validate_optional_range(arguments.max_bytes, 1, 1_048_576)
        }
        ParsedToolArguments::ViewImage(arguments) => {
            validate_host(&arguments.host)?;
            validate_path(&arguments.path)
        }
        ParsedToolArguments::OutputRead(arguments) => {
            if !is_lower_hex(&arguments.output_ref, 32) {
                return Err(Constraint);
            }
            validate_optional_range(arguments.max_bytes, 1, 1_048_576)
        }
        ParsedToolArguments::EditStatus(arguments) => validate_host(&arguments.host),
        ParsedToolArguments::SyncEdits(arguments) => validate_host(&arguments.host),
        ParsedToolArguments::DiscardEdits(arguments) => validate_host(&arguments.host),
        ParsedToolArguments::ApplyPatch(arguments) => {
            validate_host(&arguments.host)?;
            validate_chars(&arguments.patch, 1, 4_194_304)
        }
        ParsedToolArguments::Write(arguments) => {
            validate_host(&arguments.host)?;
            validate_path(&arguments.path)?;
            validate_chars(&arguments.content, 0, 5_592_408)?;
            if let ToolWriteMode::Replace {
                expected_sha256: Some(expected_sha256),
            } = &arguments.mode
                && !is_lower_hex(expected_sha256, 64)
            {
                return Err(Constraint);
            }
            Ok(())
        }
        ParsedToolArguments::Run(arguments) => {
            validate_host(&arguments.host)?;
            validate_chars(&arguments.command, 1, 8_388_608)?;
            validate_path(&arguments.cwd)?;
            validate_optional_range(arguments.timeout_ms, 1, 3_600_000)?;
            if let Some(stdin) = &arguments.stdin {
                validate_chars(&stdin.value, 0, 5_592_408)?;
            }
            Ok(())
        }
        ParsedToolArguments::JobStart(arguments) => {
            validate_host(&arguments.host)?;
            validate_chars(&arguments.command, 1, 8_388_608)?;
            validate_path(&arguments.cwd)?;
            validate_optional_minimum(arguments.timeout_ms, 1)?;
            if let Some(stdin) = &arguments.stdin {
                validate_chars(&stdin.value, 0, 5_592_408)?;
            }
            if let Some(label) = &arguments.label {
                validate_chars(label, 0, 256)?;
            }
            Ok(())
        }
        ParsedToolArguments::JobStatus(arguments)
        | ParsedToolArguments::JobCancel(arguments)
        | ParsedToolArguments::JobDelete(arguments) => {
            validate_host(&arguments.host)?;
            validate_job_id(&arguments.job_id)
        }
        ParsedToolArguments::JobLogs(arguments) => {
            validate_host(&arguments.host)?;
            validate_job_id(&arguments.job_id)?;
            validate_optional_range(arguments.max_bytes, 1, 1_048_576)
        }
        ParsedToolArguments::JobList(arguments) => {
            validate_host(&arguments.host)?;
            validate_optional_range(arguments.max_jobs, 1, 1_000)
        }
    }
}

fn validate_job_id(job_id: &str) -> Result<(), ArgumentValidationCategory> {
    if is_lower_hex(job_id, 32) {
        Ok(())
    } else {
        Err(ArgumentValidationCategory::Constraint)
    }
}

fn validate_host(host: &str) -> Result<(), ArgumentValidationCategory> {
    use ArgumentValidationCategory::Constraint;
    if host.is_empty() || host.len() > 128 {
        return Err(Constraint);
    }
    let mut bytes = host.bytes();
    if !bytes
        .next()
        .is_some_and(|byte| byte.is_ascii_alphanumeric())
        || !bytes.all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'.' | b'_' | b'-'))
    {
        return Err(Constraint);
    }
    Ok(())
}

fn validate_paths(paths: &[String], maximum: usize) -> Result<(), ArgumentValidationCategory> {
    use ArgumentValidationCategory::Constraint;
    if paths.is_empty() || paths.len() > maximum {
        return Err(Constraint);
    }
    paths.iter().try_for_each(|path| validate_path(path))
}

fn validate_path(path: &str) -> Result<(), ArgumentValidationCategory> {
    validate_chars(path, 1, 65_536)?;
    if path.starts_with('/') {
        Ok(())
    } else {
        Err(ArgumentValidationCategory::Constraint)
    }
}

fn validate_optional_cwd(cwd: Option<&str>) -> Result<(), ArgumentValidationCategory> {
    if let Some(cwd) = cwd {
        validate_path(cwd)?;
        if cwd.contains('\0') {
            return Err(ArgumentValidationCategory::Constraint);
        }
    }
    Ok(())
}

fn validate_mcp_filter(value: &str) -> Result<(), ArgumentValidationCategory> {
    if value.contains('\0') {
        return Err(ArgumentValidationCategory::Constraint);
    }
    validate_chars(value, 1, 256)
}

fn validate_mcp_name(value: &str, maximum: usize) -> Result<(), ArgumentValidationCategory> {
    if value.chars().any(char::is_control) {
        return Err(ArgumentValidationCategory::Constraint);
    }
    validate_chars(value, 1, maximum)
}

fn validate_chars(
    value: &str,
    minimum: usize,
    maximum: usize,
) -> Result<(), ArgumentValidationCategory> {
    use ArgumentValidationCategory::Constraint;
    let count = value.chars().count();
    if (minimum..=maximum).contains(&count) {
        Ok(())
    } else {
        Err(Constraint)
    }
}

fn validate_optional_minimum<T>(
    value: Option<T>,
    minimum: T,
) -> Result<(), ArgumentValidationCategory>
where
    T: PartialOrd,
{
    use ArgumentValidationCategory::Constraint;
    if value.is_some_and(|value| value < minimum) {
        Err(Constraint)
    } else {
        Ok(())
    }
}

fn validate_optional_range<T>(
    value: Option<T>,
    minimum: T,
    maximum: T,
) -> Result<(), ArgumentValidationCategory>
where
    T: PartialOrd,
{
    use ArgumentValidationCategory::Constraint;
    if value.is_some_and(|value| value < minimum || value > maximum) {
        Err(Constraint)
    } else {
        Ok(())
    }
}

fn is_lower_hex(value: &str, length: usize) -> bool {
    value.len() == length
        && value
            .bytes()
            .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
}

fn invalid_arguments(_: &str, _: ArgumentValidationCategory) -> CallToolResult {
    CallToolResult::invalid_argument()
}

#[cfg(test)]
mod tests {
    use serde_json::{Value, json};

    use super::{host_schema, parse_tool_arguments, path_schema, tool_definitions};

    fn assert_valid(name: &str, arguments: Value) {
        assert!(
            parse_tool_arguments(name, arguments).is_ok(),
            "{name} rejected valid arguments"
        );
    }

    fn assert_invalid(name: &str, arguments: Value) {
        let result = parse_tool_arguments(name, arguments);
        assert!(result.is_err(), "{name} accepted invalid arguments");
        assert!(result.err().unwrap().is_error);
    }

    #[test]
    fn remote_skills_and_mcp_have_closed_schemas_and_annotations() {
        let definitions = tool_definitions();
        assert_eq!(definitions.len(), 26);
        for (name, required, properties, hints) in [
            (
                "remote_skills",
                json!(["host"]),
                json!({
                    "host":host_schema(), "cwd":path_schema(),
                    "query":{"type":"string", "minLength":1, "maxLength":256},
                    "max_skills":{"type":"integer", "minimum":1, "maximum":512, "default":128}
                }),
                (true, false, true, true),
            ),
            (
                "remote_mcp_list",
                json!(["host"]),
                json!({
                    "host":host_schema(), "cwd":path_schema(),
                    "server":{"type":"string", "minLength":1, "maxLength":128},
                    "query":{"type":"string", "minLength":1, "maxLength":256},
                    "tools":{"type":"array", "minItems":1, "maxItems":32,
                             "items":{"type":"string", "minLength":1, "maxLength":256}},
                    "refresh":{"type":"boolean", "default":false}
                }),
                (true, false, true, true),
            ),
            (
                "remote_mcp_call",
                json!(["host", "server", "tool"]),
                json!({
                    "host":host_schema(), "cwd":path_schema(),
                    "server":{"type":"string", "minLength":1, "maxLength":128},
                    "tool":{"type":"string", "minLength":1, "maxLength":256},
                    "arguments":{"type":"object"},
                    "timeout_ms":{"type":"integer", "minimum":1, "maximum":3_600_000}
                }),
                (false, true, false, true),
            ),
            (
                "remote_mcp_close",
                json!(["host"]),
                json!({
                    "host":host_schema(),
                    "server":{"type":"string", "minLength":1, "maxLength":128}
                }),
                (false, true, true, true),
            ),
        ] {
            let definition = definitions.iter().find(|tool| tool.name == name).unwrap();
            assert_eq!(
                definition.input_schema,
                json!({
                    "type":"object", "additionalProperties":false, "required":required, "properties":properties
                }),
                "{name}"
            );
            let annotations = definition.annotations;
            assert_eq!(
                (
                    annotations.read_only_hint,
                    annotations.destructive_hint,
                    annotations.idempotent_hint,
                    annotations.open_world_hint
                ),
                hints,
                "{name}"
            );
        }
    }

    #[test]
    fn remote_skills_and_mcp_require_known_fields_and_a_valid_host() {
        for (name, valid) in [
            ("remote_skills", json!({"host":"dev"})),
            ("remote_mcp_list", json!({"host":"dev"})),
            (
                "remote_mcp_call",
                json!({"host":"dev", "server":"svc", "tool":"inspect"}),
            ),
            ("remote_mcp_close", json!({"host":"dev"})),
        ] {
            assert_valid(name, valid.clone());
            let mut missing_host = valid.clone();
            missing_host.as_object_mut().unwrap().remove("host");
            assert_invalid(name, missing_host);
            let mut bad_host = valid.clone();
            bad_host["host"] = json!("-dev");
            assert_invalid(name, bad_host);
            let mut unknown = valid;
            unknown["extra"] = json!(true);
            assert_invalid(name, unknown);
        }
    }

    #[test]
    fn remote_skills_and_mcp_validate_bounds_and_field_combinations() {
        for (name, valid, invalid_fields) in [
            (
                "remote_skills",
                json!({"host":"dev", "cwd":"/project", "query":"q".repeat(256), "max_skills":512}),
                vec![
                    ("cwd", json!("project")),
                    ("cwd", json!("/project\0")),
                    ("query", json!("")),
                    ("query", json!("q".repeat(257))),
                    ("query", json!("a\0b")),
                    ("max_skills", json!(0)),
                    ("max_skills", json!(513)),
                ],
            ),
            (
                "remote_mcp_list",
                json!({"host":"dev", "cwd":"/project", "server":"s".repeat(128), "query":"q".repeat(256),
                       "tools":vec!["t".repeat(256); 32], "refresh":true}),
                vec![
                    ("cwd", json!("project")),
                    ("cwd", json!("/project\0")),
                    ("server", json!("")),
                    ("server", json!("s".repeat(129))),
                    ("server", json!("a\nb")),
                    ("query", json!("")),
                    ("query", json!("q".repeat(257))),
                    ("query", json!("a\0b")),
                    ("tools", json!([])),
                    ("tools", json!(vec!["tool"; 33])),
                    ("tools", json!([""])),
                    ("tools", json!(["t".repeat(257)])),
                    ("tools", json!(["a\0b"])),
                    ("refresh", json!("true")),
                ],
            ),
            (
                "remote_mcp_call",
                json!({"host":"dev", "cwd":"/project", "server":"s".repeat(128), "tool":"t".repeat(256),
                       "arguments":{"nested":[null, true]}, "timeout_ms":3_600_000}),
                vec![
                    ("cwd", json!("project")),
                    ("cwd", json!("/project\0")),
                    ("server", json!("")),
                    ("server", json!("s".repeat(129))),
                    ("server", json!("a\0b")),
                    ("tool", json!("")),
                    ("tool", json!("t".repeat(257))),
                    ("tool", json!("a\u{85}b")),
                    ("arguments", json!("{}")),
                    ("arguments", json!([])),
                    ("arguments", Value::Null),
                    ("timeout_ms", json!(0)),
                    ("timeout_ms", json!(3_600_001)),
                    ("timeout_ms", json!("1")),
                ],
            ),
            (
                "remote_mcp_close",
                json!({"host":"dev", "server":"s".repeat(128)}),
                vec![
                    ("server", json!("")),
                    ("server", json!("s".repeat(129))),
                    ("server", json!("a\u{7f}b")),
                    ("server", Value::Null),
                ],
            ),
        ] {
            assert_valid(name, valid.clone());
            for (field, value) in invalid_fields {
                let mut invalid = valid.clone();
                invalid[field] = value;
                assert_invalid(name, invalid);
            }
        }
        assert_valid(
            "remote_skills",
            json!({"host":"dev", "query":"q", "max_skills":1}),
        );
        assert_valid(
            "remote_mcp_call",
            json!({"host":"dev", "server":"s", "tool":"t", "arguments":{}, "timeout_ms":1}),
        );
        assert_valid("remote_mcp_list", json!({"host":"dev", "refresh":false}));
        for args in [
            json!({"host":"dev", "query":"name"}),
            json!({"host":"dev", "tools":["name"]}),
            json!({"host":"dev", "refresh":true}),
        ] {
            assert_invalid("remote_mcp_list", args);
        }
        assert_invalid("remote_mcp_call", json!({"host":"dev", "tool":"inspect"}));
        assert_invalid("remote_mcp_call", json!({"host":"dev", "server":"svc"}));
    }

    #[test]
    fn task8_arguments_accept_one_valid_closed_object_per_tool() {
        let valid = [
            ("remote_hosts", json!({})),
            ("remote_list", json!({"host":"dev", "path":"/"})),
            ("remote_stat", json!({"host":"dev", "paths":["/a"]})),
            (
                "remote_search",
                json!({"host":"dev", "query":"needle", "path":"/"}),
            ),
            ("remote_read", json!({"host":"dev", "paths":["/a"]})),
            (
                "remote_output_read",
                json!({"output_ref":"a".repeat(32), "stream":"stdout"}),
            ),
            ("remote_edit_status", json!({"host":"dev"})),
            ("remote_sync_edits", json!({"host":"dev"})),
            ("remote_discard_edits", json!({"host":"dev"})),
            (
                "remote_apply_patch",
                json!({"host":"dev", "patch":"*** Begin Patch\n*** End Patch"}),
            ),
            (
                "remote_write",
                json!({
                    "host":"dev", "path":"/a", "content":"", "encoding":"utf8",
                    "mode":{"kind":"create"}
                }),
            ),
            (
                "remote_run",
                json!({"host":"dev", "command":"true", "cwd":"/"}),
            ),
        ];
        for (name, arguments) in valid {
            assert_valid(name, arguments);
        }

        let replace = json!({
            "host":"dev",
            "path":"/a",
            "content":"eA==",
            "encoding":"base64",
            "mode":{"kind":"replace","expected_sha256":"0".repeat(64)}
        });
        assert_valid("remote_write", replace);
    }

    #[test]
    fn task8_arguments_reject_missing_required_fields_and_wrong_types() {
        for (name, missing, wrong_type) in [
            ("remote_list", json!({}), json!({"host":1})),
            (
                "remote_stat",
                json!({"host":"dev"}),
                json!({"host":"dev", "paths":"a"}),
            ),
            (
                "remote_search",
                json!({"host":"dev"}),
                json!({"host":"dev", "query":true}),
            ),
            (
                "remote_read",
                json!({"host":"dev"}),
                json!({"host":"dev", "paths":{}}),
            ),
            (
                "remote_output_read",
                json!({"output_ref":"a".repeat(32)}),
                json!({"output_ref":"a".repeat(32), "stream":1}),
            ),
            ("remote_edit_status", json!({}), json!({"host":1})),
            ("remote_sync_edits", json!({}), json!({"host":1})),
            ("remote_discard_edits", json!({}), json!({"host":1})),
            (
                "remote_apply_patch",
                json!({"host":"dev"}),
                json!({"host":"dev", "patch":[]}),
            ),
            (
                "remote_write",
                json!({"host":"dev", "path":"/a"}),
                json!({
                    "host":"dev", "path":"/a", "content":"", "encoding":1,
                    "mode":{"kind":"create"}
                }),
            ),
            (
                "remote_run",
                json!({"host":"dev"}),
                json!({"host":"dev", "command":[]}),
            ),
        ] {
            assert_invalid(name, missing);
            assert_invalid(name, wrong_type);
        }
        assert_invalid("remote_hosts", json!([]));
    }

    #[test]
    fn task8_arguments_reject_unknown_root_and_nested_fields() {
        let valid = [
            ("remote_hosts", json!({})),
            ("remote_list", json!({"host":"dev", "path":"/"})),
            ("remote_stat", json!({"host":"dev", "paths":["/a"]})),
            (
                "remote_search",
                json!({"host":"dev", "query":"needle", "path":"/"}),
            ),
            ("remote_read", json!({"host":"dev", "paths":["/a"]})),
            (
                "remote_output_read",
                json!({"output_ref":"a".repeat(32), "stream":"stdout"}),
            ),
            ("remote_edit_status", json!({"host":"dev"})),
            ("remote_sync_edits", json!({"host":"dev"})),
            ("remote_discard_edits", json!({"host":"dev"})),
            ("remote_apply_patch", json!({"host":"dev", "patch":"patch"})),
            (
                "remote_write",
                json!({
                    "host":"dev", "path":"/a", "content":"", "encoding":"utf8",
                    "mode":{"kind":"create"}
                }),
            ),
            (
                "remote_run",
                json!({"host":"dev", "command":"true", "cwd":"/"}),
            ),
        ];
        for (name, mut arguments) in valid {
            arguments["extra"] = json!(true);
            assert_invalid(name, arguments);
        }

        assert_invalid(
            "remote_write",
            json!({
                "host":"dev", "path":"/a", "content":"", "encoding":"utf8",
                "mode":{"kind":"create", "extra":true}
            }),
        );
        let bad_nested = json!({
            "host":"dev",
            "command":"true", "cwd":"/",
            "stdin":{"encoding":"utf8","value":"","extra":true}
        });
        assert_invalid("remote_run", bad_nested);
    }

    #[test]
    fn task8_arguments_enforce_all_advertised_scalar_bounds_and_patterns() {
        for host in [
            "".to_owned(),
            "-dev".to_owned(),
            "dev!".to_owned(),
            "a".repeat(129),
        ] {
            assert_invalid("remote_list", json!({"host":host, "path":"/"}));
        }
        assert_valid("remote_list", json!({"host":"a".repeat(128), "path":"/"}));

        for arguments in [
            json!({"host":"dev", "path":""}),
            json!({"host":"dev", "path":"a".repeat(65_537)}),
            json!({"host":"dev", "depth":0}),
            json!({"host":"dev", "depth":33}),
            json!({"host":"dev", "max_entries":0}),
            json!({"host":"dev", "max_entries":10_001}),
        ] {
            assert_invalid("remote_list", arguments);
        }

        for arguments in [
            json!({"host":"dev", "paths":[]}),
            json!({"host":"dev", "paths":vec!["a"; 257]}),
            json!({"host":"dev", "paths":[""]}),
        ] {
            assert_invalid("remote_stat", arguments);
        }

        for arguments in [
            json!({"host":"dev", "query":""}),
            json!({"host":"dev", "query":"q".repeat(65_537)}),
            json!({"host":"dev", "query":"q", "globs":vec!["a"; 129]}),
            json!({"host":"dev", "query":"q", "globs":[""]}),
            json!({"host":"dev", "query":"q", "globs":["a".repeat(4_097)]}),
            json!({"host":"dev", "query":"q", "max_results":0}),
            json!({"host":"dev", "query":"q", "max_results":10_001}),
        ] {
            assert_invalid("remote_search", arguments);
        }

        for arguments in [
            json!({"host":"dev", "paths":[]}),
            json!({"host":"dev", "paths":vec!["a"; 33]}),
            json!({"host":"dev", "paths":["a"], "start_line":0}),
            json!({"host":"dev", "paths":["a"], "start_line":u64::MAX, "max_lines":2}),
            json!({"host":"dev", "paths":["a"], "max_lines":0}),
            json!({"host":"dev", "paths":["a"], "max_lines":100_001}),
            json!({"host":"dev", "paths":["a"], "max_bytes":0}),
            json!({"host":"dev", "paths":["a"], "max_bytes":1_048_577}),
        ] {
            assert_invalid("remote_read", arguments);
        }

        for arguments in [
            json!({"output_ref":"A".repeat(32), "stream":"stdout"}),
            json!({"output_ref":"a".repeat(31), "stream":"stdout"}),
            json!({"output_ref":"a".repeat(32), "stream":"both"}),
            json!({"output_ref":"a".repeat(32), "stream":"stdout", "max_bytes":0}),
            json!({"output_ref":"a".repeat(32), "stream":"stdout", "max_bytes":1_048_577}),
        ] {
            assert_invalid("remote_output_read", arguments);
        }

        assert_invalid("remote_apply_patch", json!({"host":"dev", "patch":""}));
        assert_invalid(
            "remote_apply_patch",
            json!({"host":"dev", "patch":"x".repeat(4_194_305)}),
        );

        for host in [
            "".to_owned(),
            "-dev".to_owned(),
            "dev!".to_owned(),
            "a".repeat(129),
        ] {
            assert_invalid("remote_edit_status", json!({"host":host}));
        }

        assert_invalid(
            "remote_write",
            json!({
                "host":"dev", "path":"a", "content":"x".repeat(5_592_409),
                "encoding":"utf8", "mode":{"kind":"create"}
            }),
        );
        assert_invalid(
            "remote_write",
            json!({
                "host":"dev", "path":"a", "content":"", "encoding":"hex",
                "mode":{"kind":"create"}
            }),
        );
        assert_invalid(
            "remote_write",
            json!({
                "host":"dev", "path":"a", "content":"", "encoding":"utf8",
                "mode":{"kind":"append"}
            }),
        );
        for hash in ["A".repeat(64), "a".repeat(63)] {
            assert_invalid(
                "remote_write",
                json!({
                    "host":"dev", "path":"a", "content":"", "encoding":"utf8",
                    "mode":{"kind":"replace", "expected_sha256":hash}
                }),
            );
        }

        for arguments in [
            json!({"host":"dev", "command":""}),
            json!({"host":"dev", "command":"x".repeat(8_388_609)}),
            json!({"host":"dev", "command":"true", "cwd":""}),
            json!({"host":"dev", "command":"true", "shell":"fish"}),
            json!({"host":"dev", "command":"true", "timeout_ms":0}),
            json!({"host":"dev", "command":"true", "timeout_ms":3_600_001}),
            json!({
                "host":"dev", "command":"true",
                "stdin":{"encoding":"hex", "value":""}
            }),
            json!({
                "host":"dev", "command":"true",
                "stdin":{"encoding":"utf8", "value":"x".repeat(5_592_409)}
            }),
        ] {
            assert_invalid("remote_run", arguments);
        }
    }

    #[test]
    fn task8_arguments_never_echo_rejected_values_or_serde_diagnostics() {
        let secret = "REJECTED_SECRET_VALUE";
        let error = parse_tool_arguments(
            "remote_run",
            json!({"host":"dev", "command":secret, "extra":true}),
        )
        .err()
        .unwrap();
        let serialized = serde_json::to_string(&error).unwrap();
        assert!(!serialized.contains(secret));
        assert!(!serialized.contains("unknown field"));
        assert!(serialized.contains("invalid tool arguments"));
        assert!(!serialized.contains("action"));
    }

    #[test]
    fn task15_job_arguments_are_closed_and_bounded() {
        let id = "0123456789abcdef0123456789abcdef";
        for (name, arguments) in [
            (
                "remote_job_start",
                json!({"host":"dev", "command":"true", "cwd":"/tmp"}),
            ),
            ("remote_job_status", json!({"host":"dev", "job_id":id})),
            ("remote_job_logs", json!({"host":"dev", "job_id":id})),
            ("remote_job_cancel", json!({"host":"dev", "job_id":id})),
            ("remote_job_list", json!({"host":"dev"})),
            ("remote_job_delete", json!({"host":"dev", "job_id":id})),
        ] {
            assert_valid(name, arguments);
        }

        for (name, arguments) in [
            (
                "remote_job_start",
                json!({"host":"dev", "command":"true", "cwd":"/tmp", "unknown":1}),
            ),
            (
                "remote_job_status",
                json!({"host":"dev", "job_id":"A".repeat(32)}),
            ),
            (
                "remote_job_logs",
                json!({"host":"dev", "job_id":id, "max_bytes":1_048_577}),
            ),
            (
                "remote_job_cancel",
                json!({"host":"dev", "job_id":"0".repeat(31)}),
            ),
            ("remote_job_list", json!({"host":"dev", "max_jobs":1_001})),
            (
                "remote_job_delete",
                json!({"host":"dev", "job_id":id, "action":"delete"}),
            ),
        ] {
            assert_invalid(name, arguments);
        }
    }
}
