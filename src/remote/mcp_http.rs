use std::collections::{BTreeMap, HashMap, HashSet, VecDeque};
use std::fmt::Write as _;
use std::net::Ipv6Addr;
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll};
use std::time::Duration;

use serde::Deserialize;
use serde_json::{Value, json};
use tokio::io::{
    AsyncBufRead, AsyncBufReadExt, AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, BufReader,
    ReadBuf, Take,
};
use tokio::process::{Child, ChildStderr, ChildStdin, ChildStdout};
use tokio::sync::{Mutex as AsyncMutex, oneshot};
use tokio::task::{JoinHandle, JoinSet};
use tokio::time::{Instant, sleep, timeout, timeout_at};
use tokio_util::sync::CancellationToken;

use crate::error::{BridgeError, BridgeResult, ErrorCode};
use crate::mcp::{
    RequestId, method_not_found_response, parse_strict_remote_mcp_json, result_response,
};
use crate::ssh::ForwardTransport;

use super::mcp_config::RemoteMcpTransportKind;
use super::mcp_proxy::RemoteMcpToolSchema;

const STARTUP_TIMEOUT_MS: u64 = 30_000;
const TOOL_TIMEOUT_MS: u64 = 120_000;
const CLOSE_DELETE_TIMEOUT: Duration = Duration::from_secs(2);
const NOTIFICATION_TIMEOUT: Duration = Duration::from_secs(2);
const SERVER_REPLY_TIMEOUT: Duration = Duration::from_secs(5);
const STDERR_GRACE: Duration = Duration::from_millis(25);
const CHILD_EXIT_GRACE: Duration = Duration::from_millis(100);
const STDERR_LIMIT: usize = 16 * 1024;
const MAX_BODY_BYTES: usize = 16 * 1024 * 1024;
const MAX_REQUEST_BYTES: usize = 16 * 1024 * 1024;
const MAX_HEADERS: usize = 256;
const MAX_HEADER_BLOCK_BYTES: usize = 64 * 1024;
const MAX_CHUNK_LINE_BYTES: usize = 8 * 1024;
const MAX_INTERIM_RESPONSES: usize = 8;
const MAX_TOOL_PAGES: usize = 64;
const MAX_TOOLS: usize = 4096;
const MAX_HEADER_NAME_BYTES: usize = 256;
const MAX_HEADER_VALUE_BYTES: usize = 16 * 1024;
const MAX_SESSION_ID_BYTES: usize = 4096;
const PROTOCOL_VERSION: &str = "2025-11-25";
const CURL_COMMAND: &str = "exec curl -sS -N -i --no-buffer --config -";
const STREAMABLE_ACCEPT: &str = "application/json, text/event-stream";
const SSE_ACCEPT: &str = "text/event-stream";

type Reply = oneshot::Sender<BridgeResult<Value>>;

pub(crate) struct HttpSessionConfig {
    pub url: String,
    pub transport: RemoteMcpTransportKind,
    pub explicit_transport: bool,
    pub headers: BTreeMap<String, String>,
    pub startup_timeout_ms: Option<u64>,
    pub tool_timeout_ms: Option<u64>,
}

pub(crate) struct HttpMcpSession {
    backend: HttpSessionBackend,
    instructions: Option<String>,
    tool_timeout_ms: Option<u64>,
    initial_tools: BTreeMap<String, RemoteMcpToolSchema>,
}

enum HttpSessionBackend {
    Streamable(Arc<StreamableState>),
    Legacy(Arc<LegacySseState>),
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct ToolDefinition {
    name: String,
    title: Option<String>,
    #[serde(default)]
    description: String,
    input_schema: Value,
    annotations: Option<Value>,
}

impl From<ToolDefinition> for RemoteMcpToolSchema {
    fn from(tool: ToolDefinition) -> Self {
        Self {
            name: tool.name,
            title: tool.title,
            description: tool.description,
            input_schema: tool.input_schema,
            annotations: tool.annotations,
        }
    }
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct ToolPage {
    tools: Vec<ToolDefinition>,
    next_cursor: Option<String>,
}

impl HttpMcpSession {
    pub(crate) async fn connect(
        transport: ForwardTransport,
        config: HttpSessionConfig,
        cancel: &CancellationToken,
    ) -> BridgeResult<Self> {
        Self::connect_with_connector(HttpConnector::Ssh(Arc::new(transport)), config, cancel).await
    }

    async fn connect_with_connector(
        connector: HttpConnector,
        config: HttpSessionConfig,
        cancel: &CancellationToken,
    ) -> BridgeResult<Self> {
        if cancel.is_cancelled() {
            return Err(cancelled());
        }
        if config.transport == RemoteMcpTransportKind::Stdio {
            return Err(BridgeError::invalid_argument(
                "remote MCP HTTP session requires http or sse transport",
            ));
        }
        let url = ParsedUrl::parse(&config.url)?;
        validate_headers(&config.headers)?;
        let secrets = Arc::new(collect_secrets(&config.headers));
        let startup_duration =
            Duration::from_millis(config.startup_timeout_ms.unwrap_or(STARTUP_TIMEOUT_MS));
        let deadline = Instant::now() + startup_duration;

        match config.transport {
            RemoteMcpTransportKind::Sse => {
                Self::connect_legacy(
                    connector,
                    url,
                    config.headers,
                    secrets,
                    config.tool_timeout_ms,
                    cancel,
                    deadline,
                )
                .await
            }
            RemoteMcpTransportKind::Http => {
                let state = Arc::new(StreamableState::new(
                    connector.clone(),
                    url.clone(),
                    config.headers.clone(),
                    Arc::clone(&secrets),
                ));
                let init_outcome = tokio::select! {
                    biased;
                    () = cancel.cancelled() => return Err(cancelled()),
                    result = timeout_at(deadline, state.initialize()) => {
                        match result {
                            Ok(outcome) => outcome?,
                            Err(_) => return Err(startup_timeout()),
                        }
                    }
                };
                match init_outcome {
                    StreamableInitOutcome::MethodNotAllowed if !config.explicit_transport => {
                        Self::connect_legacy(
                            connector,
                            url,
                            config.headers,
                            secrets,
                            config.tool_timeout_ms,
                            cancel,
                            deadline,
                        )
                        .await
                    }
                    StreamableInitOutcome::MethodNotAllowed => Err(protocol_error(
                        "remote MCP HTTP initialize failed with HTTP 405",
                    )),
                    StreamableInitOutcome::Initialized { instructions } => {
                        let mut session = Self {
                            backend: HttpSessionBackend::Streamable(Arc::clone(&state)),
                            instructions,
                            tool_timeout_ms: config.tool_timeout_ms,
                            initial_tools: BTreeMap::new(),
                        };
                        let initial_tools =
                            match session.finish_startup_tools(cancel, deadline).await {
                                Ok(tools) => tools,
                                Err(error) => {
                                    session.close().await;
                                    return Err(error);
                                }
                            };
                        session.initial_tools = initial_tools;
                        Ok(session)
                    }
                }
            }
            RemoteMcpTransportKind::Stdio => unreachable!("validated above"),
        }
    }

    async fn connect_legacy(
        connector: HttpConnector,
        url: ParsedUrl,
        headers: BTreeMap<String, String>,
        secrets: Arc<Vec<String>>,
        tool_timeout_ms: Option<u64>,
        cancel: &CancellationToken,
        deadline: Instant,
    ) -> BridgeResult<Self> {
        let state =
            LegacySseState::connect(connector, url, headers, secrets, cancel, deadline).await?;
        let Some(remaining) = remaining_until(deadline) else {
            state.close().await;
            return Err(startup_timeout());
        };
        let initialized = match state
            .request("initialize", initialize_params(), cancel, remaining)
            .await
        {
            Ok(value) => value,
            Err(error) => {
                state.close().await;
                return Err(error);
            }
        };
        let (protocol_version, instructions) = match parse_initialize_result(&initialized) {
            Ok(parsed) => parsed,
            Err(error) => {
                state.close().await;
                return Err(error);
            }
        };
        *state
            .protocol_version
            .lock()
            .expect("MCP legacy protocol version poisoned") = Some(protocol_version);

        let Some(notify_remaining) = remaining_until(deadline) else {
            state.close().await;
            return Err(startup_timeout());
        };
        let notify_result = tokio::select! {
            biased;
            () = cancel.cancelled() => Err(cancelled()),
            res = timeout(
                notify_remaining,
                state.post_notification("notifications/initialized", None),
            ) => res.unwrap_or_else(|_| Err(startup_timeout())),
        };
        if let Err(error) = notify_result {
            state.close().await;
            return Err(error);
        }

        let mut session = Self {
            backend: HttpSessionBackend::Legacy(state),
            instructions,
            tool_timeout_ms,
            initial_tools: BTreeMap::new(),
        };
        let initial_tools = match session.finish_startup_tools(cancel, deadline).await {
            Ok(tools) => tools,
            Err(error) => {
                session.close().await;
                return Err(error);
            }
        };
        session.initial_tools = initial_tools;
        Ok(session)
    }

    async fn finish_startup_tools(
        &self,
        cancel: &CancellationToken,
        deadline: Instant,
    ) -> BridgeResult<BTreeMap<String, RemoteMcpToolSchema>> {
        let Some(remaining) = remaining_until(deadline) else {
            return Err(startup_timeout());
        };
        let (tools, _) = self
            .fetch_tools_with_deadline(cancel, Some(deadline), remaining)
            .await?;
        Ok(tools)
    }

    pub(crate) fn instructions(&self) -> Option<&str> {
        self.instructions.as_deref()
    }

    pub(crate) fn tool_timeout_ms(&self) -> Option<u64> {
        self.tool_timeout_ms
    }

    pub(crate) fn live(&self) -> bool {
        match &self.backend {
            HttpSessionBackend::Streamable(state) => state.live.load(Ordering::Acquire),
            HttpSessionBackend::Legacy(state) => {
                state.live.load(Ordering::Acquire) && !state.stop.is_cancelled()
            }
        }
    }

    pub(crate) fn catalog_revision(&self) -> u64 {
        match &self.backend {
            HttpSessionBackend::Streamable(state) => state.catalog_revision.load(Ordering::Acquire),
            HttpSessionBackend::Legacy(state) => state.catalog_revision.load(Ordering::Acquire),
        }
    }

    pub(crate) fn initial_tools(&self) -> BTreeMap<String, RemoteMcpToolSchema> {
        self.initial_tools.clone()
    }

    pub(crate) async fn fetch_tools(
        &self,
        cancel: &CancellationToken,
    ) -> BridgeResult<(BTreeMap<String, RemoteMcpToolSchema>, u64)> {
        self.fetch_tools_with_deadline(cancel, None, Duration::from_millis(TOOL_TIMEOUT_MS))
            .await
    }

    async fn fetch_tools_with_deadline(
        &self,
        cancel: &CancellationToken,
        deadline: Option<Instant>,
        default_page_timeout: Duration,
    ) -> BridgeResult<(BTreeMap<String, RemoteMcpToolSchema>, u64)> {
        let revision = self.catalog_revision();
        let mut tools = BTreeMap::new();
        let mut tool_count = 0;
        let mut cursors = HashSet::new();
        let mut params = json!({});
        for _ in 0..MAX_TOOL_PAGES {
            let page_timeout = match deadline {
                Some(deadline) => remaining_until(deadline).ok_or_else(startup_timeout)?,
                None => default_page_timeout,
            };
            let result = self
                .request("tools/list", params, cancel, page_timeout)
                .await?;
            let page: ToolPage = serde_json::from_value(result)
                .map_err(|_| protocol_error("remote MCP tools/list response is invalid"))?;
            tool_count += page.tools.len();
            if tool_count > MAX_TOOLS {
                return Err(protocol_error("remote MCP catalog exceeds the tool limit"));
            }
            for tool in page.tools {
                tools.insert(tool.name.clone(), tool.into());
            }
            let Some(cursor) = page.next_cursor.filter(|cursor| !cursor.is_empty()) else {
                return Ok((tools, revision));
            };
            if !cursors.insert(cursor.clone()) {
                return Err(protocol_error(
                    "remote MCP tools/list repeated a pagination cursor",
                ));
            }
            params = json!({ "cursor": cursor });
        }
        Err(protocol_error("remote MCP catalog exceeds the page limit"))
    }

    pub(crate) async fn request(
        &self,
        method: &str,
        params: Value,
        cancel: &CancellationToken,
        duration: Duration,
    ) -> BridgeResult<Value> {
        match &self.backend {
            HttpSessionBackend::Streamable(state) => {
                state.request(method, params, cancel, duration).await
            }
            HttpSessionBackend::Legacy(state) => {
                state.request(method, params, cancel, duration).await
            }
        }
    }

    pub(crate) async fn close(&self) {
        match &self.backend {
            HttpSessionBackend::Streamable(state) => state.close().await,
            HttpSessionBackend::Legacy(state) => state.close().await,
        }
    }
}

impl Drop for HttpMcpSession {
    fn drop(&mut self) {
        match &self.backend {
            HttpSessionBackend::Streamable(state) => {
                state.live.store(false, Ordering::Release);
            }
            HttpSessionBackend::Legacy(state) => {
                state.live.store(false, Ordering::Release);
                state.stop.cancel();
            }
        }
    }
}

fn initialize_params() -> Value {
    json!({
        "protocolVersion": PROTOCOL_VERSION,
        "capabilities": {},
        "clientInfo": {
            "name": "codex-ssh-bridge",
            "version": env!("CARGO_PKG_VERSION")
        }
    })
}

fn parse_initialize_result(value: &Value) -> BridgeResult<(String, Option<String>)> {
    let Some(protocol_version) =
        value
            .get("protocolVersion")
            .and_then(Value::as_str)
            .filter(|version| {
                !version.is_empty()
                    && version.len() <= 256
                    && !version.bytes().any(|b| matches!(b, b'\r' | b'\n' | 0))
            })
    else {
        return Err(protocol_error(
            "remote MCP initialize response lacks a valid protocol version",
        ));
    };
    let instructions = value
        .get("instructions")
        .and_then(Value::as_str)
        .map(str::to_owned);
    Ok((protocol_version.to_owned(), instructions))
}

fn remaining_until(deadline: Instant) -> Option<Duration> {
    deadline
        .checked_duration_since(Instant::now())
        .filter(|duration| !duration.is_zero())
}

fn protocol_error(message: impl Into<String>) -> BridgeError {
    BridgeError::new(ErrorCode::ProtocolError, message, false)
}

fn cancelled() -> BridgeError {
    BridgeError::new(ErrorCode::Cancelled, "remote MCP request cancelled", false)
}

fn startup_timeout() -> BridgeError {
    BridgeError::new(
        ErrorCode::CommandTimeout,
        "remote MCP startup timed out",
        false,
    )
}

fn auth_required() -> BridgeError {
    BridgeError::new(
        ErrorCode::AuthRequired,
        "remote MCP HTTP authentication required (HTTP 401)",
        false,
    )
}

fn permission_denied() -> BridgeError {
    BridgeError::new(
        ErrorCode::PermissionDenied,
        "remote MCP HTTP access denied (HTTP 403)",
        false,
    )
}

fn session_expired() -> BridgeError {
    BridgeError::new(
        ErrorCode::RemoteExit,
        "remote MCP HTTP session expired",
        false,
    )
}

fn serialize_json_body(value: &Value) -> BridgeResult<String> {
    let body = serde_json::to_string(value)
        .map_err(|_| protocol_error("remote MCP request could not be serialized"))?;
    if body.len() > MAX_REQUEST_BYTES {
        return Err(BridgeError::new(
            ErrorCode::RequestTooLarge,
            "remote MCP request exceeds the size limit",
            false,
        ));
    }
    Ok(body)
}

// ============================================================================
// Streamable HTTP Driver
// ============================================================================

enum RequestOutcome {
    Done(Box<BridgeResult<Value>>),
    Cancelled,
    TimedOut,
}

struct StreamableState {
    connector: HttpConnector,
    url: ParsedUrl,
    headers: BTreeMap<String, String>,
    secrets: Arc<Vec<String>>,
    session_id: Mutex<Option<String>>,
    protocol_version: Mutex<Option<String>>,
    live: Arc<AtomicBool>,
    next_id: AtomicU64,
    catalog_revision: Arc<AtomicU64>,
}

enum StreamableInitOutcome {
    MethodNotAllowed,
    Initialized { instructions: Option<String> },
}

impl StreamableState {
    fn new(
        connector: HttpConnector,
        url: ParsedUrl,
        headers: BTreeMap<String, String>,
        secrets: Arc<Vec<String>>,
    ) -> Self {
        Self {
            connector,
            url,
            headers,
            secrets,
            session_id: Mutex::new(None),
            protocol_version: Mutex::new(None),
            live: Arc::new(AtomicBool::new(true)),
            next_id: AtomicU64::new(1),
            catalog_revision: Arc::new(AtomicU64::new(0)),
        }
    }

    async fn initialize(&self) -> BridgeResult<StreamableInitOutcome> {
        let id = self.next_id.fetch_add(1, Ordering::Relaxed);
        let body = serialize_json_body(&json!({
            "jsonrpc": "2.0",
            "id": id,
            "method": "initialize",
            "params": initialize_params(),
        }))?;
        let req = HttpRequestSpec {
            method: "POST",
            url: &self.url,
            accept: STREAMABLE_ACCEPT,
            headers: &self.headers,
            session_id: None,
            protocol_version: None,
            body: Some(&body),
        };
        let response = self.connector.send(&req, Arc::clone(&self.secrets)).await?;
        match response.status {
            405 => return Ok(StreamableInitOutcome::MethodNotAllowed),
            401 => return Err(auth_required()),
            403 => return Err(permission_denied()),
            status if !(200..300).contains(&status) => {
                return Err(protocol_error(format!(
                    "remote MCP HTTP initialize failed with HTTP {status}"
                )));
            }
            _ => {}
        }

        if let Some(raw_session_id) = response.header("mcp-session-id") {
            let sid = validate_session_id(raw_session_id)?;
            *self.session_id.lock().expect("MCP session id poisoned") = Some(sid);
        }

        let initialized = self.read_jsonrpc_response(response, id).await?;
        let (protocol_version, instructions) = parse_initialize_result(&initialized)?;
        *self
            .protocol_version
            .lock()
            .expect("MCP protocol version poisoned") = Some(protocol_version);

        self.post_notification("notifications/initialized", None)
            .await?;
        Ok(StreamableInitOutcome::Initialized { instructions })
    }

    async fn request(
        &self,
        method: &str,
        params: Value,
        cancel: &CancellationToken,
        duration: Duration,
    ) -> BridgeResult<Value> {
        if cancel.is_cancelled() {
            return Err(cancelled());
        }
        if !self.live.load(Ordering::Acquire) {
            return Err(BridgeError::new(
                ErrorCode::RemoteExit,
                "remote MCP HTTP session closed",
                false,
            ));
        }
        let id = self.next_id.fetch_add(1, Ordering::Relaxed);
        let body = serialize_json_body(&json!({
            "jsonrpc": "2.0",
            "id": id,
            "method": method,
            "params": params,
        }))?;

        let outcome = tokio::select! {
            biased;
            result = self.execute_post(id, &body) => RequestOutcome::Done(Box::new(result)),
            () = cancel.cancelled() => RequestOutcome::Cancelled,
            () = sleep(duration) => RequestOutcome::TimedOut,
        };
        match outcome {
            RequestOutcome::Done(result) => *result,
            RequestOutcome::Cancelled => {
                self.send_cancelled_notification(id, "cancelled by bridge caller")
                    .await;
                Err(cancelled())
            }
            RequestOutcome::TimedOut => {
                self.send_cancelled_notification(id, "bridge request timed out")
                    .await;
                Err(BridgeError::new(
                    ErrorCode::CommandTimeout,
                    "remote MCP request timed out",
                    false,
                ))
            }
        }
    }

    async fn execute_post(&self, id: u64, body: &str) -> BridgeResult<Value> {
        let session_id = self
            .session_id
            .lock()
            .expect("MCP session id poisoned")
            .clone();
        let protocol_version = self
            .protocol_version
            .lock()
            .expect("MCP protocol version poisoned")
            .clone();
        let req = HttpRequestSpec {
            method: "POST",
            url: &self.url,
            accept: STREAMABLE_ACCEPT,
            headers: &self.headers,
            session_id: session_id.as_deref(),
            protocol_version: protocol_version.as_deref(),
            body: Some(body),
        };
        let response = self.connector.send(&req, Arc::clone(&self.secrets)).await?;
        match response.status {
            404 if session_id.is_some() => {
                self.live.store(false, Ordering::Release);
                return Err(session_expired());
            }
            401 => return Err(auth_required()),
            403 => return Err(permission_denied()),
            status if !(200..300).contains(&status) => {
                return Err(protocol_error(format!(
                    "remote MCP HTTP request failed with HTTP {status}"
                )));
            }
            _ => {}
        }
        self.read_jsonrpc_response(response, id).await
    }

    async fn read_jsonrpc_response(
        &self,
        response: HttpResponse,
        expected_id: u64,
    ) -> BridgeResult<Value> {
        let content_type = response.content_type_essence();
        match content_type.as_deref() {
            Some("application/json") => {
                let bytes = response.body.read_all_bounded(MAX_BODY_BYTES).await?;
                let value = parse_strict_remote_mcp_json(&bytes)
                    .map_err(|_| protocol_error("remote MCP sent invalid JSON"))?;
                match classify_jsonrpc_message(value)? {
                    JsonRpcMessage::Response { id, result } if id == expected_id => *result,
                    JsonRpcMessage::Response { .. } => Err(protocol_error(
                        "remote MCP HTTP response id did not match request",
                    )),
                    _ => Err(protocol_error(
                        "remote MCP HTTP response did not contain a JSON-RPC response",
                    )),
                }
            }
            Some("text/event-stream") => {
                let mut sse = SseReader::new(BufReader::new(response.body), MAX_BODY_BYTES);
                while let Some(event) = sse.next_event().await? {
                    if event.data.trim().is_empty() {
                        continue;
                    }
                    let value = parse_strict_remote_mcp_json(event.data.as_bytes())
                        .map_err(|_| protocol_error("remote MCP sent invalid JSON"))?;
                    match classify_jsonrpc_message(value)? {
                        JsonRpcMessage::Notification { method } => {
                            if method == "notifications/tools/list_changed" {
                                self.catalog_revision.fetch_add(1, Ordering::Release);
                            }
                        }
                        JsonRpcMessage::ServerRequest { id, method } => {
                            let reply = server_request_reply(id, &method);
                            self.send_server_reply(&reply).await?;
                        }
                        JsonRpcMessage::Response { id, result } if id == expected_id => {
                            return *result;
                        }
                        JsonRpcMessage::Response { .. } => {
                            return Err(protocol_error(
                                "remote MCP HTTP response id did not match request",
                            ));
                        }
                    }
                }
                Err(protocol_error(
                    "remote MCP SSE stream ended before response was received",
                ))
            }
            _ => Err(protocol_error(
                "remote MCP HTTP server returned unsupported Content-Type",
            )),
        }
    }

    async fn post_notification(&self, method: &str, params: Option<Value>) -> BridgeResult<()> {
        let payload = match params {
            Some(params) => json!({
                "jsonrpc": "2.0",
                "method": method,
                "params": params,
            }),
            None => json!({
                "jsonrpc": "2.0",
                "method": method,
            }),
        };
        let body = serialize_json_body(&payload)?;
        let session_id = self
            .session_id
            .lock()
            .expect("MCP session id poisoned")
            .clone();
        let protocol_version = self
            .protocol_version
            .lock()
            .expect("MCP protocol version poisoned")
            .clone();
        let req = HttpRequestSpec {
            method: "POST",
            url: &self.url,
            accept: STREAMABLE_ACCEPT,
            headers: &self.headers,
            session_id: session_id.as_deref(),
            protocol_version: protocol_version.as_deref(),
            body: Some(&body),
        };
        let response = self.connector.send(&req, Arc::clone(&self.secrets)).await?;
        match response.status {
            200 | 202 | 204 => Ok(()),
            404 if session_id.is_some() => {
                self.live.store(false, Ordering::Release);
                Err(session_expired())
            }
            401 => Err(auth_required()),
            403 => Err(permission_denied()),
            status => Err(protocol_error(format!(
                "remote MCP HTTP notification failed with HTTP {status}"
            ))),
        }
    }

    async fn send_server_reply(&self, reply: &Value) -> BridgeResult<()> {
        let body = serialize_json_body(reply)?;
        let session_id = self
            .session_id
            .lock()
            .expect("MCP session id poisoned")
            .clone();
        let protocol_version = self
            .protocol_version
            .lock()
            .expect("MCP protocol version poisoned")
            .clone();
        let req = HttpRequestSpec {
            method: "POST",
            url: &self.url,
            accept: STREAMABLE_ACCEPT,
            headers: &self.headers,
            session_id: session_id.as_deref(),
            protocol_version: protocol_version.as_deref(),
            body: Some(&body),
        };
        let response = timeout(
            SERVER_REPLY_TIMEOUT,
            self.connector.send(&req, Arc::clone(&self.secrets)),
        )
        .await
        .map_err(|_| {
            BridgeError::new(
                ErrorCode::CommandTimeout,
                "remote MCP server request reply timed out",
                false,
            )
        })??;
        match response.status {
            200 | 202 | 204 => Ok(()),
            404 if session_id.is_some() => {
                self.live.store(false, Ordering::Release);
                Err(session_expired())
            }
            401 => Err(auth_required()),
            403 => Err(permission_denied()),
            status => Err(protocol_error(format!(
                "remote MCP HTTP server reply failed with HTTP {status}"
            ))),
        }
    }

    async fn send_cancelled_notification(&self, id: u64, reason: &str) {
        let _ = timeout(
            NOTIFICATION_TIMEOUT,
            self.post_notification(
                "notifications/cancelled",
                Some(json!({ "requestId": id, "reason": reason })),
            ),
        )
        .await;
    }

    async fn close(&self) {
        let was_live = self.live.swap(false, Ordering::AcqRel);
        if !was_live {
            return;
        }
        let session_id = self
            .session_id
            .lock()
            .expect("MCP session id poisoned")
            .clone();
        let Some(session_id) = session_id else {
            return;
        };
        let protocol_version = self
            .protocol_version
            .lock()
            .expect("MCP protocol version poisoned")
            .clone();
        let req = HttpRequestSpec {
            method: "DELETE",
            url: &self.url,
            accept: STREAMABLE_ACCEPT,
            headers: &self.headers,
            session_id: Some(&session_id),
            protocol_version: protocol_version.as_deref(),
            body: None,
        };
        let _ = timeout(
            CLOSE_DELETE_TIMEOUT,
            self.connector.send(&req, Arc::clone(&self.secrets)),
        )
        .await;
    }
}

fn validate_session_id(raw: &str) -> BridgeResult<String> {
    let trimmed = raw.trim();
    if trimmed.is_empty()
        || trimmed.len() > MAX_SESSION_ID_BYTES
        || trimmed.bytes().any(|b| matches!(b, b'\r' | b'\n' | 0))
    {
        return Err(protocol_error(
            "remote MCP HTTP server returned an invalid Mcp-Session-Id",
        ));
    }
    Ok(trimmed.to_owned())
}

// ============================================================================
// Legacy HTTP+SSE Driver
// ============================================================================

#[derive(Default)]
struct LegacyPending {
    error: Option<BridgeError>,
    waiters: HashMap<u64, Reply>,
}

struct LegacySseState {
    connector: HttpConnector,
    endpoint: ParsedUrl,
    headers: BTreeMap<String, String>,
    secrets: Arc<Vec<String>>,
    protocol_version: Arc<Mutex<Option<String>>>,
    live: Arc<AtomicBool>,
    stop: CancellationToken,
    failed: CancellationToken,
    next_id: AtomicU64,
    catalog_revision: Arc<AtomicU64>,
    pending: Arc<Mutex<LegacyPending>>,
    reader_task: AsyncMutex<Option<JoinHandle<()>>>,
}

struct LegacyReaderContext {
    base_url: ParsedUrl,
    connector: HttpConnector,
    headers: BTreeMap<String, String>,
    secrets: Arc<Vec<String>>,
    protocol_version: Arc<Mutex<Option<String>>>,
    live: Arc<AtomicBool>,
    stop: CancellationToken,
    failed: CancellationToken,
    catalog_revision: Arc<AtomicU64>,
    pending: Arc<Mutex<LegacyPending>>,
}

impl LegacySseState {
    async fn connect(
        connector: HttpConnector,
        url: ParsedUrl,
        headers: BTreeMap<String, String>,
        secrets: Arc<Vec<String>>,
        cancel: &CancellationToken,
        deadline: Instant,
    ) -> BridgeResult<Arc<Self>> {
        let req = HttpRequestSpec {
            method: "GET",
            url: &url,
            accept: SSE_ACCEPT,
            headers: &headers,
            session_id: None,
            protocol_version: None,
            body: None,
        };
        let response = tokio::select! {
            biased;
            () = cancel.cancelled() => return Err(cancelled()),
            res = timeout_at(deadline, connector.send(&req, Arc::clone(&secrets))) => {
                match res {
                    Ok(response) => response?,
                    Err(_) => return Err(startup_timeout()),
                }
            }
        };
        match response.status {
            401 => return Err(auth_required()),
            403 => return Err(permission_denied()),
            status if !(200..300).contains(&status) => {
                return Err(protocol_error(format!(
                    "remote MCP SSE connect failed with HTTP {status}"
                )));
            }
            _ => {}
        }
        if response.content_type_essence().as_deref() != Some("text/event-stream") {
            return Err(protocol_error(
                "remote MCP SSE endpoint did not return text/event-stream",
            ));
        }

        let live = Arc::new(AtomicBool::new(true));
        let stop = CancellationToken::new();
        let failed = CancellationToken::new();
        let catalog_revision = Arc::new(AtomicU64::new(0));
        let pending = Arc::new(Mutex::new(LegacyPending::default()));
        let protocol_version = Arc::new(Mutex::new(None));
        let (endpoint_tx, endpoint_rx) = oneshot::channel();

        let ctx = LegacyReaderContext {
            base_url: url,
            connector: connector.clone(),
            headers: headers.clone(),
            secrets: Arc::clone(&secrets),
            protocol_version: Arc::clone(&protocol_version),
            live: Arc::clone(&live),
            stop: stop.clone(),
            failed: failed.clone(),
            catalog_revision: Arc::clone(&catalog_revision),
            pending: Arc::clone(&pending),
        };
        let mut reader_handle =
            tokio::spawn(run_legacy_sse_reader(response.body, ctx, endpoint_tx));

        let endpoint_result = tokio::select! {
            biased;
            () = cancel.cancelled() => Err(cancelled()),
            res = timeout_at(deadline, endpoint_rx) => match res {
                Ok(Ok(result)) => result,
                Ok(Err(_)) => Err(legacy_closed_error(&pending)),
                Err(_) => Err(startup_timeout()),
            },
        };
        let endpoint = match endpoint_result {
            Ok(endpoint) => endpoint,
            Err(error) => {
                live.store(false, Ordering::Release);
                stop.cancel();
                let _ = (&mut reader_handle).await;
                return Err(error);
            }
        };

        Ok(Arc::new(Self {
            connector,
            endpoint,
            headers,
            secrets,
            protocol_version,
            live,
            stop,
            failed,
            next_id: AtomicU64::new(1),
            catalog_revision,
            pending,
            reader_task: AsyncMutex::new(Some(reader_handle)),
        }))
    }

    async fn request(
        &self,
        method: &str,
        params: Value,
        cancel: &CancellationToken,
        duration: Duration,
    ) -> BridgeResult<Value> {
        if cancel.is_cancelled() {
            return Err(cancelled());
        }
        let id = self.next_id.fetch_add(1, Ordering::Relaxed);
        let body = serialize_json_body(&json!({
            "jsonrpc": "2.0",
            "id": id,
            "method": method,
            "params": params,
        }))?;

        let (tx, rx) = oneshot::channel();
        {
            let mut state = self.pending.lock().expect("MCP legacy pending poisoned");
            if let Some(error) = &state.error {
                return Err(error.clone());
            }
            if !self.live.load(Ordering::Acquire) || self.stop.is_cancelled() {
                return Err(BridgeError::new(
                    ErrorCode::RemoteExit,
                    "remote MCP SSE session closed",
                    false,
                ));
            }
            state.waiters.insert(id, tx);
        }
        let mut guard = LegacyPendingGuard {
            pending: Arc::clone(&self.pending),
            id,
            active: true,
        };

        let outcome = {
            let request_fut = async {
                let protocol_version = self
                    .protocol_version
                    .lock()
                    .expect("MCP legacy protocol version poisoned")
                    .clone();
                let req = HttpRequestSpec {
                    method: "POST",
                    url: &self.endpoint,
                    accept: STREAMABLE_ACCEPT,
                    headers: &self.headers,
                    session_id: None,
                    protocol_version: protocol_version.as_deref(),
                    body: Some(&body),
                };
                let response = tokio::select! {
                    biased;
                    () = self.failed.cancelled() => return Err(legacy_closed_error(&self.pending)),
                    result = self.connector.send(&req, Arc::clone(&self.secrets)) => result?,
                };
                match response.status {
                    401 => return Err(auth_required()),
                    403 => return Err(permission_denied()),
                    202 | 204 => {
                        drop(response);
                    }
                    200 => {
                        if response.content_type_essence().as_deref() == Some("application/json") {
                            let bytes = response.body.read_all_bounded(MAX_BODY_BYTES).await?;
                            if !bytes.iter().all(u8::is_ascii_whitespace) {
                                let value = parse_strict_remote_mcp_json(&bytes)
                                    .map_err(|_| protocol_error("remote MCP sent invalid JSON"))?;
                                if let Some(inline_reply) =
                                    try_extract_matching_response(value, id)?
                                {
                                    guard.remove_now();
                                    return inline_reply;
                                }
                            }
                        } else {
                            drop(response);
                        }
                    }
                    status => {
                        return Err(protocol_error(format!(
                            "remote MCP SSE POST failed with HTTP {status}"
                        )));
                    }
                }
                let reply = rx
                    .await
                    .unwrap_or_else(|_| Err(legacy_closed_error(&self.pending)));
                guard.disarm();
                reply
            };

            tokio::select! {
                biased;
                result = request_fut => RequestOutcome::Done(Box::new(result)),
                () = cancel.cancelled() => RequestOutcome::Cancelled,
                () = sleep(duration) => RequestOutcome::TimedOut,
            }
        };

        match outcome {
            RequestOutcome::Done(result) => *result,
            RequestOutcome::Cancelled => {
                guard.remove_now();
                self.send_cancelled_notification(id, "cancelled by bridge caller")
                    .await;
                Err(cancelled())
            }
            RequestOutcome::TimedOut => {
                guard.remove_now();
                self.send_cancelled_notification(id, "bridge request timed out")
                    .await;
                Err(BridgeError::new(
                    ErrorCode::CommandTimeout,
                    "remote MCP request timed out",
                    false,
                ))
            }
        }
    }

    async fn post_notification(&self, method: &str, params: Option<Value>) -> BridgeResult<()> {
        let payload = match params {
            Some(params) => json!({
                "jsonrpc": "2.0",
                "method": method,
                "params": params,
            }),
            None => json!({
                "jsonrpc": "2.0",
                "method": method,
            }),
        };
        let body = serialize_json_body(&payload)?;
        let protocol_version = self
            .protocol_version
            .lock()
            .expect("MCP legacy protocol version poisoned")
            .clone();
        let req = HttpRequestSpec {
            method: "POST",
            url: &self.endpoint,
            accept: STREAMABLE_ACCEPT,
            headers: &self.headers,
            session_id: None,
            protocol_version: protocol_version.as_deref(),
            body: Some(&body),
        };
        let response = self.connector.send(&req, Arc::clone(&self.secrets)).await?;
        match response.status {
            200 | 202 | 204 => Ok(()),
            401 => Err(auth_required()),
            403 => Err(permission_denied()),
            status => Err(protocol_error(format!(
                "remote MCP SSE notification failed with HTTP {status}"
            ))),
        }
    }

    async fn send_cancelled_notification(&self, id: u64, reason: &str) {
        let _ = timeout(
            NOTIFICATION_TIMEOUT,
            self.post_notification(
                "notifications/cancelled",
                Some(json!({ "requestId": id, "reason": reason })),
            ),
        )
        .await;
    }

    async fn close(&self) {
        self.live.store(false, Ordering::Release);
        self.stop.cancel();
        let mut guard = self.reader_task.lock().await;
        if let Some(handle) = guard.take() {
            let _ = handle.await;
        }
    }
}

struct LegacyPendingGuard {
    pending: Arc<Mutex<LegacyPending>>,
    id: u64,
    active: bool,
}

impl LegacyPendingGuard {
    fn remove_now(&mut self) {
        if self.active {
            self.pending
                .lock()
                .expect("MCP legacy pending poisoned")
                .waiters
                .remove(&self.id);
            self.active = false;
        }
    }

    fn disarm(&mut self) {
        self.active = false;
    }
}

impl Drop for LegacyPendingGuard {
    fn drop(&mut self) {
        self.remove_now();
    }
}

async fn run_legacy_sse_reader(
    body: HttpBody,
    ctx: LegacyReaderContext,
    endpoint_tx: oneshot::Sender<BridgeResult<ParsedUrl>>,
) {
    let mut sse = SseReader::new(BufReader::new(body), MAX_BODY_BYTES);
    let mut endpoint_tx = Some(endpoint_tx);
    let mut resolved_endpoint: Option<ParsedUrl> = None;
    let mut replies: JoinSet<()> = JoinSet::new();

    let terminal_error = loop {
        let event = tokio::select! {
            biased;
            () = ctx.stop.cancelled() => {
                break BridgeError::new(
                    ErrorCode::RemoteExit,
                    "remote MCP SSE session closed",
                    false,
                );
            }
            Some(_) = replies.join_next(), if !replies.is_empty() => continue,
            next = sse.next_event() => next,
        };

        let event = match event {
            Ok(Some(event)) => event,
            Ok(None) => {
                let message = if resolved_endpoint.is_none() {
                    "remote MCP SSE stream closed before endpoint event"
                } else {
                    "remote MCP SSE stream closed"
                };
                break BridgeError::new(ErrorCode::RemoteExit, message, false);
            }
            Err(error) => break error,
        };

        if event.event == "endpoint" {
            if resolved_endpoint.is_none() {
                match ctx.base_url.resolve_endpoint(&event.data) {
                    Ok(endpoint) => {
                        resolved_endpoint = Some(endpoint.clone());
                        if let Some(tx) = endpoint_tx.take() {
                            let _ = tx.send(Ok(endpoint));
                        }
                    }
                    Err(error) => {
                        if let Some(tx) = endpoint_tx.take() {
                            let _ = tx.send(Err(error.clone()));
                        }
                        break error;
                    }
                }
            }
            continue;
        }

        if resolved_endpoint.is_none() || event.event != "message" || event.data.trim().is_empty() {
            continue;
        }

        let value = match parse_strict_remote_mcp_json(event.data.as_bytes()) {
            Ok(value) => value,
            Err(_) => break protocol_error("remote MCP sent invalid JSON"),
        };
        let message = match classify_jsonrpc_message(value) {
            Ok(message) => message,
            Err(error) => break error,
        };
        match message {
            JsonRpcMessage::Notification { method } => {
                if method == "notifications/tools/list_changed" {
                    ctx.catalog_revision.fetch_add(1, Ordering::Release);
                }
            }
            JsonRpcMessage::ServerRequest { id, method } => {
                let Some(endpoint) = resolved_endpoint.clone() else {
                    continue;
                };
                let reply = server_request_reply(id, &method);
                let Ok(body) = serialize_json_body(&reply) else {
                    continue;
                };
                let connector = ctx.connector.clone();
                let headers = ctx.headers.clone();
                let secrets = Arc::clone(&ctx.secrets);
                let protocol_version = ctx
                    .protocol_version
                    .lock()
                    .expect("MCP legacy protocol version poisoned")
                    .clone();
                replies.spawn(async move {
                    let req = HttpRequestSpec {
                        method: "POST",
                        url: &endpoint,
                        accept: STREAMABLE_ACCEPT,
                        headers: &headers,
                        session_id: None,
                        protocol_version: protocol_version.as_deref(),
                        body: Some(&body),
                    };
                    let _ = timeout(SERVER_REPLY_TIMEOUT, connector.send(&req, secrets)).await;
                });
            }
            JsonRpcMessage::Response { id, result } => {
                let waiter = ctx
                    .pending
                    .lock()
                    .expect("MCP legacy pending poisoned")
                    .waiters
                    .remove(&id);
                if let Some(waiter) = waiter {
                    let _ = waiter.send(*result);
                }
            }
        }
    };

    if let Some(tx) = endpoint_tx.take() {
        let _ = tx.send(Err(terminal_error.clone()));
    }
    ctx.live.store(false, Ordering::Release);
    let waiters = {
        let mut state = ctx.pending.lock().expect("MCP legacy pending poisoned");
        if state.error.is_none() {
            state.error = Some(terminal_error.clone());
        }
        std::mem::take(&mut state.waiters)
    };
    for (_, waiter) in waiters {
        let _ = waiter.send(Err(terminal_error.clone()));
    }
    ctx.failed.cancel();
    replies.shutdown().await;
}

fn legacy_closed_error(pending: &Mutex<LegacyPending>) -> BridgeError {
    pending
        .lock()
        .expect("MCP legacy pending poisoned")
        .error
        .clone()
        .unwrap_or_else(|| {
            BridgeError::new(
                ErrorCode::RemoteExit,
                "remote MCP SSE session closed",
                false,
            )
        })
}

// ============================================================================
// JSON-RPC Classification Helpers
// ============================================================================

enum JsonRpcMessage {
    Notification {
        method: String,
    },
    ServerRequest {
        id: RequestId,
        method: String,
    },
    Response {
        id: u64,
        result: Box<BridgeResult<Value>>,
    },
}

fn classify_jsonrpc_message(message: Value) -> BridgeResult<JsonRpcMessage> {
    let invalid = || protocol_error("remote MCP sent invalid JSON-RPC");
    let Value::Object(mut object) = message else {
        return Err(invalid());
    };
    if object.get("jsonrpc").and_then(Value::as_str) != Some("2.0") {
        return Err(invalid());
    }
    let id = object.remove("id");
    if let Some(method) = object.remove("method") {
        let Value::String(method) = method else {
            return Err(invalid());
        };
        if let Some(id) = id {
            let id = RequestId::try_from(id).map_err(|_| invalid())?;
            return Ok(JsonRpcMessage::ServerRequest { id, method });
        }
        return Ok(JsonRpcMessage::Notification { method });
    }
    let id = id.as_ref().and_then(Value::as_u64).ok_or_else(invalid)?;
    let result = match (object.remove("result"), object.remove("error")) {
        (Some(result), None) => Ok(result),
        (None, Some(error)) => {
            let code = error
                .get("code")
                .and_then(Value::as_i64)
                .ok_or_else(invalid)?;
            Err(protocol_error(format!(
                "remote MCP request failed (JSON-RPC error {code})"
            )))
        }
        _ => return Err(invalid()),
    };
    Ok(JsonRpcMessage::Response {
        id,
        result: Box::new(result),
    })
}

fn try_extract_matching_response(
    value: Value,
    expected_id: u64,
) -> BridgeResult<Option<BridgeResult<Value>>> {
    let Value::Object(object) = &value else {
        return Ok(None);
    };
    if object.get("jsonrpc").and_then(Value::as_str) != Some("2.0") || object.contains_key("method")
    {
        return Ok(None);
    }
    match classify_jsonrpc_message(value)? {
        JsonRpcMessage::Response { id, result } if id == expected_id => Ok(Some(*result)),
        JsonRpcMessage::Response { .. } => Err(protocol_error(
            "remote MCP HTTP response id did not match request",
        )),
        _ => Ok(None),
    }
}

fn server_request_reply(id: RequestId, method: &str) -> Value {
    match method {
        "ping" => result_response(id, json!({})),
        _ => method_not_found_response(id),
    }
}

// ============================================================================
// URL Parser & RFC 3986 Same-Origin Endpoint Resolver
// ============================================================================

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Scheme {
    Http,
    Https,
}

impl Scheme {
    fn as_str(self) -> &'static str {
        match self {
            Self::Http => "http",
            Self::Https => "https",
        }
    }

    fn default_port(self) -> u16 {
        match self {
            Self::Http => 80,
            Self::Https => 443,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct ParsedUrl {
    scheme: Scheme,
    host: String,
    port: u16,
    path: String,
    query: Option<String>,
}

impl ParsedUrl {
    fn parse(raw: &str) -> BridgeResult<Self> {
        if raw.is_empty()
            || raw.bytes().any(|b| b <= 0x20 || b == 0x7f)
            || raw.chars().any(|ch| ch.is_control() || ch.is_whitespace())
        {
            return Err(BridgeError::invalid_config(
                "remote MCP URL is empty or contains invalid characters",
            ));
        }
        let without_fragment = raw.split('#').next().unwrap_or(raw);
        let Some((scheme_str, rest)) = without_fragment.split_once("://") else {
            return Err(BridgeError::invalid_config(
                "remote MCP URL must use http:// or https://",
            ));
        };
        let scheme = if scheme_str.eq_ignore_ascii_case("http") {
            Scheme::Http
        } else if scheme_str.eq_ignore_ascii_case("https") {
            Scheme::Https
        } else {
            return Err(BridgeError::invalid_config(
                "remote MCP URL must use http:// or https://",
            ));
        };
        let authority_end = rest.find(['/', '?']).unwrap_or(rest.len());
        let authority = &rest[..authority_end];
        let path_and_query = &rest[authority_end..];
        if authority.is_empty() {
            return Err(BridgeError::invalid_config(
                "remote MCP URL is missing a host",
            ));
        }
        if authority.contains('@') {
            return Err(BridgeError::invalid_config(
                "remote MCP URL must not contain userinfo",
            ));
        }

        let (host, port) = if let Some(bracketed) = authority.strip_prefix('[') {
            let Some((ipv6_raw, after)) = bracketed.split_once(']') else {
                return Err(BridgeError::invalid_config(
                    "remote MCP URL has an unclosed IPv6 literal",
                ));
            };
            if ipv6_raw.is_empty() || ipv6_raw.parse::<Ipv6Addr>().is_err() {
                return Err(BridgeError::invalid_config(
                    "remote MCP URL contains an invalid IPv6 host",
                ));
            }
            let port = if after.is_empty() {
                scheme.default_port()
            } else if let Some(port_str) = after.strip_prefix(':') {
                parse_port(port_str)?
            } else {
                return Err(BridgeError::invalid_config(
                    "remote MCP URL has an invalid authority",
                ));
            };
            (ipv6_raw.to_ascii_lowercase(), port)
        } else {
            if authority.contains(['[', ']']) {
                return Err(BridgeError::invalid_config(
                    "remote MCP URL has an invalid host",
                ));
            }
            let (host_raw, port) = match authority.split_once(':') {
                Some((host_raw, port_str)) => {
                    if port_str.contains(':') {
                        return Err(BridgeError::invalid_config(
                            "remote MCP URL IPv6 hosts must be bracketed",
                        ));
                    }
                    (host_raw, parse_port(port_str)?)
                }
                None => (authority, scheme.default_port()),
            };
            validate_hostname(host_raw)?;
            (host_raw.to_ascii_lowercase(), port)
        };

        let (path_raw, query) = match path_and_query.split_once('?') {
            Some((p, q)) => (p, Some(q.to_owned())),
            None => (path_and_query, None),
        };
        let path = if path_raw.is_empty() {
            "/".to_owned()
        } else if path_raw.starts_with('/') {
            path_raw.to_owned()
        } else {
            format!("/{path_raw}")
        };

        Ok(Self {
            scheme,
            host,
            port,
            path,
            query,
        })
    }

    fn host_header(&self) -> String {
        let is_ipv6 = self.host.contains(':');
        let include_port = self.port != self.scheme.default_port();
        match (is_ipv6, include_port) {
            (true, true) => format!("[{}]:{}", self.host, self.port),
            (true, false) => format!("[{}]", self.host),
            (false, true) => format!("{}:{}", self.host, self.port),
            (false, false) => self.host.clone(),
        }
    }

    fn request_target(&self) -> String {
        match &self.query {
            Some(query) => format!("{}?{query}", self.path),
            None => self.path.clone(),
        }
    }

    fn to_url_string(&self) -> String {
        format!(
            "{}://{}{}",
            self.scheme.as_str(),
            self.host_header(),
            self.request_target()
        )
    }

    fn same_origin(&self, other: &Self) -> bool {
        self.scheme == other.scheme
            && self.host.eq_ignore_ascii_case(&other.host)
            && self.port == other.port
    }

    fn resolve_endpoint(&self, endpoint: &str) -> BridgeResult<Self> {
        let endpoint = endpoint.trim();
        if endpoint.is_empty()
            || endpoint.bytes().any(|b| b <= 0x20 || b == 0x7f)
            || endpoint
                .chars()
                .any(|ch| ch.is_control() || ch.is_whitespace())
        {
            return Err(protocol_error("remote MCP SSE endpoint is invalid"));
        }
        let endpoint = endpoint.split('#').next().unwrap_or(endpoint);
        if endpoint.is_empty() {
            return Err(protocol_error("remote MCP SSE endpoint is empty"));
        }

        if endpoint.starts_with("//") {
            let candidate = format!("{}:{endpoint}", self.scheme.as_str());
            let resolved = Self::parse(&candidate)
                .map_err(|_| protocol_error("remote MCP SSE endpoint URL is invalid"))?;
            if !self.same_origin(&resolved) {
                return Err(protocol_error(
                    "remote MCP SSE endpoint must match the configured origin",
                ));
            }
            return Ok(resolved);
        }
        if has_uri_scheme(endpoint) {
            let resolved = Self::parse(endpoint)
                .map_err(|_| protocol_error("remote MCP SSE endpoint URL is invalid"))?;
            if !self.same_origin(&resolved) {
                return Err(protocol_error(
                    "remote MCP SSE endpoint must match the configured origin",
                ));
            }
            return Ok(resolved);
        }

        if let Some(query) = endpoint.strip_prefix('?') {
            return Ok(Self {
                scheme: self.scheme,
                host: self.host.clone(),
                port: self.port,
                path: self.path.clone(),
                query: Some(query.to_owned()),
            });
        }

        let (rel_path, query) = match endpoint.split_once('?') {
            Some((p, q)) => (p, Some(q.to_owned())),
            None => (endpoint, None),
        };
        let merged = if rel_path.starts_with('/') {
            rel_path.to_owned()
        } else {
            let base_dir = match self.path.rfind('/') {
                Some(idx) => &self.path[..=idx],
                None => "/",
            };
            format!("{base_dir}{rel_path}")
        };
        let normalized = remove_dot_segments(&merged);
        Ok(Self {
            scheme: self.scheme,
            host: self.host.clone(),
            port: self.port,
            path: normalized,
            query,
        })
    }
}

fn parse_port(port_str: &str) -> BridgeResult<u16> {
    if port_str.is_empty() || !port_str.bytes().all(|b| b.is_ascii_digit()) {
        return Err(BridgeError::invalid_config(
            "remote MCP URL contains an invalid port",
        ));
    }
    let port: u16 = port_str
        .parse()
        .map_err(|_| BridgeError::invalid_config("remote MCP URL port is out of range"))?;
    if port == 0 {
        return Err(BridgeError::invalid_config(
            "remote MCP URL port must be non-zero",
        ));
    }
    Ok(port)
}

fn validate_hostname(host: &str) -> BridgeResult<()> {
    if host.is_empty()
        || host.len() > 255
        || host.starts_with('-')
        || !host
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-' | b'_'))
    {
        return Err(BridgeError::invalid_config(
            "remote MCP URL contains an invalid host",
        ));
    }
    Ok(())
}

fn has_uri_scheme(value: &str) -> bool {
    let before_delim = value.split(['/', '?', '#']).next().unwrap_or("");
    let Some((scheme, _)) = before_delim.split_once(':') else {
        return false;
    };
    let mut bytes = scheme.bytes();
    bytes.next().is_some_and(|b| b.is_ascii_alphabetic())
        && bytes.all(|b| b.is_ascii_alphanumeric() || matches!(b, b'+' | b'-' | b'.'))
}

fn remove_dot_segments(path: &str) -> String {
    let mut segments: Vec<&str> = Vec::new();
    let trailing_slash = path.ends_with('/') || path.ends_with("/.") || path.ends_with("/..");
    for segment in path.split('/') {
        match segment {
            "" | "." => {}
            ".." => {
                segments.pop();
            }
            other => segments.push(other),
        }
    }
    if segments.is_empty() {
        "/".to_owned()
    } else {
        let mut out = String::with_capacity(path.len().max(1));
        for segment in segments {
            out.push('/');
            out.push_str(segment);
        }
        if trailing_slash {
            out.push('/');
        }
        out
    }
}

// ============================================================================
// Headers, Secrets & Curl Config Formatting
// ============================================================================

fn validate_headers(headers: &BTreeMap<String, String>) -> BridgeResult<()> {
    for (name, value) in headers {
        if !is_valid_header_name(name)
            || value.len() > MAX_HEADER_VALUE_BYTES
            || value.bytes().any(|b| matches!(b, b'\r' | b'\n' | 0))
        {
            return Err(BridgeError::invalid_config(
                "remote MCP HTTP headers contain an invalid header",
            ));
        }
    }
    Ok(())
}

fn is_valid_header_name(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= MAX_HEADER_NAME_BYTES
        && name.bytes().all(|b| {
            b.is_ascii_alphanumeric()
                || matches!(
                    b,
                    b'!' | b'#'
                        | b'$'
                        | b'%'
                        | b'&'
                        | b'\''
                        | b'*'
                        | b'+'
                        | b'-'
                        | b'.'
                        | b'^'
                        | b'_'
                        | b'`'
                        | b'|'
                        | b'~'
                )
        })
}

fn is_managed_header(name: &str) -> bool {
    name.eq_ignore_ascii_case("host")
        || name.eq_ignore_ascii_case("connection")
        || name.eq_ignore_ascii_case("content-length")
        || name.eq_ignore_ascii_case("transfer-encoding")
        || name.eq_ignore_ascii_case("content-type")
        || name.eq_ignore_ascii_case("accept")
        || name.eq_ignore_ascii_case("mcp-session-id")
        || name.eq_ignore_ascii_case("mcp-protocol-version")
}

fn collect_secrets(headers: &BTreeMap<String, String>) -> Vec<String> {
    let mut secrets = Vec::new();
    for value in headers.values() {
        if value.len() >= 4 {
            secrets.push(value.clone());
        }
        if let Some((scheme, token)) = value.split_once(char::is_whitespace)
            && (scheme.eq_ignore_ascii_case("bearer") || scheme.eq_ignore_ascii_case("basic"))
        {
            let token = token.trim();
            if token.len() >= 4 {
                secrets.push(token.to_owned());
            }
        }
    }
    secrets
}

#[derive(Default)]
struct StderrTail {
    bytes: VecDeque<u8>,
    wrapped: bool,
}

impl StderrTail {
    fn append(&mut self, input: &[u8]) {
        self.wrapped |= self.bytes.len() + input.len() > STDERR_LIMIT;
        let input = &input[input.len().saturating_sub(STDERR_LIMIT)..];
        let overflow = (self.bytes.len() + input.len()).saturating_sub(STDERR_LIMIT);
        self.bytes.drain(..overflow);
        self.bytes.extend(input);
    }

    fn sanitized(&self, secrets: &[String]) -> String {
        let mut bytes: Vec<u8> = self.bytes.iter().copied().collect();
        if self.wrapped && !secrets.is_empty() {
            let start = bytes
                .iter()
                .position(|byte| *byte == b'\n')
                .map_or(bytes.len(), |pos| pos + 1);
            bytes.drain(..start);
        }
        redact_bytes(&bytes, secrets)
    }
}

fn redact_bytes(bytes: &[u8], secrets: &[String]) -> String {
    let mut masked = vec![false; bytes.len()];
    for secret in secrets {
        for fragment in secret.lines().filter(|line| line.len() >= 4) {
            for start in memchr::memmem::find_iter(bytes, fragment.as_bytes()) {
                masked[start..start + fragment.len()].fill(true);
            }
        }
    }
    let mut redacted = Vec::with_capacity(bytes.len());
    let mut in_secret = false;
    for (&byte, is_masked) in bytes.iter().zip(masked) {
        if is_masked {
            if !in_secret {
                redacted.extend_from_slice(b"[redacted]");
            }
        } else {
            redacted.push(byte);
        }
        in_secret = is_masked;
    }
    let sanitized: String = String::from_utf8_lossy(&redacted)
        .chars()
        .filter(|ch| !ch.is_control() || matches!(*ch, '\n' | '\t'))
        .collect();
    let mut start = sanitized.len().saturating_sub(STDERR_LIMIT);
    while !sanitized.is_char_boundary(start) {
        start += 1;
    }
    sanitized[start..].trim().to_owned()
}

fn redact_text(text: &str, secrets: &[String]) -> String {
    redact_bytes(text.as_bytes(), secrets)
}

async fn drain_stderr(mut stderr: ChildStderr, tail: Arc<Mutex<StderrTail>>) {
    let mut chunk = [0_u8; 4096];
    while let Ok(size @ 1..) = stderr.read(&mut chunk).await {
        tail.lock()
            .expect("MCP HTTP stderr poisoned")
            .append(&chunk[..size]);
    }
}

fn escape_curl_config_value(value: &str) -> String {
    let mut out = String::with_capacity(value.len() + 2);
    out.push('"');
    for ch in value.chars() {
        match ch {
            '\\' => out.push_str("\\\\"),
            '"' => out.push_str("\\\""),
            '\t' => out.push_str("\\t"),
            '\r' => out.push_str("\\r"),
            '\n' => out.push_str("\\n"),
            other => out.push(other),
        }
    }
    out.push('"');
    out
}

struct HttpRequestSpec<'a> {
    method: &'a str,
    url: &'a ParsedUrl,
    accept: &'a str,
    headers: &'a BTreeMap<String, String>,
    session_id: Option<&'a str>,
    protocol_version: Option<&'a str>,
    body: Option<&'a str>,
}

fn format_http1_request(req: &HttpRequestSpec<'_>) -> Vec<u8> {
    let mut buf = String::with_capacity(512 + req.body.map_or(0, str::len));
    let _ = write!(
        buf,
        "{} {} HTTP/1.1\r\nHost: {}\r\nConnection: close\r\nAccept: {}\r\n",
        req.method,
        req.url.request_target(),
        req.url.host_header(),
        req.accept,
    );
    if let Some(body) = req.body {
        let _ = write!(
            buf,
            "Content-Type: application/json\r\nContent-Length: {}\r\n",
            body.len()
        );
    }
    if let Some(session_id) = req.session_id {
        let _ = write!(buf, "Mcp-Session-Id: {session_id}\r\n");
    }
    if let Some(protocol_version) = req.protocol_version {
        let _ = write!(buf, "MCP-Protocol-Version: {protocol_version}\r\n");
    }
    for (name, value) in req.headers {
        if !is_managed_header(name) {
            let _ = write!(buf, "{name}: {value}\r\n");
        }
    }
    buf.push_str("\r\n");
    if let Some(body) = req.body {
        buf.push_str(body);
    }
    buf.into_bytes()
}

fn format_curl_config(req: &HttpRequestSpec<'_>) -> Vec<u8> {
    let mut cfg = String::with_capacity(512 + req.body.map_or(0, str::len));
    let _ = writeln!(cfg, "request = {}", escape_curl_config_value(req.method));
    let _ = writeln!(
        cfg,
        "url = {}",
        escape_curl_config_value(&req.url.to_url_string())
    );
    let _ = writeln!(cfg, "header = {}", escape_curl_config_value("Expect:"));
    let _ = writeln!(
        cfg,
        "header = {}",
        escape_curl_config_value(&format!("Accept: {}", req.accept))
    );
    if req.body.is_some() {
        let _ = writeln!(
            cfg,
            "header = {}",
            escape_curl_config_value("Content-Type: application/json")
        );
    }
    if let Some(session_id) = req.session_id {
        let _ = writeln!(
            cfg,
            "header = {}",
            escape_curl_config_value(&format!("Mcp-Session-Id: {session_id}"))
        );
    }
    if let Some(protocol_version) = req.protocol_version {
        let _ = writeln!(
            cfg,
            "header = {}",
            escape_curl_config_value(&format!("MCP-Protocol-Version: {protocol_version}"))
        );
    }
    for (name, value) in req.headers {
        if !is_managed_header(name) {
            let line = if value.is_empty() {
                format!("{name};")
            } else {
                format!("{name}: {value}")
            };
            let _ = writeln!(cfg, "header = {}", escape_curl_config_value(&line));
        }
    }
    if let Some(body) = req.body {
        let _ = writeln!(cfg, "data-raw = {}", escape_curl_config_value(body));
    }
    cfg.into_bytes()
}

// ============================================================================
// Low-Level HTTP Connector & Transport Streams
// ============================================================================

#[derive(Clone)]
enum HttpConnector {
    Ssh(Arc<ForwardTransport>),
    #[cfg(test)]
    LocalTcp,
}

enum RawReadHalf {
    Child(ChildStdout),
    #[cfg(test)]
    Tcp(tokio::net::tcp::OwnedReadHalf),
}

impl AsyncRead for RawReadHalf {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<std::io::Result<()>> {
        match self.get_mut() {
            Self::Child(stdout) => Pin::new(stdout).poll_read(cx, buf),
            #[cfg(test)]
            Self::Tcp(read_half) => Pin::new(read_half).poll_read(cx, buf),
        }
    }
}

enum KeepAliveWrite {
    None,
    ChildStdin {
        _stdin: ChildStdin,
    },
    #[cfg(test)]
    TcpWrite {
        _writer: tokio::net::tcp::OwnedWriteHalf,
    },
}

struct ProcessGuard {
    _write_keepalive: KeepAliveWrite,
    child: Option<Child>,
    stderr_tail: Arc<Mutex<StderrTail>>,
    stderr_task: Option<JoinHandle<()>>,
    is_curl: bool,
    secrets: Arc<Vec<String>>,
}

impl Drop for ProcessGuard {
    fn drop(&mut self) {
        if let Some(task) = self.stderr_task.take() {
            task.abort();
        }
    }
}

impl ProcessGuard {
    async fn diagnose_failure(&mut self, base: &str, code: ErrorCode) -> BridgeError {
        let exit_code = if let Some(child) = self.child.as_mut() {
            timeout(CHILD_EXIT_GRACE, child.wait())
                .await
                .ok()
                .and_then(Result::ok)
                .and_then(|status| status.code())
        } else {
            None
        };
        if let Some(task) = self.stderr_task.as_mut() {
            let _ = timeout(STDERR_GRACE, task).await;
        }
        let tail = self
            .stderr_tail
            .lock()
            .expect("MCP HTTP stderr poisoned")
            .sanitized(&self.secrets);
        if self.is_curl && is_curl_missing(exit_code, &tail) {
            return BridgeError::new(
                ErrorCode::RemoteCapabilityMissing,
                "remote HTTPS MCP requires curl on the remote host",
                false,
            );
        }
        let message = if tail.is_empty() {
            redact_text(base, &self.secrets)
        } else {
            format!("{} (stderr: {tail})", redact_text(base, &self.secrets))
        };
        BridgeError::new(code, message, false)
    }

    fn format_io_error(&self, base: &str, err: &std::io::Error) -> String {
        let tail = self
            .stderr_tail
            .lock()
            .expect("MCP HTTP stderr poisoned")
            .sanitized(&self.secrets);
        let detail = redact_text(&err.to_string(), &self.secrets);
        if tail.is_empty() {
            format!("{base}: {detail}")
        } else {
            format!("{base}: {detail} (stderr: {tail})")
        }
    }
}

fn is_curl_missing(exit_code: Option<i32>, stderr: &str) -> bool {
    if exit_code == Some(127) {
        return true;
    }
    let lower = stderr.to_ascii_lowercase();
    lower.contains("curl: not found")
        || lower.contains("curl: command not found")
        || lower.contains("exec: curl: not found")
}

struct RawHttpStream {
    reader: BufReader<RawReadHalf>,
    guard: ProcessGuard,
}

impl HttpConnector {
    async fn send(
        &self,
        req: &HttpRequestSpec<'_>,
        secrets: Arc<Vec<String>>,
    ) -> BridgeResult<HttpResponse> {
        let stream = match self {
            Self::Ssh(transport) => match req.url.scheme {
                Scheme::Http => {
                    let mut child = transport.spawn_tcp(&req.url.host, req.url.port)?;
                    let Some(((mut stdin, stdout), stderr)) = child
                        .stdin
                        .take()
                        .zip(child.stdout.take())
                        .zip(child.stderr.take())
                    else {
                        return Err(BridgeError::new(
                            ErrorCode::Io,
                            "remote MCP HTTP tunnel requires piped stdio",
                            false,
                        ));
                    };
                    let stderr_tail = Arc::new(Mutex::new(StderrTail::default()));
                    let stderr_task = tokio::spawn(drain_stderr(stderr, Arc::clone(&stderr_tail)));
                    let payload = format_http1_request(req);
                    let write_result = write_all_and_flush(&mut stdin, &payload).await;
                    let mut guard = ProcessGuard {
                        _write_keepalive: KeepAliveWrite::ChildStdin { _stdin: stdin },
                        child: Some(child),
                        stderr_tail,
                        stderr_task: Some(stderr_task),
                        is_curl: false,
                        secrets,
                    };
                    if write_result.is_err() {
                        return Err(guard
                            .diagnose_failure(
                                "could not write remote MCP HTTP request",
                                ErrorCode::Io,
                            )
                            .await);
                    }
                    RawHttpStream {
                        reader: BufReader::new(RawReadHalf::Child(stdout)),
                        guard,
                    }
                }
                Scheme::Https => {
                    let mut child = transport.spawn_command(CURL_COMMAND)?;
                    let Some(((mut stdin, stdout), stderr)) = child
                        .stdin
                        .take()
                        .zip(child.stdout.take())
                        .zip(child.stderr.take())
                    else {
                        return Err(BridgeError::new(
                            ErrorCode::Io,
                            "remote MCP HTTPS transport requires piped stdio",
                            false,
                        ));
                    };
                    let stderr_tail = Arc::new(Mutex::new(StderrTail::default()));
                    let stderr_task = tokio::spawn(drain_stderr(stderr, Arc::clone(&stderr_tail)));
                    let config_bytes = format_curl_config(req);
                    let write_result = async {
                        stdin.write_all(&config_bytes).await?;
                        stdin.flush().await?;
                        stdin.shutdown().await
                    }
                    .await;
                    drop(stdin);
                    let mut guard = ProcessGuard {
                        _write_keepalive: KeepAliveWrite::None,
                        child: Some(child),
                        stderr_tail,
                        stderr_task: Some(stderr_task),
                        is_curl: true,
                        secrets,
                    };
                    if write_result.is_err() {
                        return Err(guard
                            .diagnose_failure(
                                "could not write remote MCP HTTPS curl config",
                                ErrorCode::Io,
                            )
                            .await);
                    }
                    RawHttpStream {
                        reader: BufReader::new(RawReadHalf::Child(stdout)),
                        guard,
                    }
                }
            },
            #[cfg(test)]
            Self::LocalTcp => {
                let socket = tokio::net::TcpStream::connect((req.url.host.as_str(), req.url.port))
                    .await
                    .map_err(|err| {
                        BridgeError::new(
                            ErrorCode::Io,
                            redact_text(
                                &format!("could not connect to HTTP MCP server: {err}"),
                                &secrets,
                            ),
                            false,
                        )
                    })?;
                let (read_half, mut write_half) = socket.into_split();
                let payload = format_http1_request(req);
                if let Err(err) = write_all_and_flush(&mut write_half, &payload).await {
                    return Err(BridgeError::new(
                        ErrorCode::Io,
                        redact_text(
                            &format!("could not write HTTP MCP request: {err}"),
                            &secrets,
                        ),
                        false,
                    ));
                }
                RawHttpStream {
                    reader: BufReader::new(RawReadHalf::Tcp(read_half)),
                    guard: ProcessGuard {
                        _write_keepalive: KeepAliveWrite::TcpWrite {
                            _writer: write_half,
                        },
                        child: None,
                        stderr_tail: Arc::new(Mutex::new(StderrTail::default())),
                        stderr_task: None,
                        is_curl: false,
                        secrets,
                    },
                }
            }
        };

        parse_http_response(stream).await
    }
}

async fn write_all_and_flush<W: AsyncWrite + Unpin>(
    writer: &mut W,
    bytes: &[u8],
) -> std::io::Result<()> {
    writer.write_all(bytes).await?;
    writer.flush().await
}

// ============================================================================
// Shared HTTP Response Parser & Streaming Chunked Decoder
// ============================================================================

struct HttpResponse {
    status: u16,
    headers: Vec<(String, String)>,
    body: HttpBody,
}

impl HttpResponse {
    fn header(&self, name: &str) -> Option<&str> {
        self.headers
            .iter()
            .find(|(key, _)| key.eq_ignore_ascii_case(name))
            .map(|(_, value)| value.as_str())
    }

    fn content_type_essence(&self) -> Option<String> {
        self.header("content-type").map(|value| {
            value
                .split(';')
                .next()
                .unwrap_or("")
                .trim()
                .to_ascii_lowercase()
        })
    }
}

enum BodyKind<R> {
    Empty,
    Bounded(Take<R>),
    Chunked(ChunkedReader<R>),
    UntilEof(R),
}

impl<R: AsyncBufRead + Unpin> AsyncRead for BodyKind<R> {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<std::io::Result<()>> {
        match self.get_mut() {
            Self::Empty => Poll::Ready(Ok(())),
            Self::Bounded(take) => {
                let before = buf.filled().len();
                match Pin::new(&mut *take).poll_read(cx, buf) {
                    Poll::Pending => Poll::Pending,
                    Poll::Ready(Err(err)) => Poll::Ready(Err(err)),
                    Poll::Ready(Ok(())) => {
                        let read = buf.filled().len() - before;
                        if read == 0 && buf.remaining() > 0 && take.limit() > 0 {
                            Poll::Ready(Err(std::io::Error::new(
                                std::io::ErrorKind::UnexpectedEof,
                                "remote MCP HTTP body ended before Content-Length",
                            )))
                        } else {
                            Poll::Ready(Ok(()))
                        }
                    }
                }
            }
            Self::Chunked(chunked) => Pin::new(chunked).poll_read(cx, buf),
            Self::UntilEof(reader) => Pin::new(reader).poll_read(cx, buf),
        }
    }
}

struct HttpBody {
    kind: BodyKind<BufReader<RawReadHalf>>,
    guard: ProcessGuard,
}

impl AsyncRead for HttpBody {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.get_mut().kind).poll_read(cx, buf)
    }
}

impl HttpBody {
    async fn read_all_bounded(mut self, max_bytes: usize) -> BridgeResult<Vec<u8>> {
        let mut out = Vec::new();
        let mut chunk = [0_u8; 8192];
        loop {
            match self.read(&mut chunk).await {
                Ok(0) => return Ok(out),
                Ok(size) => {
                    if out.len().saturating_add(size) > max_bytes {
                        return Err(BridgeError::new(
                            ErrorCode::OutputLimit,
                            "remote MCP HTTP response exceeds the size limit",
                            false,
                        ));
                    }
                    out.extend_from_slice(&chunk[..size]);
                }
                Err(err) => {
                    let message = self
                        .guard
                        .format_io_error("could not read remote MCP HTTP body", &err);
                    return Err(BridgeError::new(ErrorCode::Io, message, false));
                }
            }
        }
    }
}

#[derive(Debug)]
enum HeaderBlockError {
    EmptyEof,
    Io,
    Protocol(&'static str),
}

enum ReadLineError {
    Io,
    TooLong,
}

async fn parse_http_response(stream: RawHttpStream) -> BridgeResult<HttpResponse> {
    let RawHttpStream {
        mut reader,
        mut guard,
    } = stream;
    let (status, headers) = match read_final_header_block(&mut reader).await {
        Ok(head) => head,
        Err(HeaderBlockError::EmptyEof) => {
            return Err(guard
                .diagnose_failure(
                    "remote MCP HTTP connection closed before response",
                    ErrorCode::RemoteExit,
                )
                .await);
        }
        Err(HeaderBlockError::Io) => {
            return Err(guard
                .diagnose_failure("could not read remote MCP HTTP response", ErrorCode::Io)
                .await);
        }
        Err(HeaderBlockError::Protocol(msg)) => {
            return Err(protocol_error(msg));
        }
    };

    let kind = build_body_kind(status, &headers, guard.is_curl, reader)?;
    Ok(HttpResponse {
        status,
        headers,
        body: HttpBody { kind, guard },
    })
}

async fn read_final_header_block<R: AsyncBufRead + Unpin>(
    reader: &mut R,
) -> Result<(u16, Vec<(String, String)>), HeaderBlockError> {
    for _ in 0..MAX_INTERIM_RESPONSES {
        let (status, reason, headers) = read_single_header_block(reader).await?;
        if (100..200).contains(&status) {
            continue;
        }
        if status == 200 && reason.eq_ignore_ascii_case("Connection established") {
            continue;
        }
        return Ok((status, headers));
    }
    Err(HeaderBlockError::Protocol(
        "remote MCP server sent too many interim HTTP responses",
    ))
}

async fn read_single_header_block<R: AsyncBufRead + Unpin>(
    reader: &mut R,
) -> Result<(u16, String, Vec<(String, String)>), HeaderBlockError> {
    let mut remaining_budget = MAX_HEADER_BLOCK_BYTES;
    let first_line = match read_line_bounded(reader, remaining_budget).await {
        Ok(Some(line)) => line,
        Ok(None) => return Err(HeaderBlockError::EmptyEof),
        Err(ReadLineError::Io) => return Err(HeaderBlockError::Io),
        Err(ReadLineError::TooLong) => {
            return Err(HeaderBlockError::Protocol(
                "remote MCP HTTP status line exceeds header limit",
            ));
        }
    };
    remaining_budget = remaining_budget.saturating_sub(first_line.len());
    let status_text = std::str::from_utf8(strip_crlf(&first_line)).map_err(|_| {
        HeaderBlockError::Protocol("remote MCP HTTP status line is not valid UTF-8")
    })?;
    let Some((status, reason)) = parse_status_line(status_text) else {
        return Err(HeaderBlockError::Protocol(
            "remote MCP HTTP status line is invalid",
        ));
    };
    let reason = reason.to_owned();

    let mut headers = Vec::new();
    loop {
        let line = match read_line_bounded(reader, remaining_budget).await {
            Ok(Some(line)) => line,
            Ok(None) => {
                return Err(HeaderBlockError::Protocol(
                    "remote MCP HTTP response ended before headers completed",
                ));
            }
            Err(ReadLineError::Io) => return Err(HeaderBlockError::Io),
            Err(ReadLineError::TooLong) => {
                return Err(HeaderBlockError::Protocol(
                    "remote MCP HTTP header block exceeds size limit",
                ));
            }
        };
        remaining_budget = remaining_budget.saturating_sub(line.len());
        let trimmed = strip_crlf(&line);
        if trimmed.is_empty() {
            return Ok((status, reason, headers));
        }
        if headers.len() >= MAX_HEADERS {
            return Err(HeaderBlockError::Protocol(
                "remote MCP HTTP response exceeds header count limit",
            ));
        }
        let line_str = std::str::from_utf8(trimmed)
            .map_err(|_| HeaderBlockError::Protocol("remote MCP HTTP header is not valid UTF-8"))?;
        let Some((name, value)) = line_str.split_once(':') else {
            return Err(HeaderBlockError::Protocol(
                "remote MCP HTTP header line is malformed",
            ));
        };
        if !is_valid_header_name(name) {
            return Err(HeaderBlockError::Protocol(
                "remote MCP HTTP header name is invalid",
            ));
        }
        headers.push((name.to_ascii_lowercase(), value.trim().to_owned()));
    }
}

fn parse_status_line(line: &str) -> Option<(u16, &str)> {
    let (version, rest) = line.split_once(' ')?;
    if !matches!(
        version,
        "HTTP/1.0" | "HTTP/1.1" | "HTTP/2" | "HTTP/2.0" | "HTTP/3"
    ) {
        return None;
    }
    let rest = rest.trim_start_matches(' ');
    let (code_str, reason) = match rest.split_once(' ') {
        Some((code, reason)) => (code, reason.trim()),
        None => (rest, ""),
    };
    if code_str.len() != 3 || !code_str.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    let code: u16 = code_str.parse().ok()?;
    if !(100..=599).contains(&code) {
        return None;
    }
    Some((code, reason))
}

fn strip_crlf(line: &[u8]) -> &[u8] {
    let line = line.strip_suffix(b"\n").unwrap_or(line);
    line.strip_suffix(b"\r").unwrap_or(line)
}

async fn read_line_bounded<R: AsyncBufRead + Unpin>(
    reader: &mut R,
    max_bytes: usize,
) -> Result<Option<Vec<u8>>, ReadLineError> {
    let mut line = Vec::new();
    loop {
        let avail = reader.fill_buf().await.map_err(|_| ReadLineError::Io)?;
        if avail.is_empty() {
            return if line.is_empty() {
                Ok(None)
            } else {
                Ok(Some(line))
            };
        }
        if let Some(pos) = memchr::memchr(b'\n', avail) {
            let take = pos + 1;
            if line.len() + take > max_bytes {
                return Err(ReadLineError::TooLong);
            }
            line.extend_from_slice(&avail[..take]);
            reader.consume(take);
            return Ok(Some(line));
        }
        let len = avail.len();
        if line.len() + len > max_bytes {
            return Err(ReadLineError::TooLong);
        }
        line.extend_from_slice(avail);
        reader.consume(len);
    }
}

fn build_body_kind<R: AsyncBufRead + Unpin>(
    status: u16,
    headers: &[(String, String)],
    is_curl: bool,
    reader: R,
) -> BridgeResult<BodyKind<R>> {
    if status == 204 || status == 304 {
        return Ok(BodyKind::Empty);
    }
    if is_curl {
        // `curl -i` prints Transfer-Encoding headers verbatim while already
        // de-chunking and framing the body on stdout.
        return Ok(BodyKind::UntilEof(reader));
    }

    let mut transfer_codings = Vec::new();
    for (name, value) in headers {
        if name == "transfer-encoding" {
            for token in value.split(',') {
                let token = token.trim().to_ascii_lowercase();
                if !token.is_empty() {
                    transfer_codings.push(token);
                }
            }
        }
    }
    if !transfer_codings.is_empty() {
        if transfer_codings.len() == 1 && transfer_codings[0] == "chunked" {
            return Ok(BodyKind::Chunked(ChunkedReader::new(reader)));
        }
        return Err(protocol_error(
            "remote MCP HTTP server used an unsupported Transfer-Encoding",
        ));
    }

    let mut content_length: Option<u64> = None;
    for (name, value) in headers {
        if name == "content-length" {
            for part in value.split(',') {
                let part = part.trim();
                if part.is_empty() || !part.bytes().all(|b| b.is_ascii_digit()) {
                    return Err(protocol_error(
                        "remote MCP HTTP Content-Length header is invalid",
                    ));
                }
                let parsed: u64 = part.parse().map_err(|_| {
                    protocol_error("remote MCP HTTP Content-Length header is out of range")
                })?;
                if let Some(prev) = content_length
                    && prev != parsed
                {
                    return Err(protocol_error(
                        "remote MCP HTTP response has conflicting Content-Length headers",
                    ));
                }
                content_length = Some(parsed);
            }
        }
    }
    if let Some(len) = content_length {
        if len > MAX_BODY_BYTES as u64 {
            return Err(BridgeError::new(
                ErrorCode::OutputLimit,
                "remote MCP HTTP response exceeds the size limit",
                false,
            ));
        }
        return Ok(BodyKind::Bounded(reader.take(len)));
    }
    Ok(BodyKind::UntilEof(reader))
}

struct ChunkedReader<R> {
    inner: R,
    state: ChunkState,
}

enum ChunkState {
    ReadSizeLine {
        buf: Vec<u8>,
    },
    ReadData {
        remaining: u64,
    },
    ReadDataCrLf {
        expect_lf: bool,
    },
    ReadTrailers {
        cur_line: Vec<u8>,
        total_bytes: usize,
    },
    Done,
}

impl<R> ChunkedReader<R> {
    fn new(inner: R) -> Self {
        Self {
            inner,
            state: ChunkState::ReadSizeLine { buf: Vec::new() },
        }
    }
}

impl<R: AsyncBufRead + Unpin> AsyncRead for ChunkedReader<R> {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<std::io::Result<()>> {
        if buf.remaining() == 0 {
            return Poll::Ready(Ok(()));
        }
        let this = self.get_mut();
        loop {
            match &mut this.state {
                ChunkState::Done => return Poll::Ready(Ok(())),
                ChunkState::ReadSizeLine { buf: line_buf } => {
                    let avail = match Pin::new(&mut this.inner).poll_fill_buf(cx) {
                        Poll::Pending => return Poll::Pending,
                        Poll::Ready(Err(err)) => return Poll::Ready(Err(err)),
                        Poll::Ready(Ok(avail)) => avail,
                    };
                    if avail.is_empty() {
                        return Poll::Ready(Err(std::io::Error::new(
                            std::io::ErrorKind::UnexpectedEof,
                            "unexpected EOF reading HTTP chunk size",
                        )));
                    }
                    let (consumed, finished) = if let Some(pos) = memchr::memchr(b'\n', avail) {
                        let take = pos + 1;
                        if line_buf.len() + pos > MAX_CHUNK_LINE_BYTES {
                            return Poll::Ready(Err(std::io::Error::new(
                                std::io::ErrorKind::InvalidData,
                                "HTTP chunk size line exceeds limit",
                            )));
                        }
                        line_buf.extend_from_slice(&avail[..pos]);
                        (take, true)
                    } else {
                        let len = avail.len();
                        if line_buf.len() + len > MAX_CHUNK_LINE_BYTES {
                            return Poll::Ready(Err(std::io::Error::new(
                                std::io::ErrorKind::InvalidData,
                                "HTTP chunk size line exceeds limit",
                            )));
                        }
                        line_buf.extend_from_slice(avail);
                        (len, false)
                    };
                    Pin::new(&mut this.inner).consume(consumed);
                    if finished {
                        let raw = line_buf.strip_suffix(b"\r").unwrap_or(line_buf.as_slice());
                        let Ok(size) = parse_chunk_size(raw) else {
                            return Poll::Ready(Err(std::io::Error::new(
                                std::io::ErrorKind::InvalidData,
                                "invalid HTTP chunk size",
                            )));
                        };
                        if size == 0 {
                            this.state = ChunkState::ReadTrailers {
                                cur_line: Vec::new(),
                                total_bytes: 0,
                            };
                        } else {
                            this.state = ChunkState::ReadData { remaining: size };
                        }
                    }
                }
                ChunkState::ReadData { remaining } => {
                    let avail = match Pin::new(&mut this.inner).poll_fill_buf(cx) {
                        Poll::Pending => return Poll::Pending,
                        Poll::Ready(Err(err)) => return Poll::Ready(Err(err)),
                        Poll::Ready(Ok(avail)) => avail,
                    };
                    if avail.is_empty() {
                        return Poll::Ready(Err(std::io::Error::new(
                            std::io::ErrorKind::UnexpectedEof,
                            "unexpected EOF reading HTTP chunk data",
                        )));
                    }
                    let to_copy = (avail.len() as u64)
                        .min(*remaining)
                        .min(buf.remaining() as u64) as usize;
                    buf.put_slice(&avail[..to_copy]);
                    Pin::new(&mut this.inner).consume(to_copy);
                    *remaining -= to_copy as u64;
                    if *remaining == 0 {
                        this.state = ChunkState::ReadDataCrLf { expect_lf: false };
                    }
                    return Poll::Ready(Ok(()));
                }
                ChunkState::ReadDataCrLf { expect_lf } => {
                    let avail = match Pin::new(&mut this.inner).poll_fill_buf(cx) {
                        Poll::Pending => return Poll::Pending,
                        Poll::Ready(Err(err)) => return Poll::Ready(Err(err)),
                        Poll::Ready(Ok(avail)) => avail,
                    };
                    if avail.is_empty() {
                        return Poll::Ready(Err(std::io::Error::new(
                            std::io::ErrorKind::UnexpectedEof,
                            "unexpected EOF reading HTTP chunk terminator",
                        )));
                    }
                    let (consumed, next_state) = if *expect_lf {
                        if avail[0] == b'\n' {
                            (1, Some(ChunkState::ReadSizeLine { buf: Vec::new() }))
                        } else {
                            return Poll::Ready(Err(std::io::Error::new(
                                std::io::ErrorKind::InvalidData,
                                "invalid HTTP chunk terminator",
                            )));
                        }
                    } else if avail[0] == b'\r' {
                        if avail.len() >= 2 {
                            if avail[1] == b'\n' {
                                (2, Some(ChunkState::ReadSizeLine { buf: Vec::new() }))
                            } else {
                                return Poll::Ready(Err(std::io::Error::new(
                                    std::io::ErrorKind::InvalidData,
                                    "invalid HTTP chunk terminator",
                                )));
                            }
                        } else {
                            *expect_lf = true;
                            (1, None)
                        }
                    } else if avail[0] == b'\n' {
                        (1, Some(ChunkState::ReadSizeLine { buf: Vec::new() }))
                    } else {
                        return Poll::Ready(Err(std::io::Error::new(
                            std::io::ErrorKind::InvalidData,
                            "invalid HTTP chunk terminator",
                        )));
                    };
                    Pin::new(&mut this.inner).consume(consumed);
                    if let Some(next_state) = next_state {
                        this.state = next_state;
                    }
                }
                ChunkState::ReadTrailers {
                    cur_line,
                    total_bytes,
                } => {
                    let avail = match Pin::new(&mut this.inner).poll_fill_buf(cx) {
                        Poll::Pending => return Poll::Pending,
                        Poll::Ready(Err(err)) => return Poll::Ready(Err(err)),
                        Poll::Ready(Ok(avail)) => avail,
                    };
                    if avail.is_empty() {
                        if cur_line.is_empty() {
                            this.state = ChunkState::Done;
                            return Poll::Ready(Ok(()));
                        }
                        return Poll::Ready(Err(std::io::Error::new(
                            std::io::ErrorKind::UnexpectedEof,
                            "unexpected EOF reading HTTP chunk trailers",
                        )));
                    }
                    let (consumed, finished_line) = if let Some(pos) = memchr::memchr(b'\n', avail)
                    {
                        let take = pos + 1;
                        *total_bytes = total_bytes.saturating_add(take);
                        if *total_bytes > MAX_HEADER_BLOCK_BYTES {
                            return Poll::Ready(Err(std::io::Error::new(
                                std::io::ErrorKind::InvalidData,
                                "HTTP chunk trailers exceed size limit",
                            )));
                        }
                        cur_line.extend_from_slice(&avail[..pos]);
                        (take, true)
                    } else {
                        let len = avail.len();
                        *total_bytes = total_bytes.saturating_add(len);
                        if *total_bytes > MAX_HEADER_BLOCK_BYTES {
                            return Poll::Ready(Err(std::io::Error::new(
                                std::io::ErrorKind::InvalidData,
                                "HTTP chunk trailers exceed size limit",
                            )));
                        }
                        cur_line.extend_from_slice(avail);
                        (len, false)
                    };
                    Pin::new(&mut this.inner).consume(consumed);
                    if finished_line {
                        let trimmed = cur_line.strip_suffix(b"\r").unwrap_or(cur_line.as_slice());
                        if trimmed.is_empty() {
                            this.state = ChunkState::Done;
                            return Poll::Ready(Ok(()));
                        }
                        cur_line.clear();
                    }
                }
            }
        }
    }
}

fn parse_chunk_size(raw: &[u8]) -> Result<u64, ()> {
    let text = std::str::from_utf8(raw).map_err(|_| ())?;
    let size_part = text.split(';').next().unwrap_or("").trim();
    if size_part.is_empty() || !size_part.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err(());
    }
    u64::from_str_radix(size_part, 16).map_err(|_| ())
}

// ============================================================================
// Spec-Compliant SSE Reader
// ============================================================================

#[derive(Debug, Clone, PartialEq, Eq)]
struct SseEvent {
    event: String,
    data: String,
    #[cfg_attr(not(test), allow(dead_code))]
    id: Option<String>,
}

struct SseReader<R> {
    reader: R,
    max_event_bytes: usize,
    bom_checked: bool,
    skip_leading_lf: bool,
    eof: bool,
    last_event_id: Option<String>,
}

impl<R: AsyncBufRead + Unpin> SseReader<R> {
    fn new(reader: R, max_event_bytes: usize) -> Self {
        Self {
            reader,
            max_event_bytes,
            bom_checked: false,
            skip_leading_lf: false,
            eof: false,
            last_event_id: None,
        }
    }

    async fn next_event(&mut self) -> BridgeResult<Option<SseEvent>> {
        if self.eof {
            return Ok(None);
        }
        let mut event_type = String::new();
        let mut data = String::new();
        let mut has_data = false;

        loop {
            let line = self.read_sse_line().await?;
            let Some(mut line) = line else {
                self.eof = true;
                if has_data {
                    return Ok(Some(SseEvent {
                        event: if event_type.is_empty() {
                            "message".to_owned()
                        } else {
                            event_type
                        },
                        data,
                        id: self.last_event_id.clone(),
                    }));
                }
                return Ok(None);
            };

            if !self.bom_checked {
                self.bom_checked = true;
                if let Some(stripped) = line.strip_prefix("\u{feff}") {
                    line = stripped.to_owned();
                }
            }

            if line.is_empty() {
                if has_data {
                    return Ok(Some(SseEvent {
                        event: if event_type.is_empty() {
                            "message".to_owned()
                        } else {
                            event_type
                        },
                        data,
                        id: self.last_event_id.clone(),
                    }));
                }
                event_type.clear();
                continue;
            }

            if line.starts_with(':') {
                continue;
            }

            let (field, value) = match line.split_once(':') {
                Some((field, value)) => (field, value.strip_prefix(' ').unwrap_or(value)),
                None => (line.as_str(), ""),
            };

            match field {
                "data" => {
                    let added = value.len() + usize::from(has_data);
                    if data
                        .len()
                        .saturating_add(added)
                        .saturating_add(event_type.len())
                        > self.max_event_bytes
                    {
                        return Err(BridgeError::new(
                            ErrorCode::OutputLimit,
                            "remote MCP SSE event exceeds the size limit",
                            false,
                        ));
                    }
                    if has_data {
                        data.push('\n');
                    }
                    data.push_str(value);
                    has_data = true;
                }
                "event" => {
                    if data.len().saturating_add(value.len()) > self.max_event_bytes {
                        return Err(BridgeError::new(
                            ErrorCode::OutputLimit,
                            "remote MCP SSE event exceeds the size limit",
                            false,
                        ));
                    }
                    event_type.clear();
                    event_type.push_str(value);
                }
                "id" => {
                    if !value.contains('\0') && value.len() <= self.max_event_bytes {
                        self.last_event_id = Some(value.to_owned());
                    }
                }
                _ => {}
            }
        }
    }

    async fn read_sse_line(&mut self) -> BridgeResult<Option<String>> {
        // Allow up to max_event_bytes plus field prefix overhead (e.g. "data: ")
        // and BOM on a single line.
        let line_limit = self.max_event_bytes.saturating_add(128);
        let mut line = Vec::new();
        loop {
            let avail = self.reader.fill_buf().await.map_err(|err| {
                BridgeError::new(
                    ErrorCode::Io,
                    format!("could not read remote MCP SSE stream: {err}"),
                    false,
                )
            })?;
            if avail.is_empty() {
                if line.is_empty() {
                    return Ok(None);
                }
                return Ok(Some(String::from_utf8_lossy(&line).into_owned()));
            }
            if self.skip_leading_lf {
                self.skip_leading_lf = false;
                if avail[0] == b'\n' {
                    self.reader.consume(1);
                    continue;
                }
            }
            if let Some(pos) = memchr::memchr2(b'\r', b'\n', avail) {
                let delim = avail[pos];
                if line.len().saturating_add(pos) > line_limit {
                    return Err(BridgeError::new(
                        ErrorCode::OutputLimit,
                        "remote MCP SSE event exceeds the size limit",
                        false,
                    ));
                }
                line.extend_from_slice(&avail[..pos]);
                self.reader.consume(pos + 1);
                if delim == b'\r' {
                    self.skip_leading_lf = true;
                }
                return Ok(Some(String::from_utf8_lossy(&line).into_owned()));
            }
            let len = avail.len();
            if line.len().saturating_add(len) > line_limit {
                return Err(BridgeError::new(
                    ErrorCode::OutputLimit,
                    "remote MCP SSE event exceeds the size limit",
                    false,
                ));
            }
            line.extend_from_slice(avail);
            self.reader.consume(len);
        }
    }
}

// ============================================================================
// Unit & Local TCP Integration Tests
// ============================================================================

#[cfg(test)]
mod tests {
    use std::net::Ipv4Addr;
    use std::sync::atomic::AtomicUsize;

    use tokio::io::duplex;
    use tokio::net::{TcpListener, TcpStream};
    use tokio::sync::mpsc;

    use super::*;

    #[derive(Debug)]
    struct CapturedHttpRequest {
        method: String,
        target: String,
        headers: BTreeMap<String, String>,
        body: Vec<u8>,
    }

    async fn read_mock_http_request(
        reader: &mut BufReader<tokio::net::tcp::OwnedReadHalf>,
    ) -> CapturedHttpRequest {
        let mut request_line = String::new();
        reader
            .read_line(&mut request_line)
            .await
            .expect("read request line");
        let mut parts = request_line.trim_end_matches(['\r', '\n']).split(' ');
        let method = parts.next().unwrap_or("").to_owned();
        let target = parts.next().unwrap_or("").to_owned();

        let mut headers = BTreeMap::new();
        loop {
            let mut line = String::new();
            reader
                .read_line(&mut line)
                .await
                .expect("read request header");
            let trimmed = line.trim_end_matches(['\r', '\n']);
            if trimmed.is_empty() {
                break;
            }
            if let Some((name, value)) = trimmed.split_once(':') {
                headers.insert(name.to_ascii_lowercase(), value.trim().to_owned());
            }
        }

        let content_length = headers
            .get("content-length")
            .and_then(|v| v.parse::<usize>().ok())
            .unwrap_or(0);
        let mut body = vec![0_u8; content_length];
        if content_length > 0 {
            reader.read_exact(&mut body).await.expect("read body");
        }
        CapturedHttpRequest {
            method,
            target,
            headers,
            body,
        }
    }

    async fn spawn_mock_server<F, Fut>(handler: F) -> (u16, JoinHandle<()>)
    where
        F: Fn(TcpStream) -> Fut + Send + Sync + 'static,
        Fut: std::future::Future<Output = ()> + Send + 'static,
    {
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0))
            .await
            .expect("bind local test server");
        let port = listener.local_addr().expect("local addr").port();
        let handler = Arc::new(handler);
        let task = tokio::spawn(async move {
            loop {
                let Ok((stream, _)) = listener.accept().await else {
                    break;
                };
                let handler = Arc::clone(&handler);
                tokio::spawn(async move {
                    handler(stream).await;
                });
            }
        });
        (port, task)
    }

    fn write_chunk(out: &mut Vec<u8>, data: &str) {
        out.extend_from_slice(format!("{:x}\r\n{data}\r\n", data.len()).as_bytes());
    }

    #[test]
    fn url_parser_handles_valid_and_invalid_inputs() {
        let http = ParsedUrl::parse("http://127.0.0.1:8080/mcp?a=1#frag").unwrap();
        assert_eq!(http.scheme, Scheme::Http);
        assert_eq!(http.host, "127.0.0.1");
        assert_eq!(http.port, 8080);
        assert_eq!(http.path, "/mcp");
        assert_eq!(http.query.as_deref(), Some("a=1"));
        assert_eq!(http.host_header(), "127.0.0.1:8080");
        assert_eq!(http.request_target(), "/mcp?a=1");
        assert_eq!(http.to_url_string(), "http://127.0.0.1:8080/mcp?a=1");

        let default_http = ParsedUrl::parse("HTTP://Example.COM").unwrap();
        assert_eq!(default_http.port, 80);
        assert_eq!(default_http.host, "example.com");
        assert_eq!(default_http.path, "/");
        assert_eq!(default_http.host_header(), "example.com");

        let https = ParsedUrl::parse("https://api.example.com/v1/mcp").unwrap();
        assert_eq!(https.scheme, Scheme::Https);
        assert_eq!(https.port, 443);
        assert_eq!(https.host_header(), "api.example.com");

        let ipv6 = ParsedUrl::parse("http://[::1]:9090/sse").unwrap();
        assert_eq!(ipv6.host, "::1");
        assert_eq!(ipv6.port, 9090);
        assert_eq!(ipv6.host_header(), "[::1]:9090");
        assert_eq!(ipv6.to_url_string(), "http://[::1]:9090/sse");

        let ipv6_default = ParsedUrl::parse("https://[2001:DB8::1]/mcp").unwrap();
        assert_eq!(ipv6_default.host, "2001:db8::1");
        assert_eq!(ipv6_default.port, 443);
        assert_eq!(ipv6_default.host_header(), "[2001:db8::1]");

        for bad in [
            "",
            "ftp://example.com/mcp",
            "http://user:pass@127.0.0.1:8080/mcp",
            "http://127.0.0.1:0/mcp",
            "http:///mcp",
            "http://[::1/mcp",
            "http://::1:8080/mcp",
            "http://-badhost/mcp",
            "http://127.0.0.1/mcp bad",
            "http://127.0.0.1/mcp\r\nX-Inject: 1",
        ] {
            assert!(
                ParsedUrl::parse(bad).is_err(),
                "expected invalid URL to fail: {bad:?}"
            );
        }
    }

    #[test]
    fn endpoint_resolver_enforces_same_origin_and_rfc3986_rules() {
        let base = ParsedUrl::parse("http://localhost:8080/api/v1/sse?init=1").unwrap();

        assert_eq!(
            base.resolve_endpoint("/messages?s=1")
                .unwrap()
                .to_url_string(),
            "http://localhost:8080/messages?s=1"
        );
        assert_eq!(
            base.resolve_endpoint("messages?s=2")
                .unwrap()
                .to_url_string(),
            "http://localhost:8080/api/v1/messages?s=2"
        );
        assert_eq!(
            base.resolve_endpoint("../messages")
                .unwrap()
                .to_url_string(),
            "http://localhost:8080/api/messages"
        );
        assert_eq!(
            base.resolve_endpoint("?s=3").unwrap().to_url_string(),
            "http://localhost:8080/api/v1/sse?s=3"
        );
        assert_eq!(
            base.resolve_endpoint("HTTP://LOCALHOST:8080/post?id=9#frag")
                .unwrap()
                .to_url_string(),
            "http://localhost:8080/post?id=9"
        );
        assert_eq!(
            base.resolve_endpoint("//localhost:8080/post")
                .unwrap()
                .to_url_string(),
            "http://localhost:8080/post"
        );

        for cross_origin in [
            "http://evil.example:8080/messages",
            "http://localhost:8081/messages",
            "https://localhost:8080/messages",
            "//evil.example:8080/messages",
            "http://user:pass@localhost:8080/messages",
            "javascript:alert(1)",
            "http://localhost:8080/messages with space",
        ] {
            let err = base.resolve_endpoint(cross_origin).unwrap_err();
            assert_eq!(
                err.code,
                ErrorCode::ProtocolError,
                "expected ProtocolError for {cross_origin:?}"
            );
        }
    }

    #[test]
    fn curl_config_escaping_and_secret_redaction() {
        assert_eq!(
            escape_curl_config_value("a\\b\"c\td\re\nf"),
            "\"a\\\\b\\\"c\\td\\re\\nf\""
        );
        let url = ParsedUrl::parse("https://mcp.example.com/rpc").unwrap();
        let headers = BTreeMap::from([
            (
                "Authorization".to_owned(),
                "Bearer tok_secret_9876".to_owned(),
            ),
            ("X-Custom".to_owned(), "v\"1\\2".to_owned()),
        ]);
        let body = r#"{"jsonrpc":"2.0","id":1,"method":"ping","params":{"msg":"hi \"there\"\n"}}"#;
        let req = HttpRequestSpec {
            method: "POST",
            url: &url,
            accept: STREAMABLE_ACCEPT,
            headers: &headers,
            session_id: Some("sid-1"),
            protocol_version: Some(PROTOCOL_VERSION),
            body: Some(body),
        };
        let rendered = String::from_utf8(format_curl_config(&req)).unwrap();
        assert!(rendered.contains("request = \"POST\"\n"));
        assert!(rendered.contains("url = \"https://mcp.example.com/rpc\"\n"));
        assert!(rendered.contains("header = \"Mcp-Session-Id: sid-1\"\n"));
        assert!(rendered.contains("header = \"MCP-Protocol-Version: 2025-11-25\"\n"));
        assert!(rendered.contains("header = \"Authorization: Bearer tok_secret_9876\"\n"));
        assert!(rendered.contains("header = \"X-Custom: v\\\"1\\\\2\"\n"));
        assert!(rendered.contains("data-raw = \"{\\\"jsonrpc\\\":\\\"2.0\\\""));
        assert!(rendered.contains("\\\\\\\"there\\\\\\\"\\\\n"));

        let secrets = collect_secrets(&headers);
        let leaked =
            "curl failed with Authorization: Bearer tok_secret_9876 and raw tok_secret_9876";
        let redacted = redact_text(leaked, &secrets);
        assert!(!redacted.contains("tok_secret_9876"));
        assert!(redacted.contains("[redacted]"));

        assert!(is_curl_missing(Some(127), ""));
        assert!(is_curl_missing(None, "sh: 1: exec: curl: not found"));
        assert!(!is_curl_missing(
            Some(22),
            "curl: (22) The requested URL returned error: 500"
        ));
    }

    #[tokio::test]
    async fn http_response_parser_handles_http2_interim_and_chunked() {
        let raw = concat!(
            "HTTP/1.1 200 Connection established\r\nProxy-Agent: test-proxy\r\n\r\n",
            "HTTP/1.1 100 Continue\r\n\r\n",
            "HTTP/2 200\r\n",
            "Content-Type: application/json; charset=utf-8\r\n",
            "Transfer-Encoding: chunked\r\n",
            "\r\n",
            "{\"ok\":true}"
        );
        let mut reader = BufReader::new(raw.as_bytes());
        let (status, headers) = read_final_header_block(&mut reader).await.unwrap();
        assert_eq!(status, 200);
        // Simulate curl: Transfer-Encoding: chunked header is present, body is already de-chunked.
        let mut curl_body = build_body_kind(status, &headers, true, reader).unwrap();
        let mut buf = Vec::new();
        curl_body.read_to_end(&mut buf).await.unwrap();
        assert_eq!(buf, b"{\"ok\":true}");

        // Now test real chunked streaming over incremental duplex (1 byte at a time!).
        let (mut writer, reader) = duplex(64);
        let chunked_task = tokio::spawn(async move {
            let mut chunked_stream = Vec::new();
            chunked_stream.extend_from_slice(
                b"HTTP/1.1 100 Continue\r\n\r\nHTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n",
            );
            chunked_stream.extend_from_slice(
                b"5;ext=1\r\nhello\r\n6\r\n world\r\n0\r\nX-Trailer: ok\r\n\r\n",
            );
            for byte in chunked_stream {
                writer.write_all(&[byte]).await.unwrap();
            }
        });
        let mut buf_reader = BufReader::new(reader);
        let (status, headers) = read_final_header_block(&mut buf_reader).await.unwrap();
        assert_eq!(status, 200);
        let mut body = build_body_kind(status, &headers, false, buf_reader).unwrap();
        let mut decoded = Vec::new();
        body.read_to_end(&mut decoded).await.unwrap();
        chunked_task.await.unwrap();
        assert_eq!(decoded, b"hello world");
    }

    #[tokio::test]
    async fn sse_reader_handles_bom_crlf_cr_multiline_comments_and_cap() {
        let stream = concat!(
            "\u{feff}: initial comment\r\n",
            "id: 1\r\n",
            "event: custom\r\n",
            "data: line one\r\n",
            "data:  line two\r",
            "data:\tline three\n",
            "\r\n",
            ": ignored between events\n",
            "event: no-data\n\n",
            "data: final-at-eof"
        );
        let mut reader = SseReader::new(BufReader::new(stream.as_bytes()), MAX_BODY_BYTES);
        let first = reader.next_event().await.unwrap().unwrap();
        assert_eq!(first.event, "custom");
        assert_eq!(first.id.as_deref(), Some("1"));
        assert_eq!(first.data, "line one\n line two\n\tline three");

        let second = reader.next_event().await.unwrap().unwrap();
        assert_eq!(second.event, "message");
        assert_eq!(second.id.as_deref(), Some("1"));
        assert_eq!(second.data, "final-at-eof");
        assert!(reader.next_event().await.unwrap().is_none());

        // Verify size cap triggers ErrorCode::OutputLimit.
        assert_eq!(MAX_BODY_BYTES, 16 * 1024 * 1024);
        let oversized = format!("data: {}\n\n", "x".repeat(64));
        let mut capped = SseReader::new(BufReader::new(oversized.as_bytes()), 32);
        let err = capped.next_event().await.unwrap_err();
        assert_eq!(err.code, ErrorCode::OutputLimit);
    }

    #[tokio::test]
    async fn streamable_http_json_session_pagination_and_delete_on_close() {
        let seen_delete = Arc::new(AtomicBool::new(false));
        let seen_initialized = Arc::new(AtomicBool::new(false));
        let seen_delete_srv = Arc::clone(&seen_delete);
        let seen_initialized_srv = Arc::clone(&seen_initialized);

        let (port, server_task) = spawn_mock_server(move |socket| {
            let seen_delete = Arc::clone(&seen_delete_srv);
            let seen_initialized = Arc::clone(&seen_initialized_srv);
            async move {
                let (read_half, mut write_half) = socket.into_split();
                let mut reader = BufReader::new(read_half);
                let req = read_mock_http_request(&mut reader).await;
                assert_eq!(req.target, "/mcp");
                assert_eq!(
                    req.headers.get("authorization").map(String::as_str),
                    Some("Bearer test-token-1234")
                );

                if req.method == "DELETE" {
                    assert_eq!(
                        req.headers.get("mcp-session-id").map(String::as_str),
                        Some("sess-42")
                    );
                    seen_delete.store(true, Ordering::Release);
                    let _ = write_half
                        .write_all(b"HTTP/1.1 204 No Content\r\n\r\n")
                        .await;
                    return;
                }

                let body: Value = serde_json::from_slice(&req.body).unwrap();
                let method = body["method"].as_str().unwrap();
                match method {
                    "initialize" => {
                        let resp_body = serde_json::to_string(&json!({
                            "jsonrpc": "2.0",
                            "id": body["id"],
                            "result": {
                                "protocolVersion": "2025-11-25",
                                "capabilities": { "tools": {} },
                                "serverInfo": { "name": "mock-http", "version": "1.0" },
                                "instructions": "Use mock tools carefully."
                            }
                        }))
                        .unwrap();
                        let raw = format!(
                            "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nMcp-Session-Id: sess-42\r\nContent-Length: {}\r\n\r\n{resp_body}",
                            resp_body.len()
                        );
                        let _ = write_half.write_all(raw.as_bytes()).await;
                    }
                    "notifications/initialized" => {
                        assert_eq!(
                            req.headers.get("mcp-session-id").map(String::as_str),
                            Some("sess-42")
                        );
                        assert_eq!(
                            req.headers.get("mcp-protocol-version").map(String::as_str),
                            Some("2025-11-25")
                        );
                        seen_initialized.store(true, Ordering::Release);
                        let _ = write_half
                            .write_all(b"HTTP/1.1 202 Accepted\r\nContent-Length: 0\r\n\r\n")
                            .await;
                    }
                    "tools/list" => {
                        assert_eq!(
                            req.headers.get("mcp-session-id").map(String::as_str),
                            Some("sess-42")
                        );
                        assert_eq!(
                            req.headers.get("mcp-protocol-version").map(String::as_str),
                            Some("2025-11-25")
                        );
                        let cursor = body["params"].get("cursor").and_then(Value::as_str);
                        let result = if cursor.is_none() {
                            json!({
                                "tools": [{
                                    "name": "alpha",
                                    "description": "first tool",
                                    "inputSchema": { "type": "object" }
                                }],
                                "nextCursor": "page-2"
                            })
                        } else {
                            assert_eq!(cursor, Some("page-2"));
                            json!({
                                "tools": [{
                                    "name": "beta",
                                    "title": "Beta Tool",
                                    "description": "second tool",
                                    "inputSchema": { "type": "object" }
                                }]
                            })
                        };
                        let resp_body = serde_json::to_string(&json!({
                            "jsonrpc": "2.0",
                            "id": body["id"],
                            "result": result
                        }))
                        .unwrap();
                        let raw = format!(
                            "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{resp_body}",
                            resp_body.len()
                        );
                        let _ = write_half.write_all(raw.as_bytes()).await;
                    }
                    "tools/call" => {
                        let resp_body = serde_json::to_string(&json!({
                            "jsonrpc": "2.0",
                            "id": body["id"],
                            "result": {
                                "content": [{ "type": "text", "text": "echo:ok" }]
                            }
                        }))
                        .unwrap();
                        let raw = format!(
                            "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{resp_body}",
                            resp_body.len()
                        );
                        let _ = write_half.write_all(raw.as_bytes()).await;
                    }
                    other => panic!("unexpected method: {other}"),
                }
            }
        })
        .await;

        let cancel = CancellationToken::new();
        let session = HttpMcpSession::connect_with_connector(
            HttpConnector::LocalTcp,
            HttpSessionConfig {
                url: format!("http://127.0.0.1:{port}/mcp"),
                transport: RemoteMcpTransportKind::Http,
                explicit_transport: true,
                headers: BTreeMap::from([(
                    "Authorization".to_owned(),
                    "Bearer test-token-1234".to_owned(),
                )]),
                startup_timeout_ms: Some(5_000),
                tool_timeout_ms: Some(5_000),
            },
            &cancel,
        )
        .await
        .unwrap();

        assert!(session.live());
        assert!(seen_initialized.load(Ordering::Acquire));
        assert_eq!(session.instructions(), Some("Use mock tools carefully."));
        assert_eq!(session.tool_timeout_ms(), Some(5_000));
        let tools = session.initial_tools();
        assert_eq!(tools.len(), 2);
        assert!(tools.contains_key("alpha"));
        assert_eq!(tools["beta"].title.as_deref(), Some("Beta Tool"));

        let call_result = session
            .request(
                "tools/call",
                json!({ "name": "alpha", "arguments": {} }),
                &cancel,
                Duration::from_secs(5),
            )
            .await
            .unwrap();
        assert_eq!(call_result["content"][0]["text"], "echo:ok");

        session.close().await;
        assert!(!session.live());
        assert!(seen_delete.load(Ordering::Acquire));
        server_task.abort();
    }

    #[tokio::test]
    async fn streamable_http_chunked_sse_with_progress_list_changed_and_server_ping() {
        let (ping_tx, ping_rx) = oneshot::channel::<Value>();
        let ping_tx = Arc::new(Mutex::new(Some(ping_tx)));
        let ping_rx = Arc::new(AsyncMutex::new(Some(ping_rx)));
        let (unknown_tx, unknown_rx) = oneshot::channel::<Value>();
        let unknown_tx = Arc::new(Mutex::new(Some(unknown_tx)));
        let unknown_rx = Arc::new(AsyncMutex::new(Some(unknown_rx)));

        let (port, server_task) = spawn_mock_server(move |socket| {
            let ping_tx = Arc::clone(&ping_tx);
            let ping_rx = Arc::clone(&ping_rx);
            let unknown_tx = Arc::clone(&unknown_tx);
            let unknown_rx = Arc::clone(&unknown_rx);
            async move {
                let (read_half, mut write_half) = socket.into_split();
                let mut reader = BufReader::new(read_half);
                let req = read_mock_http_request(&mut reader).await;
                let body: Value = serde_json::from_slice(&req.body).unwrap();

                // Server-initiated request replies arrive as JSON-RPC responses without "method".
                if body.get("method").is_none() {
                    if body["id"] == "srv-ping-1"
                        && let Some(tx) = ping_tx.lock().unwrap().take()
                    {
                        let _ = tx.send(body);
                    } else if body["id"] == 99
                        && let Some(tx) = unknown_tx.lock().unwrap().take()
                    {
                        let _ = tx.send(body);
                    }
                    let _ = write_half
                        .write_all(b"HTTP/1.1 202 Accepted\r\nContent-Length: 0\r\n\r\n")
                        .await;
                    return;
                }

                match body["method"].as_str().unwrap() {
                    "initialize" => {
                        let resp_body = serde_json::to_string(&json!({
                            "jsonrpc": "2.0",
                            "id": body["id"],
                            "result": { "protocolVersion": "2025-11-25", "capabilities": {} }
                        }))
                        .unwrap();
                        let raw = format!(
                            "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nMcp-Session-Id: sse-sess\r\nContent-Length: {}\r\n\r\n{resp_body}",
                            resp_body.len()
                        );
                        let _ = write_half.write_all(raw.as_bytes()).await;
                    }
                    "notifications/initialized" => {
                        let _ = write_half
                            .write_all(b"HTTP/1.1 202 Accepted\r\nContent-Length: 0\r\n\r\n")
                            .await;
                    }
                    "tools/list" => {
                        let resp_body = serde_json::to_string(&json!({
                            "jsonrpc": "2.0",
                            "id": body["id"],
                            "result": { "tools": [] }
                        }))
                        .unwrap();
                        let raw = format!(
                            "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{resp_body}",
                            resp_body.len()
                        );
                        let _ = write_half.write_all(raw.as_bytes()).await;
                    }
                    "tools/call" => {
                        let header = "HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nTransfer-Encoding: chunked\r\n\r\n";
                        let _ = write_half.write_all(header.as_bytes()).await;

                        let mut chunk1 = Vec::new();
                        write_chunk(
                            &mut chunk1,
                            "data: {\"jsonrpc\":\"2.0\",\"method\":\"notifications/progress\",\"params\":{\"progress\":50}}\n\n",
                        );
                        write_chunk(
                            &mut chunk1,
                            "data: {\"jsonrpc\":\"2.0\",\"method\":\"notifications/tools/list_changed\"}\n\n",
                        );
                        write_chunk(
                            &mut chunk1,
                            "data: {\"jsonrpc\":\"2.0\",\"id\":\"srv-ping-1\",\"method\":\"ping\"}\n\n",
                        );
                        let _ = write_half.write_all(&chunk1).await;
                        let _ = write_half.flush().await;

                        // Wait for client's follow-up POST reply to `ping` before streaming more!
                        let rx = ping_rx.lock().await.take().unwrap();
                        let ping_reply = rx.await.unwrap();
                        assert_eq!(ping_reply["result"], json!({}));

                        let mut chunk2 = Vec::new();
                        write_chunk(
                            &mut chunk2,
                            "data: {\"jsonrpc\":\"2.0\",\"id\":99,\"method\":\"roots/list\"}\n\n",
                        );
                        let _ = write_half.write_all(&chunk2).await;
                        let _ = write_half.flush().await;

                        let rx2 = unknown_rx.lock().await.take().unwrap();
                        let unknown_reply = rx2.await.unwrap();
                        assert_eq!(unknown_reply["error"]["code"], -32601);

                        let final_event = format!(
                            "data: {}\n\n",
                            serde_json::to_string(&json!({
                                "jsonrpc": "2.0",
                                "id": body["id"],
                                "result": { "content": [{ "type": "text", "text": "streamed-ok" }] }
                            }))
                            .unwrap()
                        );
                        let mut chunk3 = Vec::new();
                        write_chunk(&mut chunk3, &final_event);
                        chunk3.extend_from_slice(b"0\r\n\r\n");
                        let _ = write_half.write_all(&chunk3).await;
                        let _ = write_half.flush().await;
                    }
                    other => panic!("unexpected method: {other}"),
                }
            }
        })
        .await;

        let cancel = CancellationToken::new();
        let session = HttpMcpSession::connect_with_connector(
            HttpConnector::LocalTcp,
            HttpSessionConfig {
                url: format!("http://127.0.0.1:{port}/mcp"),
                transport: RemoteMcpTransportKind::Http,
                explicit_transport: true,
                headers: BTreeMap::new(),
                startup_timeout_ms: Some(5_000),
                tool_timeout_ms: None,
            },
            &cancel,
        )
        .await
        .unwrap();

        assert_eq!(session.catalog_revision(), 0);
        let reply = session
            .request(
                "tools/call",
                json!({ "name": "run", "arguments": {} }),
                &cancel,
                Duration::from_secs(5),
            )
            .await
            .unwrap();
        assert_eq!(reply["content"][0]["text"], "streamed-ok");
        assert_eq!(session.catalog_revision(), 1);
        let (refreshed, rev) = session.fetch_tools(&cancel).await.unwrap();
        assert!(refreshed.is_empty());
        assert_eq!(rev, 1);
        assert!(session.live());

        session.close().await;
        server_task.abort();
    }

    #[tokio::test]
    async fn streamable_http_404_expired_session_marks_dead_without_retry() {
        let call_attempts = Arc::new(AtomicUsize::new(0));
        let call_attempts_srv = Arc::clone(&call_attempts);

        let (port, server_task) = spawn_mock_server(move |socket| {
            let call_attempts = Arc::clone(&call_attempts_srv);
            async move {
                let (read_half, mut write_half) = socket.into_split();
                let mut reader = BufReader::new(read_half);
                let req = read_mock_http_request(&mut reader).await;
                let body: Value = serde_json::from_slice(&req.body).unwrap();
                match body["method"].as_str().unwrap() {
                    "initialize" => {
                        let resp_body = serde_json::to_string(&json!({
                            "jsonrpc": "2.0",
                            "id": body["id"],
                            "result": { "protocolVersion": "2025-11-25", "capabilities": {} }
                        }))
                        .unwrap();
                        let raw = format!(
                            "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nMcp-Session-Id: expired-1\r\nContent-Length: {}\r\n\r\n{resp_body}",
                            resp_body.len()
                        );
                        let _ = write_half.write_all(raw.as_bytes()).await;
                    }
                    "notifications/initialized" => {
                        let _ = write_half
                            .write_all(b"HTTP/1.1 202 Accepted\r\nContent-Length: 0\r\n\r\n")
                            .await;
                    }
                    "tools/list" => {
                        let resp_body = serde_json::to_string(&json!({
                            "jsonrpc": "2.0",
                            "id": body["id"],
                            "result": { "tools": [] }
                        }))
                        .unwrap();
                        let raw = format!(
                            "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{resp_body}",
                            resp_body.len()
                        );
                        let _ = write_half.write_all(raw.as_bytes()).await;
                    }
                    "tools/call" => {
                        call_attempts.fetch_add(1, Ordering::AcqRel);
                        let _ = write_half
                            .write_all(b"HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\n\r\n")
                            .await;
                    }
                    other => panic!("unexpected method: {other}"),
                }
            }
        })
        .await;

        let cancel = CancellationToken::new();
        let session = HttpMcpSession::connect_with_connector(
            HttpConnector::LocalTcp,
            HttpSessionConfig {
                url: format!("http://127.0.0.1:{port}/mcp"),
                transport: RemoteMcpTransportKind::Http,
                explicit_transport: true,
                headers: BTreeMap::new(),
                startup_timeout_ms: Some(5_000),
                tool_timeout_ms: None,
            },
            &cancel,
        )
        .await
        .unwrap();
        assert!(session.live());

        let err = session
            .request(
                "tools/call",
                json!({ "name": "test", "arguments": {} }),
                &cancel,
                Duration::from_secs(5),
            )
            .await
            .unwrap_err();
        assert_eq!(err.code, ErrorCode::RemoteExit);
        assert!(!session.live());
        assert_eq!(call_attempts.load(Ordering::Acquire), 1);

        server_task.abort();
    }

    #[tokio::test]
    async fn streamable_http_401_and_403_map_codes_without_leaking_secrets() {
        let secret = "super_secret_bearer_token_999";
        for (status_line, expected_code) in [
            ("HTTP/1.1 401 Unauthorized", ErrorCode::AuthRequired),
            ("HTTP/1.1 403 Forbidden", ErrorCode::PermissionDenied),
        ] {
            let (port, server_task) = spawn_mock_server(move |socket| async move {
                let (read_half, mut write_half) = socket.into_split();
                let mut reader = BufReader::new(read_half);
                let _ = read_mock_http_request(&mut reader).await;
                let body = format!("denied for token {secret}");
                let raw = format!(
                    "{status_line}\r\nContent-Type: text/plain\r\nContent-Length: {}\r\n\r\n{body}",
                    body.len()
                );
                let _ = write_half.write_all(raw.as_bytes()).await;
            })
            .await;

            let cancel = CancellationToken::new();
            let err = match HttpMcpSession::connect_with_connector(
                HttpConnector::LocalTcp,
                HttpSessionConfig {
                    url: format!("http://127.0.0.1:{port}/mcp"),
                    transport: RemoteMcpTransportKind::Http,
                    explicit_transport: true,
                    headers: BTreeMap::from([(
                        "Authorization".to_owned(),
                        format!("Bearer {secret}"),
                    )]),
                    startup_timeout_ms: Some(5_000),
                    tool_timeout_ms: None,
                },
                &cancel,
            )
            .await
            {
                Ok(_) => panic!("expected auth/permission error"),
                Err(err) => err,
            };
            assert_eq!(err.code, expected_code);
            assert!(!err.message.contains(secret));
            server_task.abort();
        }
    }

    #[tokio::test]
    async fn streamable_http_cancel_sends_notification_and_keeps_session_alive() {
        let (cancelled_tx, cancelled_rx) = oneshot::channel::<Value>();
        let cancelled_tx = Arc::new(Mutex::new(Some(cancelled_tx)));

        let (port, server_task) = spawn_mock_server(move |socket| {
            let cancelled_tx = Arc::clone(&cancelled_tx);
            async move {
                let (read_half, mut write_half) = socket.into_split();
                let mut reader = BufReader::new(read_half);
                let req = read_mock_http_request(&mut reader).await;
                let body: Value = serde_json::from_slice(&req.body).unwrap();
                match body["method"].as_str().unwrap() {
                    "initialize" => {
                        let resp_body = serde_json::to_string(&json!({
                            "jsonrpc": "2.0",
                            "id": body["id"],
                            "result": { "protocolVersion": "2025-11-25", "capabilities": {} }
                        }))
                        .unwrap();
                        let raw = format!(
                            "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nMcp-Session-Id: keep-alive-1\r\nContent-Length: {}\r\n\r\n{resp_body}",
                            resp_body.len()
                        );
                        let _ = write_half.write_all(raw.as_bytes()).await;
                    }
                    "notifications/initialized" => {
                        let _ = write_half
                            .write_all(b"HTTP/1.1 202 Accepted\r\nContent-Length: 0\r\n\r\n")
                            .await;
                    }
                    "tools/list" => {
                        let resp_body = serde_json::to_string(&json!({
                            "jsonrpc": "2.0",
                            "id": body["id"],
                            "result": { "tools": [] }
                        }))
                        .unwrap();
                        let raw = format!(
                            "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{resp_body}",
                            resp_body.len()
                        );
                        let _ = write_half.write_all(raw.as_bytes()).await;
                    }
                    "notifications/cancelled" => {
                        assert_eq!(
                            req.headers.get("mcp-session-id").map(String::as_str),
                            Some("keep-alive-1")
                        );
                        if let Some(tx) = cancelled_tx.lock().unwrap().take() {
                            let _ = tx.send(body);
                        }
                        let _ = write_half
                            .write_all(b"HTTP/1.1 202 Accepted\r\nContent-Length: 0\r\n\r\n")
                            .await;
                    }
                    "tools/call" => {
                        if body["params"]["name"] == "hang" {
                            sleep(Duration::from_secs(30)).await;
                        } else {
                            assert_eq!(
                                req.headers.get("mcp-session-id").map(String::as_str),
                                Some("keep-alive-1")
                            );
                            let resp_body = serde_json::to_string(&json!({
                                "jsonrpc": "2.0",
                                "id": body["id"],
                                "result": { "content": [{ "type": "text", "text": "still-alive" }] }
                            }))
                            .unwrap();
                            let raw = format!(
                                "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{resp_body}",
                                resp_body.len()
                            );
                            let _ = write_half.write_all(raw.as_bytes()).await;
                        }
                    }
                    other => panic!("unexpected method: {other}"),
                }
            }
        })
        .await;

        let cancel = CancellationToken::new();
        let session = HttpMcpSession::connect_with_connector(
            HttpConnector::LocalTcp,
            HttpSessionConfig {
                url: format!("http://127.0.0.1:{port}/mcp"),
                transport: RemoteMcpTransportKind::Http,
                explicit_transport: true,
                headers: BTreeMap::new(),
                startup_timeout_ms: Some(5_000),
                tool_timeout_ms: None,
            },
            &cancel,
        )
        .await
        .unwrap();

        let call_cancel = CancellationToken::new();
        let trigger = call_cancel.clone();
        tokio::spawn(async move {
            sleep(Duration::from_millis(50)).await;
            trigger.cancel();
        });
        let err = session
            .request(
                "tools/call",
                json!({ "name": "hang", "arguments": {} }),
                &call_cancel,
                Duration::from_secs(10),
            )
            .await
            .unwrap_err();
        assert_eq!(err.code, ErrorCode::Cancelled);
        let notif = timeout(Duration::from_secs(2), cancelled_rx)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(notif["method"], "notifications/cancelled");
        assert!(notif["params"]["requestId"].is_u64());
        assert!(session.live());

        let next = session
            .request(
                "tools/call",
                json!({ "name": "quick", "arguments": {} }),
                &cancel,
                Duration::from_secs(5),
            )
            .await
            .unwrap();
        assert_eq!(next["content"][0]["text"], "still-alive");

        session.close().await;
        server_task.abort();
    }

    #[tokio::test]
    async fn legacy_sse_concurrent_out_of_order_ping_cancel_and_eof_fail_fast() {
        let (sse_tx, sse_rx) = mpsc::unbounded_channel::<Option<String>>();
        let sse_rx = Arc::new(AsyncMutex::new(Some(sse_rx)));
        let (ping_tx, ping_rx) = oneshot::channel::<Value>();
        let ping_tx = Arc::new(Mutex::new(Some(ping_tx)));
        let (cancelled_tx, cancelled_rx) = oneshot::channel::<Value>();
        let cancelled_tx = Arc::new(Mutex::new(Some(cancelled_tx)));
        let (slow_arrived_tx, slow_arrived_rx) = oneshot::channel::<Value>();
        let slow_arrived_tx = Arc::new(Mutex::new(Some(slow_arrived_tx)));
        let slow_arrived_rx = Arc::new(AsyncMutex::new(Some(slow_arrived_rx)));
        let sse_tx_for_eof = sse_tx.clone();

        let (port, server_task) = spawn_mock_server(move |socket| {
            let sse_tx = sse_tx.clone();
            let sse_rx = Arc::clone(&sse_rx);
            let ping_tx = Arc::clone(&ping_tx);
            let cancelled_tx = Arc::clone(&cancelled_tx);
            let slow_arrived_tx = Arc::clone(&slow_arrived_tx);
            let slow_arrived_rx = Arc::clone(&slow_arrived_rx);
            async move {
                let (read_half, mut write_half) = socket.into_split();
                let mut reader = BufReader::new(read_half);
                let req = read_mock_http_request(&mut reader).await;

                if req.method == "GET" && req.target == "/sse" {
                    let header = "HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nTransfer-Encoding: chunked\r\n\r\n";
                    let _ = write_half.write_all(header.as_bytes()).await;
                    let mut chunk = Vec::new();
                    write_chunk(&mut chunk, "event: endpoint\ndata: /messages?sid=legacy-1\n\n");
                    let _ = write_half.write_all(&chunk).await;
                    let _ = write_half.flush().await;

                    let mut rx = sse_rx.lock().await.take().unwrap();
                    while let Some(item) = rx.recv().await {
                        let Some(event) = item else {
                            break;
                        };
                        let mut out = Vec::new();
                        write_chunk(&mut out, &event);
                        if write_half.write_all(&out).await.is_err() {
                            break;
                        }
                        let _ = write_half.flush().await;
                    }
                    let _ = write_half.write_all(b"0\r\n\r\n").await;
                    let _ = write_half.shutdown().await;
                    return;
                }

                assert_eq!(req.method, "POST");
                assert_eq!(req.target, "/messages?sid=legacy-1");
                let body: Value = serde_json::from_slice(&req.body).unwrap();

                if body.get("method").is_none() {
                    if body["id"] == "legacy-ping"
                        && let Some(tx) = ping_tx.lock().unwrap().take()
                    {
                        let _ = tx.send(body);
                    }
                    let _ = write_half
                        .write_all(b"HTTP/1.1 202 Accepted\r\nContent-Length: 0\r\n\r\n")
                        .await;
                    return;
                }

                match body["method"].as_str().unwrap() {
                    "initialize" => {
                        let _ = write_half
                            .write_all(b"HTTP/1.1 202 Accepted\r\nContent-Length: 0\r\n\r\n")
                            .await;
                        let ev = format!(
                            "data: {}\n\n",
                            serde_json::to_string(&json!({
                                "jsonrpc": "2.0",
                                "id": body["id"],
                                "result": {
                                    "protocolVersion": "2024-11-05",
                                    "capabilities": {},
                                    "instructions": "legacy instructions"
                                }
                            }))
                            .unwrap()
                        );
                        let _ = sse_tx.send(Some(ev));
                    }
                    "notifications/initialized" => {
                        let _ = write_half
                            .write_all(b"HTTP/1.1 202 Accepted\r\nContent-Length: 0\r\n\r\n")
                            .await;
                    }
                    "tools/list" => {
                        let _ = write_half
                            .write_all(b"HTTP/1.1 202 Accepted\r\nContent-Length: 0\r\n\r\n")
                            .await;
                        let ev = format!(
                            "data: {}\n\n",
                            serde_json::to_string(&json!({
                                "jsonrpc": "2.0",
                                "id": body["id"],
                                "result": {
                                    "tools": [{
                                        "name": "echo",
                                        "description": "echoes",
                                        "inputSchema": { "type": "object" }
                                    }]
                                }
                            }))
                            .unwrap()
                        );
                        let _ = sse_tx.send(Some(ev));
                    }
                    "notifications/cancelled" => {
                        if let Some(tx) = cancelled_tx.lock().unwrap().take() {
                            let _ = tx.send(body);
                        }
                        let _ = write_half
                            .write_all(b"HTTP/1.1 202 Accepted\r\nContent-Length: 0\r\n\r\n")
                            .await;
                    }
                    "tools/call" => {
                        let name = body["params"]["name"].as_str().unwrap();
                        if name == "inline_200" {
                            let resp_body = serde_json::to_string(&json!({
                                "jsonrpc": "2.0",
                                "id": body["id"],
                                "result": { "content": [{ "type": "text", "text": "direct-200" }] }
                            }))
                            .unwrap();
                            let raw = format!(
                                "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{resp_body}",
                                resp_body.len()
                            );
                            let _ = write_half.write_all(raw.as_bytes()).await;
                            return;
                        }

                        let _ = write_half
                            .write_all(b"HTTP/1.1 202 Accepted\r\nContent-Length: 0\r\n\r\n")
                            .await;
                        match name {
                            "slow" => {
                                if let Some(tx) = slow_arrived_tx.lock().unwrap().take() {
                                    let _ = tx.send(body["id"].clone());
                                }
                            }
                            "fast" => {
                                // Wait deterministically for `slow` to arrive first, then reply
                                // to `fast` BEFORE `slow` (out-of-order SSE delivery).
                                let rx = slow_arrived_rx.lock().await.take().unwrap();
                                let slow_req_id = rx.await.unwrap();

                                let fast_ev = format!(
                                    "data: {}\n\n",
                                    serde_json::to_string(&json!({
                                        "jsonrpc": "2.0",
                                        "id": body["id"],
                                        "result": { "content": [{ "type": "text", "text": "fast-done" }] }
                                    }))
                                    .unwrap()
                                );
                                let _ = sse_tx.send(Some(fast_ev));

                                // Also push a server-initiated ping + tools/list_changed notification.
                                let _ = sse_tx.send(Some(
                                    "data: {\"jsonrpc\":\"2.0\",\"id\":\"legacy-ping\",\"method\":\"ping\"}\n\n"
                                        .to_owned(),
                                ));
                                let _ = sse_tx.send(Some(
                                    "data: {\"jsonrpc\":\"2.0\",\"method\":\"notifications/tools/list_changed\"}\n\n"
                                        .to_owned(),
                                ));

                                let slow_ev = format!(
                                    "data: {}\n\n",
                                    serde_json::to_string(&json!({
                                        "jsonrpc": "2.0",
                                        "id": slow_req_id,
                                        "result": { "content": [{ "type": "text", "text": "slow-done" }] }
                                    }))
                                    .unwrap()
                                );
                                let _ = sse_tx.send(Some(slow_ev));
                            }
                            "hang" => {
                                // Never reply; caller will cancel or SSE will close.
                            }
                            other => panic!("unexpected tool call: {other}"),
                        }
                    }
                    other => panic!("unexpected method: {other}"),
                }
            }
        })
        .await;

        let cancel = CancellationToken::new();
        let session = HttpMcpSession::connect_with_connector(
            HttpConnector::LocalTcp,
            HttpSessionConfig {
                url: format!("http://127.0.0.1:{port}/sse"),
                transport: RemoteMcpTransportKind::Sse,
                explicit_transport: true,
                headers: BTreeMap::new(),
                startup_timeout_ms: Some(5_000),
                tool_timeout_ms: None,
            },
            &cancel,
        )
        .await
        .unwrap();

        assert!(session.live());
        assert_eq!(session.instructions(), Some("legacy instructions"));
        assert!(session.initial_tools().contains_key("echo"));

        // Concurrent out-of-order calls
        let (slow_res, fast_res) = tokio::join!(
            session.request(
                "tools/call",
                json!({ "name": "slow", "arguments": {} }),
                &cancel,
                Duration::from_secs(5),
            ),
            async {
                sleep(Duration::from_millis(20)).await;
                session
                    .request(
                        "tools/call",
                        json!({ "name": "fast", "arguments": {} }),
                        &cancel,
                        Duration::from_secs(5),
                    )
                    .await
            }
        );
        assert_eq!(slow_res.unwrap()["content"][0]["text"], "slow-done");
        assert_eq!(fast_res.unwrap()["content"][0]["text"], "fast-done");

        // Verify server ping reply and catalog_revision bump
        let ping_reply = timeout(Duration::from_secs(2), ping_rx)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(ping_reply["result"], json!({}));
        assert_eq!(session.catalog_revision(), 1);

        // Verify inline 200 JSON-RPC response on POST works too
        let direct = session
            .request(
                "tools/call",
                json!({ "name": "inline_200", "arguments": {} }),
                &cancel,
                Duration::from_secs(5),
            )
            .await
            .unwrap();
        assert_eq!(direct["content"][0]["text"], "direct-200");

        // Verify per-call cancellation sends notifications/cancelled and keeps SSE alive
        let call_cancel = CancellationToken::new();
        let trigger = call_cancel.clone();
        tokio::spawn(async move {
            sleep(Duration::from_millis(40)).await;
            trigger.cancel();
        });
        let cancel_err = session
            .request(
                "tools/call",
                json!({ "name": "hang", "arguments": {} }),
                &call_cancel,
                Duration::from_secs(10),
            )
            .await
            .unwrap_err();
        assert_eq!(cancel_err.code, ErrorCode::Cancelled);
        let notif = timeout(Duration::from_secs(2), cancelled_rx)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(notif["method"], "notifications/cancelled");
        assert!(session.live());

        // Verify SSE EOF immediately fails all pending waiters (not waiting 30s!)
        let started = Instant::now();
        let eof_trigger = tokio::spawn(async move {
            sleep(Duration::from_millis(40)).await;
            let _ = sse_tx_for_eof.send(None);
        });
        let (waiter_a, waiter_b) = tokio::join!(
            session.request(
                "tools/call",
                json!({ "name": "hang", "arguments": {} }),
                &cancel,
                Duration::from_secs(30),
            ),
            session.request(
                "tools/call",
                json!({ "name": "hang", "arguments": {} }),
                &cancel,
                Duration::from_secs(30),
            ),
        );
        eof_trigger.await.unwrap();
        assert!(started.elapsed() < Duration::from_secs(2));
        assert_eq!(waiter_a.unwrap_err().code, ErrorCode::RemoteExit);
        assert_eq!(waiter_b.unwrap_err().code, ErrorCode::RemoteExit);
        assert!(!session.live());

        session.close().await;
        server_task.abort();
    }

    #[tokio::test]
    async fn legacy_sse_rejects_cross_origin_endpoint() {
        let (port, server_task) = spawn_mock_server(move |socket| async move {
            let (read_half, mut write_half) = socket.into_split();
            let mut reader = BufReader::new(read_half);
            let _ = read_mock_http_request(&mut reader).await;
            let response = concat!(
                "HTTP/1.1 200 OK\r\n",
                "Content-Type: text/event-stream\r\n",
                "\r\n",
                "event: endpoint\n",
                "data: http://127.0.0.1:9/hijacked\n\n"
            );
            let _ = write_half.write_all(response.as_bytes()).await;
            let _ = write_half.flush().await;
            sleep(Duration::from_secs(5)).await;
        })
        .await;

        let cancel = CancellationToken::new();
        let err = match HttpMcpSession::connect_with_connector(
            HttpConnector::LocalTcp,
            HttpSessionConfig {
                url: format!("http://127.0.0.1:{port}/sse"),
                transport: RemoteMcpTransportKind::Sse,
                explicit_transport: true,
                headers: BTreeMap::new(),
                startup_timeout_ms: Some(5_000),
                tool_timeout_ms: None,
            },
            &cancel,
        )
        .await
        {
            Ok(_) => panic!("expected cross-origin endpoint rejection"),
            Err(err) => err,
        };
        assert_eq!(err.code, ErrorCode::ProtocolError);
        server_task.abort();
    }

    #[tokio::test]
    async fn auto_probe_405_fallback_honors_explicit_transport_flag() {
        let get_count = Arc::new(AtomicUsize::new(0));
        let get_count_srv = Arc::clone(&get_count);
        let (sse_tx, sse_rx) = mpsc::unbounded_channel::<String>();
        let sse_rx = Arc::new(AsyncMutex::new(Some(sse_rx)));

        let (port, server_task) = spawn_mock_server(move |socket| {
            let get_count = Arc::clone(&get_count_srv);
            let sse_tx = sse_tx.clone();
            let sse_rx = Arc::clone(&sse_rx);
            async move {
                let (read_half, mut write_half) = socket.into_split();
                let mut reader = BufReader::new(read_half);
                let req = read_mock_http_request(&mut reader).await;

                if req.method == "POST" && req.target == "/mcp" {
                    let _ = write_half
                        .write_all(b"HTTP/1.1 405 Method Not Allowed\r\nContent-Length: 0\r\n\r\n")
                        .await;
                    return;
                }
                if req.method == "GET" && req.target == "/mcp" {
                    get_count.fetch_add(1, Ordering::AcqRel);
                    let header = "HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nTransfer-Encoding: chunked\r\n\r\n";
                    let _ = write_half.write_all(header.as_bytes()).await;
                    let mut first = Vec::new();
                    write_chunk(&mut first, "event: endpoint\ndata: /messages\n\n");
                    let _ = write_half.write_all(&first).await;
                    let _ = write_half.flush().await;
                    let mut rx = sse_rx.lock().await.take().unwrap();
                    while let Some(ev) = rx.recv().await {
                        let mut chunk = Vec::new();
                        write_chunk(&mut chunk, &ev);
                        if write_half.write_all(&chunk).await.is_err() {
                            break;
                        }
                        let _ = write_half.flush().await;
                    }
                    return;
                }
                if req.method == "POST" && req.target == "/messages" {
                    let body: Value = serde_json::from_slice(&req.body).unwrap();
                    let _ = write_half
                        .write_all(b"HTTP/1.1 202 Accepted\r\nContent-Length: 0\r\n\r\n")
                        .await;
                    match body["method"].as_str().unwrap() {
                        "initialize" => {
                            let ev = format!(
                                "data: {}\n\n",
                                serde_json::to_string(&json!({
                                    "jsonrpc": "2.0",
                                    "id": body["id"],
                                    "result": { "protocolVersion": "2024-11-05", "capabilities": {} }
                                }))
                                .unwrap()
                            );
                            let _ = sse_tx.send(ev);
                        }
                        "notifications/initialized" => {}
                        "tools/list" => {
                            let ev = format!(
                                "data: {}\n\n",
                                serde_json::to_string(&json!({
                                    "jsonrpc": "2.0",
                                    "id": body["id"],
                                    "result": { "tools": [] }
                                }))
                                .unwrap()
                            );
                            let _ = sse_tx.send(ev);
                        }
                        other => panic!("unexpected method: {other}"),
                    }
                }
            }
        })
        .await;

        let cancel = CancellationToken::new();
        // explicit_transport == true -> MUST NOT fall back to GET!
        let err = match HttpMcpSession::connect_with_connector(
            HttpConnector::LocalTcp,
            HttpSessionConfig {
                url: format!("http://127.0.0.1:{port}/mcp"),
                transport: RemoteMcpTransportKind::Http,
                explicit_transport: true,
                headers: BTreeMap::new(),
                startup_timeout_ms: Some(5_000),
                tool_timeout_ms: None,
            },
            &cancel,
        )
        .await
        {
            Ok(_) => panic!("expected strict 405 failure when explicit_transport is true"),
            Err(err) => err,
        };
        assert_eq!(err.code, ErrorCode::ProtocolError);
        assert_eq!(get_count.load(Ordering::Acquire), 0);

        // explicit_transport == false -> automatically falls back to Legacy SSE!
        let session = HttpMcpSession::connect_with_connector(
            HttpConnector::LocalTcp,
            HttpSessionConfig {
                url: format!("http://127.0.0.1:{port}/mcp"),
                transport: RemoteMcpTransportKind::Http,
                explicit_transport: false,
                headers: BTreeMap::new(),
                startup_timeout_ms: Some(5_000),
                tool_timeout_ms: None,
            },
            &cancel,
        )
        .await
        .unwrap();
        assert_eq!(get_count.load(Ordering::Acquire), 1);
        assert!(session.live());
        session.close().await;
        server_task.abort();
    }
}
