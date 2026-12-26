use std::collections::{BTreeMap, HashMap, HashSet, VecDeque};
use std::fmt::Write as _;
use std::future::Future;
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, Weak};
use std::time::Duration;

use base64::{Engine as _, engine::general_purpose::STANDARD};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use tokio::io::{AsyncReadExt, AsyncWriteExt, BufReader};
use tokio::process::{Child, ChildStderr, ChildStdin, ChildStdout};
use tokio::sync::{Mutex as AsyncMutex, mpsc, oneshot};
use tokio::task::{JoinHandle, JoinSet};
use tokio::time::{Instant, sleep, timeout, timeout_at};
use tokio_util::sync::CancellationToken;

use crate::error::{BridgeError, BridgeResult, ErrorCode};
use crate::mcp::stdio::{FrameEvent, FrameReader, serialize_json_line};
use crate::mcp::{RequestId, method_not_found_response, parse_strict_json, result_response};
use crate::quote::shell_word;
use crate::ssh::ForwardTransport;

use super::mcp_config::{self, DiscoveredMcpServer, RemoteMcpTransportKind};
use super::{
    RemoteBridge, RemoteContext, absolute_path_required, attach_remote_context, validate_path,
};

const IDLE_TIMEOUT: Duration = Duration::from_secs(1800);
const STARTUP_TIMEOUT_MS: u64 = 30_000;
const TOOL_TIMEOUT_MS: u64 = 120_000;
const CLOSE_TIMEOUT: Duration = Duration::from_millis(500);
const STDERR_GRACE: Duration = Duration::from_millis(25);
const STDERR_LIMIT: usize = 16 * 1024;
const FRAME_LIMIT: usize = 16 * 1024 * 1024;
const PRE_READY_LINES: usize = 256;
const MAX_TOOL_PAGES: usize = 64;
const MAX_TOOLS: usize = 4096;
const WRITER_CAPACITY: usize = 32;

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RemoteMcpListRequest {
    pub host: String,
    pub cwd: Option<String>,
    pub server: Option<String>,
    pub query: Option<String>,
    pub tools: Option<Vec<String>>,
    #[serde(default)]
    pub refresh: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct RemoteMcpServerSummary {
    pub name: String,
    pub transport: RemoteMcpTransportKind,
    pub supported: bool,
    pub source: String,
    pub state: &'static str,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub tool_count: Option<usize>,
}

#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct RemoteMcpToolSummary {
    pub name: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub title: Option<String>,
    pub description: String,
}

#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct RemoteMcpToolSchema {
    pub name: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub title: Option<String>,
    pub description: String,
    pub input_schema: serde_json::Value,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub annotations: Option<serde_json::Value>,
}

#[derive(Debug, Clone, Serialize)]
#[serde(tag = "mode", rename_all = "snake_case")]
pub enum RemoteMcpListOutput {
    Servers {
        host: String,
        servers: Vec<RemoteMcpServerSummary>,
        #[serde(skip_serializing_if = "Vec::is_empty")]
        warnings: Vec<String>,
    },
    Tools {
        host: String,
        server: String,
        #[serde(skip_serializing_if = "Option::is_none")]
        instructions: Option<String>,
        total_tools: usize,
        tools: Vec<RemoteMcpToolSummary>,
        #[serde(skip_serializing_if = "Vec::is_empty")]
        warnings: Vec<String>,
    },
    Schemas {
        host: String,
        server: String,
        #[serde(skip_serializing_if = "Option::is_none")]
        instructions: Option<String>,
        tools: Vec<RemoteMcpToolSchema>,
        #[serde(skip_serializing_if = "Vec::is_empty")]
        missing_tools: Vec<String>,
        #[serde(skip_serializing_if = "Vec::is_empty")]
        warnings: Vec<String>,
    },
}

#[derive(Debug, Clone)]
pub struct RemoteMcpListResult {
    pub context: RemoteContext,
    pub output: RemoteMcpListOutput,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RemoteMcpCallRequest {
    pub host: String,
    pub server: String,
    pub tool: String,
    #[serde(default)]
    pub arguments: Option<serde_json::Value>,
    pub cwd: Option<String>,
    pub timeout_ms: Option<u64>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RemoteMcpImageBlock {
    pub data: String,
    pub mime_type: String,
}

#[derive(Debug, Clone)]
pub struct RemoteMcpCallResult {
    pub context: RemoteContext,
    pub host: String,
    pub server: String,
    pub tool: String,
    pub text: String,
    pub images: Vec<RemoteMcpImageBlock>,
    pub structured_content: Option<serde_json::Value>,
    pub is_error: bool,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RemoteMcpCloseRequest {
    pub host: String,
    pub server: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct RemoteMcpCloseResult {
    pub host: String,
    pub closed: Vec<String>,
}

// Only this fixed script is passed on the SSH command line. Quote the decoded
// assignments for the shell builtin so their values never become process argv.
const BOOTSTRAP: &str = r#"
exec 3>&1
exec 1>&2
set +x +v
mcp_cwd=
mcp_home=${HOME-}
mcp_token=
mcp_exports=
set --

mcp_quote() {
    printf "'"
    while :; do
        case $1 in
            *"'"*)
                printf '%s' "${1%%\'*}"
                printf '%s' "'\\''"
                set -- "${1#*\'}"
                ;;
            *) printf "%s'" "$1"; return ;;
        esac
    done
}

while IFS=' ' read -r mcp_kind mcp_first mcp_second; do
    case $mcp_kind in
        CWD)
            mcp_cwd=$(printf '%b.' "$mcp_first")
            mcp_cwd=${mcp_cwd%.}
            ;;
        ENV)
            mcp_key=$(printf '%b' "$mcp_first")
            mcp_value=$(printf '%b.' "$mcp_second")
            mcp_value=${mcp_value%.}
            if [ "$mcp_key" = HOME ]; then mcp_home=$mcp_value; fi
            mcp_exports="$mcp_exports $mcp_key=$(mcp_quote "$mcp_value")"
            ;;
        ARG)
            mcp_arg=$(printf '%b.' "$mcp_first")
            set -- "$@" "${mcp_arg%.}"
            ;;
        TOKEN) mcp_token=$mcp_first ;;
        RUN) break ;;
        *) exit 1 ;;
    esac
done
[ "$mcp_kind" = RUN ] && [ -n "$mcp_token" ] && [ "$#" -gt 0 ] || exit 1

mcp_shell=${SHELL-}
if [ -z "$mcp_shell" ] && command -v getent >/dev/null 2>&1; then
    mcp_passwd=$(getent passwd "$(id -u)") && mcp_shell=${mcp_passwd##*:}
fi
if [ -n "$mcp_shell" ] && [ -x "$mcp_shell" ]; then
    # Only the explicit PATH print goes into the substitution. Login startup
    # files use stderr, and the saved protocol descriptor is closed here.
    if mcp_path=$(
        exec 3>&- 4>&1 1>&2
        "$mcp_shell" -lc 'printf "%s." "$PATH" >&4' </dev/null
    ); then
        case $mcp_path in *.) PATH=${mcp_path%.}; export PATH ;; esac
    fi
fi

case $mcp_cwd in
    '') mcp_cwd=$mcp_home ;;
    '~/'*) mcp_cwd=$mcp_home/${mcp_cwd#\~/} ;;
esac
case $mcp_cwd in /*) ;; *) mcp_cwd=./$mcp_cwd ;; esac
mcp_command=$1
shift
case $mcp_command in '~/'*) mcp_command=$mcp_home/${mcp_command#\~/} ;; esac
set -- "$mcp_cwd" "$mcp_token" "$mcp_command" "$@"
unset mcp_cwd mcp_home mcp_token mcp_kind mcp_first mcp_second mcp_key \
    mcp_value mcp_arg mcp_shell mcp_passwd mcp_path mcp_command
if [ -n "$mcp_exports" ]; then
    eval "unset mcp_exports; export $mcp_exports" || exit 1
fi
cd "$1" || exit 1
shift
exec 1>&3 3>&-
printf '%s\n' "$1"
shift
exec "$@"
"#;

struct Bootstrap {
    token: String,
    envelope: Vec<u8>,
}

impl Bootstrap {
    fn new(server: &DiscoveredMcpServer, cwd: Option<&str>) -> BridgeResult<Self> {
        let command = server
            .command
            .as_deref()
            .filter(|command| !command.is_empty())
            .ok_or_else(|| BridgeError::invalid_config("remote MCP stdio command is missing"))?;
        let token = format!("{:032x}", rand::random::<u128>());
        let mut envelope = String::new();
        if let Some(cwd) = server.cwd.as_deref().or(cwd) {
            envelope.push_str("CWD ");
            push_octal(&mut envelope, cwd)?;
            envelope.push('\n');
        }
        for (key, value) in &server.env {
            if !valid_env_key(key) {
                return Err(BridgeError::invalid_config(
                    "remote MCP environment contains an invalid variable name",
                ));
            }
            envelope.push_str("ENV ");
            push_octal(&mut envelope, key)?;
            envelope.push(' ');
            push_octal(&mut envelope, value)?;
            envelope.push('\n');
        }
        for arg in std::iter::once(command).chain(server.args.iter().map(String::as_str)) {
            envelope.push_str("ARG ");
            push_octal(&mut envelope, arg)?;
            envelope.push('\n');
        }
        writeln!(&mut envelope, "TOKEN {token}\nRUN").expect("writing to a String cannot fail");
        Ok(Self {
            token,
            envelope: envelope.into_bytes(),
        })
    }
}

fn push_octal(envelope: &mut String, value: &str) -> BridgeResult<()> {
    if value.contains('\0') {
        return Err(BridgeError::invalid_config(
            "remote MCP launch settings contain a NUL byte",
        ));
    }
    for byte in value.bytes() {
        write!(envelope, "\\0{byte:03o}").expect("writing to a String cannot fail");
    }
    Ok(())
}

fn valid_env_key(key: &str) -> bool {
    let mut bytes = key.bytes();
    bytes
        .next()
        .is_some_and(|byte| byte.is_ascii_alphabetic() || byte == b'_')
        && bytes.all(|byte| byte.is_ascii_alphanumeric() || byte == b'_')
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
        let mut bytes: Vec<_> = self.bytes.iter().copied().collect();
        if self.wrapped && !secrets.is_empty() {
            // Discard the partial leading line, which could contain an
            // already-truncated secret that cannot be matched in full.
            let start = bytes
                .iter()
                .position(|byte| *byte == b'\n')
                .map_or(bytes.len(), |position| position + 1);
            bytes.drain(..start);
        }
        let mut masked = vec![false; bytes.len()];
        for secret in secrets {
            for fragment in secret.lines().filter(|line| !line.is_empty()) {
                for start in memchr::memmem::find_iter(&bytes, fragment.as_bytes()) {
                    masked[start..start + fragment.len()].fill(true);
                }
            }
        }
        let mut redacted = Vec::new();
        let mut in_secret = false;
        for (byte, masked) in bytes.into_iter().zip(masked) {
            if masked {
                if !in_secret {
                    redacted.extend_from_slice(b"[redacted]");
                }
            } else {
                redacted.push(byte);
            }
            in_secret = masked;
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
}

async fn drain_stderr(mut stderr: ChildStderr, tail: Arc<Mutex<StderrTail>>) {
    let mut chunk = [0; 4096];
    while let Ok(size @ 1..) = stderr.read(&mut chunk).await {
        tail.lock()
            .expect("MCP stderr poisoned")
            .append(&chunk[..size]);
    }
}

type SessionKey = (String, String);
type Registry = Mutex<ManagerState>;
type Reply = oneshot::Sender<BridgeResult<Value>>;

#[derive(Default)]
struct ManagerState {
    slots: HashMap<SessionKey, SessionSlot>,
    reaper: Option<JoinHandle<()>>,
}

#[derive(Default)]
struct SessionSlot {
    startup: Arc<AsyncMutex<()>>,
    process: Option<Arc<McpProcess>>,
    session: Option<Arc<Session>>,
}

struct ProcessLaunch {
    child: Child,
    bootstrap: Option<Bootstrap>,
    secrets: Vec<String>,
    transport: Option<ForwardTransport>,
}

struct Launch {
    process: ProcessLaunch,
    context: RemoteContext,
    warnings: Vec<String>,
    startup_timeout_ms: Option<u64>,
    tool_timeout_ms: Option<u64>,
}

struct McpProcess {
    io: Arc<ProcessIo>,
    supervisor: AsyncMutex<Option<JoinHandle<()>>>,
}

struct ProcessIo {
    state: Mutex<ProcessState>,
    writer: mpsc::Sender<Vec<u8>>,
    stderr: Arc<Mutex<StderrTail>>,
    secrets: Vec<String>,
    stop: CancellationToken,
    failed: CancellationToken,
    ready: CancellationToken,
    next_id: AtomicU64,
    catalog_revision: AtomicU64,
}

struct ProcessState {
    error: Option<BridgeError>,
    pending: HashMap<u64, Reply>,
    users: usize,
    last_used: Instant,
}

#[derive(Clone, Copy, PartialEq, Eq)]
struct Failure(ErrorCode, &'static str);

const CLOSED: Failure = Failure(ErrorCode::RemoteExit, "remote MCP session closed");
const EOF: Failure = Failure(ErrorCode::RemoteExit, "remote MCP stdout closed");
const READ_ERROR: Failure = Failure(ErrorCode::Io, "could not read remote MCP stdout");
const WRITE_ERROR: Failure = Failure(ErrorCode::Io, "could not write remote MCP stdin");
const STARTUP_TIMEOUT: Failure = Failure(ErrorCode::CommandTimeout, "remote MCP startup timed out");

impl McpProcess {
    fn spawn(
        launch: ProcessLaunch,
        registry: Weak<Registry>,
        key: SessionKey,
    ) -> BridgeResult<Self> {
        let ProcessLaunch {
            mut child,
            bootstrap,
            secrets,
            transport,
        } = launch;
        let Some(((stdin, stdout), stderr)) = child
            .stdin
            .take()
            .zip(child.stdout.take())
            .zip(child.stderr.take())
        else {
            return Err(BridgeError::new(
                ErrorCode::Io,
                "remote MCP process requires piped stdio",
                false,
            ));
        };

        let (writer, messages) = mpsc::channel(WRITER_CAPACITY);
        let io = Arc::new(ProcessIo {
            state: Mutex::new(ProcessState {
                error: None,
                pending: HashMap::new(),
                users: 0,
                last_used: Instant::now(),
            }),
            writer,
            stderr: Arc::new(Mutex::new(StderrTail::default())),
            secrets,
            stop: CancellationToken::new(),
            failed: CancellationToken::new(),
            ready: CancellationToken::new(),
            next_id: AtomicU64::new(1),
            catalog_revision: AtomicU64::new(0),
        });
        let (token, envelope) = bootstrap
            .map(|bootstrap| (Some(bootstrap.token), bootstrap.envelope))
            .unwrap_or_default();
        let mut workers = JoinSet::new();
        workers.spawn(read_stdout(stdout, token, Arc::clone(&io)));
        workers.spawn(write_stdin(stdin, envelope, messages, io.stop.clone()));
        let stderr = tokio::spawn(drain_stderr(stderr, Arc::clone(&io.stderr)));
        let supervisor_io = Arc::clone(&io);
        let supervisor = tokio::spawn(async move {
            supervise(child, workers, stderr, &supervisor_io).await;
            // Keep the ControlMaster lease until the child has been reaped.
            drop(transport);
            if let Some(registry) = registry.upgrade() {
                let mut state = registry.lock().expect("MCP registry poisoned");
                if let Some(slot) = state.slots.get_mut(&key)
                    && slot
                        .process
                        .as_ref()
                        .is_some_and(|process| Arc::ptr_eq(&process.io, &supervisor_io))
                {
                    slot.session = None;
                    slot.process = None;
                }
            }
        });
        Ok(Self {
            io,
            supervisor: AsyncMutex::new(Some(supervisor)),
        })
    }

    async fn close(&self) {
        self.io.stop.cancel();
        let mut supervisor = self.supervisor.lock().await;
        if let Some(task) = supervisor.as_mut() {
            let _ = task.await;
            *supervisor = None;
        }
    }
}

impl Drop for McpProcess {
    fn drop(&mut self) {
        // The supervisor owns and reaps the child even if an initiating future
        // is dropped before it can await close.
        self.io.stop.cancel();
    }
}

async fn supervise(
    mut child: Child,
    mut workers: JoinSet<Failure>,
    mut stderr: JoinHandle<()>,
    io: &ProcessIo,
) {
    let failure = tokio::select! {
        biased;
        () = io.stop.cancelled() => CLOSED,
        finished = workers.join_next() => finished.and_then(Result::ok).unwrap_or(EOF),
    };
    // Stop the writer so it drops stdin before giving the child time to exit.
    io.stop.cancel();
    let deadline = Instant::now() + CLOSE_TIMEOUT;
    let mut stderr_finished = false;
    if failure != CLOSED {
        // An exit diagnostic can arrive on stderr in the same poll as stdout
        // EOF. Give its independent drain a bounded chance to capture it.
        stderr_finished = timeout(STDERR_GRACE, &mut stderr).await.is_ok();
    }
    io.fail(failure);

    if !matches!(timeout_at(deadline, child.wait()).await, Ok(Ok(_))) {
        let _ = child.kill().await;
        let _ = child.wait().await;
    }
    workers.shutdown().await;
    if !stderr_finished && timeout(STDERR_GRACE, &mut stderr).await.is_err() {
        stderr.abort();
        let _ = stderr.await;
    }
}

impl ProcessIo {
    fn live(&self) -> bool {
        !self.stop.is_cancelled()
    }

    fn diagnostic(&self, failure: Failure) -> BridgeError {
        let tail = self
            .stderr
            .lock()
            .expect("MCP stderr poisoned")
            .sanitized(&self.secrets);
        let message = if tail.is_empty() {
            failure.1.to_owned()
        } else {
            format!("{} (stderr: {tail})", failure.1)
        };
        BridgeError::new(failure.0, message, false)
    }

    fn fail(&self, failure: Failure) {
        let error = self.diagnostic(failure);
        let pending = {
            let mut state = self.state.lock().expect("MCP requests poisoned");
            state.error = Some(error.clone());
            std::mem::take(&mut state.pending)
        };
        for (_, sender) in pending {
            let _ = sender.send(Err(error.clone()));
        }
        self.failed.cancel();
    }

    fn closed_error(&self) -> BridgeError {
        self.state
            .lock()
            .expect("MCP requests poisoned")
            .error
            .clone()
            .unwrap_or_else(|| BridgeError::new(CLOSED.0, CLOSED.1, false))
    }

    async fn wait_ready(&self) -> BridgeResult<()> {
        tokio::select! {
            biased;
            () = self.failed.cancelled() => Err(self.closed_error()),
            () = self.ready.cancelled() => Ok(()),
        }
    }

    async fn send(&self, frame: Vec<u8>) -> BridgeResult<()> {
        tokio::select! {
            biased;
            () = self.failed.cancelled() => Err(self.closed_error()),
            result = self.writer.send(frame) => match result {
                Ok(()) => Ok(()),
                Err(_) => {
                    self.failed.cancelled().await;
                    Err(self.closed_error())
                }
            },
        }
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
        let frame = serialize_json_line(
            &json!({"jsonrpc": "2.0", "id": id, "method": method, "params": params}),
            FRAME_LIMIT,
        )
        .map_err(|_| {
            BridgeError::new(
                ErrorCode::RequestTooLarge,
                "remote MCP request exceeds the frame limit",
                false,
            )
        })?;
        let (sender, response) = oneshot::channel();
        {
            let mut state = self.state.lock().expect("MCP requests poisoned");
            if let Some(error) = &state.error {
                return Err(error.clone());
            }
            state.pending.insert(id, sender);
        }
        let mut pending = PendingRequest {
            io: self,
            id,
            sent: false,
        };
        tokio::select! {
            biased;
            reply = async {
                self.send(frame).await?;
                pending.sent = true;
                response.await.unwrap_or_else(|_| Err(self.closed_error()))
            } => {
                pending.sent = false;
                reply
            },
            () = cancel.cancelled() => {
                pending.cancel("cancelled by bridge caller");
                Err(cancelled())
            },
            () = sleep(duration) => {
                pending.cancel("bridge request timed out");
                Err(BridgeError::new(ErrorCode::CommandTimeout, "remote MCP request timed out", false))
            },
        }
    }
}

struct PendingRequest<'a> {
    io: &'a ProcessIo,
    id: u64,
    sent: bool,
}

impl PendingRequest<'_> {
    fn cancel(&mut self, reason: &str) {
        let removed = self
            .io
            .state
            .lock()
            .expect("MCP requests poisoned")
            .pending
            .remove(&self.id);
        if self.sent && removed.is_some() {
            let frame = json!({
                "jsonrpc": "2.0",
                "method": "notifications/cancelled",
                "params": { "requestId": self.id, "reason": reason }
            });
            if let Ok(frame) = serialize_json_line(&frame, FRAME_LIMIT) {
                let _ = self.io.writer.try_send(frame);
            }
        }
        self.sent = false;
    }
}

impl Drop for PendingRequest<'_> {
    fn drop(&mut self) {
        self.cancel("bridge request ended");
    }
}

async fn write_stdin(
    mut stdin: ChildStdin,
    envelope: Vec<u8>,
    mut messages: mpsc::Receiver<Vec<u8>>,
    stop: CancellationToken,
) -> Failure {
    let result = tokio::select! {
        biased;
        () = stop.cancelled() => return CLOSED,
        result = async {
            if !envelope.is_empty() {
                stdin.write_all(&envelope).await?;
                stdin.flush().await?;
            }
            while let Some(frame) = messages.recv().await {
                stdin.write_all(&frame).await?;
                stdin.flush().await?;
            }
            Ok::<(), std::io::Error>(())
        } => result,
    };
    match result {
        Ok(()) => CLOSED,
        Err(_) => WRITE_ERROR,
    }
}

async fn read_stdout(stdout: ChildStdout, token: Option<String>, io: Arc<ProcessIo>) -> Failure {
    let mut frames = FrameReader::new(BufReader::new(stdout), FRAME_LIMIT);
    if let Some(token) = token {
        let mut ready = false;
        for _ in 0..PRE_READY_LINES {
            match frames.next_frame().await {
                Ok(FrameEvent::Frame(frame)) => {
                    if frame.strip_suffix(b"\r").unwrap_or(&frame) == token.as_bytes() {
                        ready = true;
                        break;
                    }
                }
                Ok(FrameEvent::Oversized) => continue,
                Ok(FrameEvent::PartialEof | FrameEvent::Eof) => {
                    return Failure(
                        ErrorCode::RemoteExit,
                        "remote MCP stdout closed before startup",
                    );
                }
                Err(_) => return READ_ERROR,
            }
        }
        if !ready {
            return Failure(
                ErrorCode::ProtocolError,
                "remote MCP ready token was not received",
            );
        }
    }
    io.ready.cancel();
    loop {
        let frame = match frames.next_frame().await {
            Ok(FrameEvent::Frame(frame)) => frame,
            Ok(FrameEvent::Oversized) => {
                return Failure(
                    ErrorCode::OutputLimit,
                    "remote MCP response exceeds the frame limit",
                );
            }
            Ok(FrameEvent::PartialEof) => {
                return Failure(
                    ErrorCode::ProtocolError,
                    "remote MCP stdout ended mid-frame",
                );
            }
            Ok(FrameEvent::Eof) => return EOF,
            Err(_) => return READ_ERROR,
        };
        let Ok(message) = parse_strict_json(frame.strip_suffix(b"\r").unwrap_or(&frame)) else {
            return Failure(ErrorCode::ProtocolError, "remote MCP sent invalid JSON");
        };
        match dispatch_message(message, &io).await {
            Ok(()) => {}
            Err(failure) => return failure,
        }
    }
}

async fn dispatch_message(message: Value, io: &ProcessIo) -> Result<(), Failure> {
    const INVALID: Failure = Failure(ErrorCode::ProtocolError, "remote MCP sent invalid JSON-RPC");
    let Value::Object(mut object) = message else {
        return Err(INVALID);
    };
    if object.get("jsonrpc").and_then(Value::as_str) != Some("2.0") {
        return Err(INVALID);
    }
    let id = object.remove("id");
    if let Some(method) = object.get("method") {
        let method = method.as_str().ok_or(INVALID)?;
        if let Some(id) = id {
            let id = RequestId::try_from(id).map_err(|_| INVALID)?;
            let reply = match method {
                "ping" => result_response(id, json!({})),
                _ => method_not_found_response(id),
            };
            let frame = serialize_json_line(&reply, FRAME_LIMIT).map_err(|_| INVALID)?;
            io.writer.send(frame).await.map_err(|_| WRITE_ERROR)?;
        } else if method == "notifications/tools/list_changed" {
            io.catalog_revision.fetch_add(1, Ordering::Release);
        }
        return Ok(());
    }
    let id = id.and_then(|id| id.as_u64()).ok_or(INVALID)?;
    let reply = match (object.remove("result"), object.remove("error")) {
        (Some(result), None) => Ok(result),
        (None, Some(error)) => {
            let code = error.get("code").and_then(Value::as_i64).ok_or(INVALID)?;
            Err(protocol_error(format!(
                "remote MCP request failed (JSON-RPC error {code})"
            )))
        }
        _ => return Err(INVALID),
    };
    let sender = io
        .state
        .lock()
        .expect("MCP requests poisoned")
        .pending
        .remove(&id);
    if let Some(sender) = sender {
        let _ = sender.send(reply);
    }
    Ok(())
}

struct Session {
    process: Arc<McpProcess>,
    context: RemoteContext,
    warnings: Vec<String>,
    instructions: Option<String>,
    tool_timeout_ms: Option<u64>,
    catalog: AsyncMutex<ToolCatalog>,
    tool_count: AtomicUsize,
}

struct SessionLease(Arc<Session>);

impl Session {
    fn acquire(self: &Arc<Self>) -> Option<SessionLease> {
        let mut state = self.process.io.state.lock().expect("MCP requests poisoned");
        if !self.process.io.live() {
            return None;
        }
        state.users += 1;
        state.last_used = Instant::now();
        Some(SessionLease(Arc::clone(self)))
    }

    fn expire_if_idle(&self, ttl: Duration) {
        let state = self.process.io.state.lock().expect("MCP requests poisoned");
        if state.users == 0 && state.last_used.elapsed() >= ttl {
            self.process.io.stop.cancel();
        }
    }

    async fn catalog(
        &self,
        refresh: bool,
        cancel: &CancellationToken,
    ) -> BridgeResult<tokio::sync::MutexGuard<'_, ToolCatalog>> {
        let mut catalog = tokio::select! {
            biased;
            () = cancel.cancelled() => return Err(cancelled()),
            catalog = self.catalog.lock() => catalog,
        };
        let io = &self.process.io;
        if !io.live() {
            io.failed.cancelled().await;
            return Err(io.closed_error());
        }
        if refresh || catalog.revision != io.catalog_revision.load(Ordering::Acquire) {
            let updated = fetch_tools(io, cancel).await?;
            self.tool_count
                .store(updated.tools.len(), Ordering::Relaxed);
            *catalog = updated;
        }
        Ok(catalog)
    }
}

impl Drop for SessionLease {
    fn drop(&mut self) {
        let mut state = self
            .0
            .process
            .io
            .state
            .lock()
            .expect("MCP requests poisoned");
        state.users -= 1;
        state.last_used = Instant::now();
    }
}

struct ToolCatalog {
    tools: BTreeMap<String, RemoteMcpToolSchema>,
    revision: u64,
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

async fn initialize(
    io: &ProcessIo,
    cancel: &CancellationToken,
) -> BridgeResult<(Option<String>, ToolCatalog)> {
    io.wait_ready().await?;
    let duration = Duration::from_millis(TOOL_TIMEOUT_MS);
    let initialized = io
        .request(
            "initialize",
            json!({
                "protocolVersion": "2025-11-25",
                "capabilities": {},
                "clientInfo": { "name": "codex-ssh-bridge", "version": env!("CARGO_PKG_VERSION") }
            }),
            cancel,
            duration,
        )
        .await?;
    if initialized
        .get("protocolVersion")
        .and_then(Value::as_str)
        .is_none_or(str::is_empty)
    {
        return Err(protocol_error(
            "remote MCP initialize response lacks a protocol version",
        ));
    }
    let instructions = initialized
        .get("instructions")
        .and_then(Value::as_str)
        .map(str::to_owned);
    let notification = serialize_json_line(
        &json!({"jsonrpc":"2.0", "method":"notifications/initialized"}),
        FRAME_LIMIT,
    )
    .expect("the initialized notification fits the frame limit");
    io.send(notification).await?;
    let catalog = fetch_tools(io, cancel).await?;
    Ok((instructions, catalog))
}

async fn fetch_tools(io: &ProcessIo, cancel: &CancellationToken) -> BridgeResult<ToolCatalog> {
    // Record the generation at the beginning so a notification during
    // pagination still invalidates the completed catalog.
    let revision = io.catalog_revision.load(Ordering::Acquire);
    let mut tools = BTreeMap::new();
    let mut tool_count = 0;
    let mut cursors = HashSet::new();
    let mut params = json!({});
    for _ in 0..MAX_TOOL_PAGES {
        let result = io
            .request(
                "tools/list",
                params,
                cancel,
                Duration::from_millis(TOOL_TIMEOUT_MS),
            )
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
            return Ok(ToolCatalog { tools, revision });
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

pub(super) struct RemoteMcpManager {
    registry: Arc<Registry>,
    stop: CancellationToken,
    idle_timeout: Duration,
    shutdown_lock: AsyncMutex<()>,
}

impl Default for RemoteMcpManager {
    fn default() -> Self {
        Self::with_idle_timeout(IDLE_TIMEOUT)
    }
}

impl RemoteMcpManager {
    pub(super) fn with_idle_timeout(idle_timeout: Duration) -> Self {
        Self {
            registry: Arc::default(),
            stop: CancellationToken::new(),
            idle_timeout,
            shutdown_lock: AsyncMutex::new(()),
        }
    }

    async fn get_or_start<F, Fut>(
        &self,
        key: &SessionKey,
        cancel: &CancellationToken,
        launch: F,
    ) -> BridgeResult<SessionLease>
    where
        F: FnOnce() -> Fut,
        Fut: Future<Output = BridgeResult<Launch>>,
    {
        let startup = {
            let mut manager = self.registry.lock().expect("MCP registry poisoned");
            if self.stop.is_cancelled() {
                return Err(cancelled());
            }
            if manager.reaper.is_none() {
                manager.reaper = Some(tokio::spawn(reap_idle(
                    Arc::downgrade(&self.registry),
                    self.stop.clone(),
                    self.idle_timeout,
                )));
            }
            Arc::clone(&manager.slots.entry(key.clone()).or_default().startup)
        };
        let _startup = tokio::select! {
            biased;
            () = cancel.cancelled() => return Err(cancelled()),
            () = self.stop.cancelled() => return Err(cancelled()),
            guard = startup.lock() => guard,
        };
        let previous = {
            let manager = self.registry.lock().expect("MCP registry poisoned");
            let slot = &manager.slots[key];
            if let Some(session) = slot.session.as_ref().and_then(Session::acquire) {
                return Ok(session);
            }
            slot.process.clone()
        };
        if let Some(process) = previous {
            process.close().await;
        }

        let Launch {
            process,
            context,
            warnings,
            startup_timeout_ms,
            tool_timeout_ms,
        } = tokio::select! {
            biased;
            () = cancel.cancelled() => return Err(cancelled()),
            () = self.stop.cancelled() => return Err(cancelled()),
            result = launch() => result?,
        };
        let process = {
            let mut manager = self.registry.lock().expect("MCP registry poisoned");
            let process = Arc::new(McpProcess::spawn(
                process,
                Arc::downgrade(&self.registry),
                key.clone(),
            )?);
            manager
                .slots
                .get_mut(key)
                .expect("MCP startup slot present")
                .process = Some(Arc::clone(&process));
            process
        };
        // A dropped startup closes its unpublished process. The registry and
        // supervisor track it through cleanup while the next starter waits.
        let startup_cleanup = process.io.stop.clone().drop_guard();
        let initialized = tokio::select! {
            biased;
            result = timeout(
                Duration::from_millis(startup_timeout_ms.unwrap_or(STARTUP_TIMEOUT_MS)),
                initialize(&process.io, cancel),
            ) => result.unwrap_or_else(|_| Err(process.io.diagnostic(STARTUP_TIMEOUT))),
            () = cancel.cancelled() => Err(cancelled()),
            () = self.stop.cancelled() => Err(cancelled()),
        };
        let (instructions, catalog) = match initialized {
            Ok(initialized) => initialized,
            Err(error) => {
                process.close().await;
                return Err(attach_remote_context(error, &context));
            }
        };
        let tool_count = AtomicUsize::new(catalog.tools.len());
        let session = Arc::new(Session {
            process,
            context,
            warnings,
            instructions,
            tool_timeout_ms,
            catalog: AsyncMutex::new(catalog),
            tool_count,
        });
        let lease = {
            let mut manager = self.registry.lock().expect("MCP registry poisoned");
            let lease = if self.stop.is_cancelled() {
                None
            } else {
                session.acquire()
            };
            if lease.is_some() {
                manager
                    .slots
                    .get_mut(key)
                    .expect("MCP startup slot present")
                    .session = Some(Arc::clone(&session));
            }
            lease
        };
        let _stop = startup_cleanup.disarm();
        match lease {
            Some(lease) => Ok(lease),
            None => {
                session.process.close().await;
                let error = if self.stop.is_cancelled() {
                    cancelled()
                } else {
                    session.process.io.closed_error()
                };
                Err(attach_remote_context(error, &session.context))
            }
        }
    }

    fn tool_count(&self, host: &str, server: &str) -> Option<usize> {
        self.registry
            .lock()
            .expect("MCP registry poisoned")
            .slots
            .get(&(host.to_owned(), server.to_owned()))
            .and_then(|slot| slot.session.as_ref())
            .filter(|session| session.process.io.live())
            .map(|session| session.tool_count.load(Ordering::Relaxed))
    }

    async fn close(&self, host: &str, server: Option<&str>) -> Vec<String> {
        let slots: Vec<_> = self
            .registry
            .lock()
            .expect("MCP registry poisoned")
            .slots
            .iter()
            .filter(|((alias, name), _)| {
                alias == host && server.is_none_or(|server| name == server)
            })
            .map(|(key, slot)| (key.clone(), Arc::clone(&slot.startup)))
            .collect();
        let mut closed = Vec::new();
        for (key, startup) in slots {
            let _guard = startup.lock().await;
            let process = self
                .registry
                .lock()
                .expect("MCP registry poisoned")
                .slots
                .get(&key)
                .and_then(|slot| slot.process.clone());
            if let Some(process) = process {
                if process.io.live() {
                    closed.push(key.1);
                }
                process.close().await;
            }
        }
        closed.sort_unstable();
        closed
    }

    pub(super) async fn shutdown(&self) {
        let _shutdown = self.shutdown_lock.lock().await;
        self.stop.cancel();
        let startups: Vec<_> = {
            let manager = self.registry.lock().expect("MCP registry poisoned");
            manager
                .slots
                .values()
                .map(|slot| {
                    if let Some(process) = &slot.process {
                        process.io.stop.cancel();
                    }
                    Arc::clone(&slot.startup)
                })
                .collect()
        };
        for startup in startups {
            drop(startup.lock().await);
        }
        let (processes, reaper) = {
            let mut manager = self.registry.lock().expect("MCP registry poisoned");
            let processes: Vec<_> = manager
                .slots
                .values()
                .filter_map(|slot| slot.process.clone())
                .collect();
            (processes, manager.reaper.take())
        };
        for process in processes {
            process.close().await;
        }
        if let Some(reaper) = reaper {
            let _ = reaper.await;
        }
    }
}

impl Drop for RemoteMcpManager {
    fn drop(&mut self) {
        self.stop.cancel();
        let manager = self.registry.lock().expect("MCP registry poisoned");
        for process in manager
            .slots
            .values()
            .filter_map(|slot| slot.process.as_ref())
        {
            process.io.stop.cancel();
        }
    }
}

async fn reap_idle(registry: Weak<Registry>, stop: CancellationToken, ttl: Duration) {
    let interval = ttl
        .min(Duration::from_secs(60))
        .max(Duration::from_millis(1));
    loop {
        tokio::select! {
            biased;
            () = stop.cancelled() => return,
            () = sleep(interval) => {}
        }
        let Some(registry) = registry.upgrade() else {
            return;
        };
        let mut manager = registry.lock().expect("MCP registry poisoned");
        manager.slots.retain(|_, slot| {
            if let Some(session) = &slot.session {
                session.expire_if_idle(ttl);
            }
            slot.process.is_some() || Arc::strong_count(&slot.startup) > 1
        });
    }
}

async fn launch_remote(
    bridge: &RemoteBridge,
    host: &str,
    server: &str,
    cwd: Option<&str>,
    cancel: &CancellationToken,
) -> BridgeResult<Launch> {
    let mcp_config::DiscoveredMcpConfig {
        mut context,
        servers,
        warnings,
    } = mcp_config::discover(bridge, host, cwd, cancel.clone()).await?;
    let server = servers.get(server).ok_or_else(|| {
        BridgeError::new(
            ErrorCode::NotFound,
            "remote MCP server was not found in the discovered configuration",
            false,
        )
    });
    let result = async {
        let server = server?;
        if server.transport != RemoteMcpTransportKind::Stdio {
            return Err(BridgeError::invalid_argument(
                "remote MCP supports stdio servers. For a localhost HTTP or SSE endpoint, use remote_forward_port.",
            ));
        }
        let bootstrap = Bootstrap::new(server, cwd)?;
        let command = format!("exec sh -c {}", shell_word(BOOTSTRAP)?);
        let transport = bridge.runner.prepare_forward_transport(host, cancel).await?;
        context.physical_root = transport.physical_root().to_owned();
        let child = transport.spawn_command(&command)?;
        let secrets = server
            .env
            .values()
            .filter(|value| value.len() >= 4)
            .cloned()
            .collect();
        Ok((
            ProcessLaunch { child, bootstrap: Some(bootstrap), secrets, transport: Some(transport) },
            server.startup_timeout_ms,
            server.tool_timeout_ms,
        ))
    }.await;
    let (process, startup_timeout_ms, tool_timeout_ms) =
        result.map_err(|error| attach_remote_context(error, &context))?;
    Ok(Launch {
        process,
        context,
        warnings,
        startup_timeout_ms,
        tool_timeout_ms,
    })
}

fn protocol_error(message: impl Into<String>) -> BridgeError {
    BridgeError::new(ErrorCode::ProtocolError, message, false)
}

fn cancelled() -> BridgeError {
    BridgeError::new(ErrorCode::Cancelled, "remote MCP request cancelled", false)
}

fn validate_text(value: &str, field: &str, max: usize) -> BridgeResult<()> {
    if !(1..=max).contains(&value.chars().count()) || value.contains('\0') {
        return Err(BridgeError::invalid_argument(format!(
            "{field} must contain 1 to {max} characters and be free of NUL bytes"
        )));
    }
    Ok(())
}

fn validate_name(value: &str, field: &str, max: usize) -> BridgeResult<()> {
    if value.chars().any(char::is_control) {
        return Err(BridgeError::invalid_argument(format!(
            "{field} must be free of control characters"
        )));
    }
    validate_text(value, field, max)
}

fn validate_cwd(cwd: Option<&str>) -> BridgeResult<()> {
    if let Some(cwd) = cwd {
        validate_path(cwd)?;
        if !cwd.starts_with('/') {
            return Err(absolute_path_required());
        }
    }
    Ok(())
}

pub(super) async fn list(
    bridge: &RemoteBridge,
    request: RemoteMcpListRequest,
    cancel: CancellationToken,
) -> BridgeResult<RemoteMcpListResult> {
    let RemoteMcpListRequest {
        host,
        cwd,
        server,
        query,
        tools,
        refresh,
    } = request;
    validate_cwd(cwd.as_deref())?;
    let Some(server) = server else {
        if query.is_some() || tools.is_some() || refresh {
            return Err(BridgeError::invalid_argument(
                "query, tools, and refresh require server",
            ));
        }
        let config = mcp_config::discover(bridge, &host, cwd.as_deref(), cancel).await?;
        let servers = config
            .servers
            .into_values()
            .map(|server| {
                let tool_count = bridge.mcp_sessions.tool_count(&host, &server.name);
                RemoteMcpServerSummary {
                    name: server.name,
                    transport: server.transport,
                    supported: server.transport == RemoteMcpTransportKind::Stdio,
                    source: server.source,
                    state: if tool_count.is_some() {
                        "running"
                    } else {
                        "stopped"
                    },
                    tool_count,
                }
            })
            .collect();
        return Ok(RemoteMcpListResult {
            context: config.context,
            output: RemoteMcpListOutput::Servers {
                host,
                servers,
                warnings: config.warnings,
            },
        });
    };
    validate_name(&server, "server", 128)?;
    if let Some(query) = &query {
        validate_text(query, "query", 256)?;
    }
    if let Some(tools) = &tools {
        if !(1..=32).contains(&tools.len()) {
            return Err(BridgeError::invalid_argument(
                "tools must contain 1 to 32 names",
            ));
        }
        for tool in tools {
            validate_text(tool, "tool name", 256)?;
        }
    }

    let key = (host.clone(), server.clone());
    let lease = bridge
        .mcp_sessions
        .get_or_start(&key, &cancel, || {
            launch_remote(bridge, &host, &server, cwd.as_deref(), &cancel)
        })
        .await?;
    let session = &lease.0;
    let catalog = session
        .catalog(refresh, &cancel)
        .await
        .map_err(|error| attach_remote_context(error, &session.context))?;
    let instructions = session.instructions.clone();
    let warnings = session.warnings.clone();
    let output = if let Some(requested) = tools {
        let mut tools = Vec::new();
        let mut missing_tools = Vec::new();
        for name in requested {
            if let Some(tool) = catalog.tools.get(&name) {
                tools.push(tool.clone());
            } else {
                missing_tools.push(name);
            }
        }
        RemoteMcpListOutput::Schemas {
            host,
            server,
            instructions,
            tools,
            missing_tools,
            warnings,
        }
    } else {
        let query = query.map(|query| query.to_lowercase());
        let tools = catalog
            .tools
            .values()
            .filter(|tool| {
                query.as_ref().is_none_or(|query| {
                    tool.name.to_lowercase().contains(query)
                        || tool.description.to_lowercase().contains(query)
                })
            })
            .map(|tool| RemoteMcpToolSummary {
                name: tool.name.clone(),
                title: tool.title.clone(),
                description: tool.description.clone(),
            })
            .collect();
        RemoteMcpListOutput::Tools {
            host,
            server,
            instructions,
            total_tools: catalog.tools.len(),
            tools,
            warnings,
        }
    };
    Ok(RemoteMcpListResult {
        context: session.context.clone(),
        output,
    })
}

pub(super) async fn call(
    bridge: &RemoteBridge,
    request: RemoteMcpCallRequest,
    cancel: CancellationToken,
) -> BridgeResult<RemoteMcpCallResult> {
    let RemoteMcpCallRequest {
        host,
        server,
        tool,
        arguments,
        cwd,
        timeout_ms,
    } = request;
    validate_name(&server, "server", 128)?;
    validate_name(&tool, "tool", 256)?;
    validate_cwd(cwd.as_deref())?;
    if timeout_ms.is_some_and(|timeout| !(1..=3_600_000).contains(&timeout)) {
        return Err(BridgeError::invalid_argument(
            "timeout_ms must be between 1 and 3600000",
        ));
    }
    if arguments
        .as_ref()
        .is_some_and(|arguments| !arguments.is_object())
    {
        return Err(BridgeError::invalid_argument(
            "arguments must be a JSON object",
        ));
    }
    let arguments = arguments.unwrap_or_else(|| json!({}));
    let key = (host.clone(), server.clone());
    let lease = bridge
        .mcp_sessions
        .get_or_start(&key, &cancel, || {
            launch_remote(bridge, &host, &server, cwd.as_deref(), &cancel)
        })
        .await?;
    let session = &lease.0;
    let duration = Duration::from_millis(
        timeout_ms
            .or(session.tool_timeout_ms)
            .unwrap_or(TOOL_TIMEOUT_MS),
    );
    let reply = session
        .process
        .io
        .request(
            "tools/call",
            json!({ "name": tool, "arguments": arguments }),
            &cancel,
            duration,
        )
        .await
        .map_err(|error| attach_remote_context(error, &session.context))?;
    let mut result = RemoteMcpCallResult {
        context: session.context.clone(),
        host,
        server,
        tool,
        text: String::new(),
        images: Vec::new(),
        structured_content: None,
        is_error: false,
    };
    parse_call_reply(&mut result, reply)
        .map_err(|error| attach_remote_context(error, &session.context))?;
    Ok(result)
}

fn parse_call_reply(result: &mut RemoteMcpCallResult, reply: Value) -> BridgeResult<()> {
    let Value::Object(mut reply) = reply else {
        return Err(protocol_error("remote MCP tools/call response is invalid"));
    };
    result.is_error = reply
        .get("isError")
        .and_then(Value::as_bool)
        .unwrap_or(false);
    result.structured_content = reply.remove("structuredContent");
    let Some(content) = reply.remove("content") else {
        return Ok(());
    };
    let Value::Array(blocks) = content else {
        return Err(protocol_error(
            "remote MCP tools/call content must be an array",
        ));
    };
    let mut text = Vec::new();
    for block in blocks {
        match block.get("type").and_then(Value::as_str) {
            Some("text") if block["text"].is_string() => {
                text.push(
                    block["text"]
                        .as_str()
                        .expect("validated text block")
                        .to_owned(),
                );
            }
            Some("image") => {
                let image = block
                    .get("mimeType")
                    .and_then(Value::as_str)
                    .zip(block.get("data").and_then(Value::as_str))
                    .filter(|(mime, data)| {
                        ["image/png", "image/jpeg", "image/webp", "image/gif"]
                            .iter()
                            .any(|allowed| mime.eq_ignore_ascii_case(allowed))
                            && !data.is_empty()
                            && STANDARD.decode(data).is_ok()
                    });
                if let Some((mime, data)) = image {
                    result.images.push(RemoteMcpImageBlock {
                        data: data.to_owned(),
                        mime_type: mime.to_owned(),
                    });
                } else {
                    text.push(block.to_string());
                }
            }
            _ => text.push(block.to_string()),
        }
    }
    result.text = text.join("\n");
    Ok(())
}

pub(super) async fn close(
    bridge: &RemoteBridge,
    request: RemoteMcpCloseRequest,
) -> BridgeResult<RemoteMcpCloseResult> {
    let RemoteMcpCloseRequest { host, server } = request;
    if let Some(server) = &server {
        validate_name(server, "server", 128)?;
    }
    let closed = bridge.mcp_sessions.close(&host, server.as_deref()).await;
    Ok(RemoteMcpCloseResult { host, closed })
}

#[cfg(all(test, unix))]
mod tests {
    use std::io::Write as _;
    use std::os::unix::fs::PermissionsExt;
    use std::process::Stdio;
    use std::sync::atomic::AtomicUsize;

    use tokio::process::Command;

    use super::*;
    use crate::remote::{ShellMetadata, ShellName};

    const TEST_TIMEOUT: Duration = Duration::from_secs(5);
    const MOCK: &str = r#"
import json, os, sys, time

mode = sys.argv[1]
changed = False
initialized = False
held = []
reversed_calls = []
crashing = []
cancellations = []

def send(message):
    sys.stdout.write(json.dumps({"jsonrpc": "2.0", **message}) + "\r\n")
    sys.stdout.flush()

def reply(id, result):
    send({"id": id, "result": result})

def notify(method, params):
    send({"method": method, "params": params})

def tool(name):
    return {"name": name, "description": "Describe " + name,
            "inputSchema": {"type": "object"}, "annotations": {"readOnlyHint": True}}

if mode == "flood":
    sys.stderr.write("first line\n" + ("x" * 255 + "\n") * 1200 + "flood-end\n")
    sys.stderr.flush()

for line in sys.stdin:
    frame = json.loads(line)
    method = frame.get("method")
    id = frame.get("id")
    params = frame.get("params", {})
    if method == "initialize":
        assert params["protocolVersion"] == "2025-11-25" and params["capabilities"] == {}
        assert params["clientInfo"]["name"] == "codex-ssh-bridge"
        assert params["clientInfo"]["version"]
        if mode == "server_requests":
            send({"id": "ping-1", "method": "ping"})
            send({"id": 1, "method": "sampling/createMessage"})
            answers = [json.loads(sys.stdin.readline()), json.loads(sys.stdin.readline())]
            assert answers == [
                {"jsonrpc": "2.0", "id": "ping-1", "result": {}},
                {"jsonrpc": "2.0", "id": 1,
                 "error": {"code": -32601, "message": "Method not found"}},
            ]
        reply(id, {"protocolVersion": "2025-06-18", "instructions": "hello from the mock"})
    elif method == "notifications/initialized":
        initialized = True
    elif method == "tools/list":
        assert initialized
        if mode == "cycle":
            reply(id, {"tools": [], "nextCursor": "same"})
        elif mode == "pagination" and not params.get("cursor"):
            reply(id, {"tools": [tool("first")], "nextCursor": "next"})
        elif mode == "pagination":
            assert params["cursor"] == "next"
            reply(id, {"tools": [tool("second")], "nextCursor": ""})
        else:
            reply(id, {"tools": [tool("new" if changed else "original")]})
    elif method == "tools/call":
        name = params["name"]
        if name == "hold":
            held.append(id)
        elif name == "reverse":
            reversed_calls.append((id, params["arguments"]["value"]))
            if len(reversed_calls) == 2:
                for call, value in reversed(reversed_calls):
                    reply(call, {"value": value})
        elif name == "crash":
            crashing.append(id)
            if len(crashing) == 2:
                sys.stderr.write("mock crash marker\nSECRET_TOKEN=private-secret\n")
                sys.stderr.flush()
                sys.exit(9)
        elif name == "change":
            changed = True
            notify("notifications/progress", {"progress": 1})
            notify("notifications/tools/list_changed", {})
            reply(id, {})
        elif name == "oversized":
            sys.stdout.write("x" * (16 * 1024 * 1024 + 1) + "\n")
            sys.stdout.flush()
        elif name == "malformed":
            sys.stdout.write('{"jsonrpc":"2.0","id":1,"id":2}\n')
            sys.stdout.flush()
        elif name == "echo":
            reply(id, {"pid": os.getpid(), "held": held, "cancelled": cancellations})
    elif method == "notifications/cancelled":
        cancellations.append(params)
    else:
        raise AssertionError(frame)

if mode == "ignore_eof":
    time.sleep(60)
"#;

    fn context() -> RemoteContext {
        RemoteContext {
            remote: true,
            host: "mock-host".into(),
            physical_root: "/".into(),
            shell: ShellMetadata {
                kind: ShellName::Sh,
                version: None,
                fallback: false,
            },
            helper_mode: None,
        }
    }

    fn key(server: &str) -> SessionKey {
        ("mock-host".into(), server.to_owned())
    }

    fn piped(command: &mut Command) -> &mut Command {
        command
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .kill_on_drop(true)
    }

    fn mock_launch(mode: &str) -> Launch {
        let child = piped(Command::new("python3").args(["-u", "-c", MOCK, mode]))
            .spawn()
            .expect("spawn local mock MCP server");
        Launch {
            process: ProcessLaunch {
                child,
                bootstrap: None,
                secrets: vec!["SECRET_TOKEN".into(), "private-secret".into()],
                transport: None,
            },
            context: context(),
            warnings: Vec::new(),
            startup_timeout_ms: Some(TEST_TIMEOUT.as_millis() as u64),
            tool_timeout_ms: None,
        }
    }

    async fn start(
        manager: &RemoteMcpManager,
        key: &SessionKey,
        mode: &str,
    ) -> BridgeResult<SessionLease> {
        manager
            .get_or_start(key, &CancellationToken::new(), || async {
                Ok(mock_launch(mode))
            })
            .await
    }

    async fn invoke(
        lease: &SessionLease,
        tool: &str,
        args: Value,
        cancel: &CancellationToken,
        duration: Duration,
    ) -> BridgeResult<Value> {
        lease
            .0
            .process
            .io
            .request(
                "tools/call",
                json!({ "name": tool, "arguments": args }),
                cancel,
                duration,
            )
            .await
    }

    async fn echo(lease: &SessionLease) -> Value {
        invoke(
            lease,
            "echo",
            json!({}),
            &CancellationToken::new(),
            TEST_TIMEOUT,
        )
        .await
        .unwrap()
    }

    fn pid_is_alive(pid: u64) -> bool {
        let pid = libc::pid_t::try_from(pid).unwrap();
        // SAFETY: signal zero checks process existence without sending a signal.
        unsafe { libc::kill(pid, 0) == 0 }
    }

    #[tokio::test]
    async fn handshake_paginates_and_rejects_cursor_cycles() {
        let manager = RemoteMcpManager::default();
        let lease = start(&manager, &key("paged"), "pagination").await.unwrap();
        assert_eq!(lease.0.instructions.as_deref(), Some("hello from the mock"));
        let catalog = lease
            .0
            .catalog(false, &CancellationToken::new())
            .await
            .unwrap();
        assert_eq!(
            catalog.tools.keys().map(String::as_str).collect::<Vec<_>>(),
            ["first", "second"]
        );
        assert_eq!(
            catalog.tools["second"].input_schema,
            json!({"type":"object"})
        );
        assert_eq!(
            catalog.tools["first"].annotations,
            Some(json!({"readOnlyHint":true}))
        );
        drop(catalog);
        let error = start(&manager, &key("cycle"), "cycle").await.err().unwrap();
        assert_eq!(error.code, ErrorCode::ProtocolError);
        assert!(error.message.contains("repeated"));
        assert_eq!(manager.tool_count("mock-host", "cycle"), None);
        manager.shutdown().await;
    }

    #[tokio::test]
    async fn server_requests_crlf_and_catalog_invalidation() {
        let manager = RemoteMcpManager::default();
        let lease = start(&manager, &key("notifications"), "server_requests")
            .await
            .unwrap();
        let cancel = CancellationToken::new();
        assert!(
            lease
                .0
                .catalog(false, &cancel)
                .await
                .unwrap()
                .tools
                .contains_key("original")
        );
        invoke(&lease, "change", json!({}), &cancel, TEST_TIMEOUT)
            .await
            .unwrap();
        let catalog = lease.0.catalog(false, &cancel).await.unwrap();
        assert!(catalog.tools.contains_key("new"));
        assert_eq!(catalog.revision, 1);
        drop(catalog);
        manager.shutdown().await;
    }

    #[tokio::test]
    async fn multiplexes_out_of_order_responses() {
        let manager = RemoteMcpManager::default();
        let lease = start(&manager, &key("reverse"), "default").await.unwrap();
        let cancel = CancellationToken::new();
        let (first, second) = tokio::join!(
            invoke(
                &lease,
                "reverse",
                json!({"value":"first"}),
                &cancel,
                TEST_TIMEOUT
            ),
            invoke(
                &lease,
                "reverse",
                json!({"value":"second"}),
                &cancel,
                TEST_TIMEOUT
            ),
        );
        assert_eq!(first.unwrap(), json!({"value":"first"}));
        assert_eq!(second.unwrap(), json!({"value":"second"}));
        manager.shutdown().await;
    }

    #[tokio::test]
    async fn stderr_flood_does_not_block_handshake_and_retains_bounded_tail() {
        let manager = RemoteMcpManager::default();
        let lease = start(&manager, &key("flood"), "flood").await.unwrap();
        timeout(TEST_TIMEOUT, async {
            loop {
                {
                    let tail = lease.0.process.io.stderr.lock().unwrap();
                    if tail.sanitized(&[]).ends_with("flood-end") {
                        assert_eq!(tail.bytes.len(), STDERR_LIMIT);
                        assert!(!tail.sanitized(&[]).contains("first line"));
                        break;
                    }
                }
                tokio::task::yield_now().await;
            }
        })
        .await
        .unwrap();
        manager.shutdown().await;
    }

    #[tokio::test]
    async fn cold_start_is_single_flight_and_all_callers_use_one_pid() {
        let manager = Arc::new(RemoteMcpManager::default());
        let spawns = Arc::new(AtomicUsize::new(0));
        let mut callers = JoinSet::new();
        for _ in 0..5 {
            let manager = Arc::clone(&manager);
            let spawns = Arc::clone(&spawns);
            callers.spawn(async move {
                let lease = manager
                    .get_or_start(&key("single-flight"), &CancellationToken::new(), || async {
                        spawns.fetch_add(1, Ordering::Relaxed);
                        Ok(mock_launch("default"))
                    })
                    .await
                    .unwrap();
                echo(&lease).await["pid"].as_u64().unwrap()
            });
        }
        let mut pids = HashSet::new();
        while let Some(pid) = callers.join_next().await {
            pids.insert(pid.unwrap());
        }
        assert_eq!(pids.len(), 1);
        assert_eq!(spawns.load(Ordering::Relaxed), 1);
        manager.shutdown().await;
    }

    #[tokio::test]
    async fn timeout_and_cancellation_deliver_notifications_without_restarting() {
        let manager = RemoteMcpManager::default();
        let lease = start(&manager, &key("cancel"), "default").await.unwrap();
        let pid = echo(&lease).await["pid"].clone();
        let cancel = CancellationToken::new();
        let (error, ()) = tokio::join!(
            invoke(&lease, "hold", json!({}), &cancel, TEST_TIMEOUT),
            async {
                // Wait until the mock confirms receipt of the blocked request.
                timeout(TEST_TIMEOUT, async {
                    loop {
                        if echo(&lease).await["held"].as_array().unwrap().len() == 1 {
                            break;
                        }
                        tokio::task::yield_now().await;
                    }
                })
                .await
                .unwrap();
                cancel.cancel();
            },
        );
        assert_eq!(error.unwrap_err().code, ErrorCode::Cancelled);
        let error = invoke(
            &lease,
            "hold",
            json!({}),
            &CancellationToken::new(),
            Duration::from_millis(100),
        )
        .await
        .unwrap_err();
        assert_eq!(error.code, ErrorCode::CommandTimeout);
        let status = echo(&lease).await;
        assert_eq!(status["pid"], pid);
        assert_eq!(status["held"].as_array().unwrap().len(), 2);
        assert_eq!(status["cancelled"][0]["requestId"], status["held"][0]);
        assert_eq!(status["cancelled"][1]["requestId"], status["held"][1]);
        assert_eq!(
            status["cancelled"][0]["reason"],
            "cancelled by bridge caller"
        );
        assert_eq!(status["cancelled"][1]["reason"], "bridge request timed out");
        assert!(lease.0.process.io.state.lock().unwrap().pending.is_empty());
        manager.shutdown().await;
    }

    #[tokio::test]
    async fn crash_fails_all_calls_with_redacted_stderr_and_allows_fresh_start() {
        let manager = RemoteMcpManager::default();
        let key = key("crashing");
        let first = start(&manager, &key, "default").await.unwrap();
        let pid = echo(&first).await["pid"].as_u64().unwrap();
        let cancel = CancellationToken::new();
        let (one, two) = timeout(TEST_TIMEOUT, async {
            tokio::join!(
                invoke(&first, "crash", json!({}), &cancel, TEST_TIMEOUT),
                invoke(&first, "crash", json!({}), &cancel, TEST_TIMEOUT),
            )
        })
        .await
        .unwrap();
        for error in [one.unwrap_err(), two.unwrap_err()] {
            assert_eq!(error.code, ErrorCode::RemoteExit);
            assert!(error.message.contains("mock crash marker"));
            assert!(error.message.contains("[redacted]=[redacted]"));
            assert!(!error.message.contains("SECRET_TOKEN"));
            assert!(!error.message.contains("private-secret"));
        }
        assert_eq!(manager.tool_count("mock-host", "crashing"), None);
        first.0.process.close().await;
        assert!(
            manager.registry.lock().unwrap().slots[&key]
                .process
                .is_none()
        );
        assert!(!pid_is_alive(pid));
        let second = start(&manager, &key, "default").await.unwrap();
        assert_ne!(echo(&second).await["pid"], pid);
        manager.shutdown().await;
    }

    #[tokio::test]
    async fn rejects_oversized_and_malformed_frames() {
        let manager = RemoteMcpManager::default();
        for (tool, code) in [
            ("oversized", ErrorCode::OutputLimit),
            ("malformed", ErrorCode::ProtocolError),
        ] {
            let lease = start(&manager, &key(tool), "default").await.unwrap();
            let error = invoke(
                &lease,
                tool,
                json!({}),
                &CancellationToken::new(),
                TEST_TIMEOUT,
            )
            .await
            .unwrap_err();
            assert_eq!(error.code, code);
        }
        manager.shutdown().await;
    }

    #[test]
    fn parses_text_images_structured_content_and_other_blocks() {
        let mut result = RemoteMcpCallResult {
            context: context(),
            host: "mock-host".into(),
            server: "local".into(),
            tool: "image".into(),
            text: String::new(),
            images: Vec::new(),
            structured_content: None,
            is_error: false,
        };
        let other = json!({"type":"resource_link","uri":"file:///test","name":"test"});
        let invalid_image = json!({"type":"image","data":"invalid!","mimeType":"image/png"});
        parse_call_reply(
            &mut result,
            json!({
                "isError": true,
                "structuredContent": {"count":2},
                "content": [
                    {"type":"text","text":"A"},
                    {"type":"image","data":"iVBORw0KGgo=","mimeType":"image/png"},
                    other, invalid_image,
                    {"type":"text","text":"B"}
                ]
            }),
        )
        .unwrap();
        assert!(result.is_error);
        assert_eq!(result.structured_content, Some(json!({"count":2})));
        assert_eq!(
            result.images,
            [RemoteMcpImageBlock {
                data: "iVBORw0KGgo=".into(),
                mime_type: "image/png".into(),
            }]
        );
        assert_eq!(result.text, format!("A\n{other}\n{invalid_image}\nB"));
    }

    #[tokio::test]
    async fn idle_eviction_explicit_close_and_shutdown_reap_children() {
        let idle_manager = RemoteMcpManager::with_idle_timeout(Duration::from_millis(40));
        let idle = start(&idle_manager, &key("idle"), "default").await.unwrap();
        let idle_pid = echo(&idle).await["pid"].as_u64().unwrap();
        let idle_io = Arc::clone(&idle.0.process.io);
        sleep(Duration::from_millis(90)).await;
        assert!(idle_io.live(), "active lease protects against idle reaping");
        drop(idle);
        timeout(TEST_TIMEOUT, idle_io.failed.cancelled())
            .await
            .unwrap();
        idle_manager.shutdown().await;
        assert!(!pid_is_alive(idle_pid));

        let manager = RemoteMcpManager::default();
        let z = start(&manager, &key("z"), "ignore_eof").await.unwrap();
        let a = start(&manager, &key("a"), "default").await.unwrap();
        let a_pid = echo(&a).await["pid"].as_u64().unwrap();
        let z_pid = echo(&z).await["pid"].as_u64().unwrap();
        assert_eq!(manager.close("mock-host", None).await, ["a", "z"]);
        assert!(manager.close("mock-host", Some("a")).await.is_empty());
        assert!(!pid_is_alive(a_pid));
        assert!(!pid_is_alive(z_pid));
        let final_session = start(&manager, &key("final"), "ignore_eof").await.unwrap();
        let final_pid = echo(&final_session).await["pid"].as_u64().unwrap();
        manager.shutdown().await;
        assert!(!pid_is_alive(final_pid));
        assert!(manager.registry.lock().unwrap().reaper.is_none());
    }

    fn bootstrap_config(command: String, args: Vec<String>) -> DiscoveredMcpServer {
        DiscoveredMcpServer {
            name: "bootstrap".into(),
            transport: RemoteMcpTransportKind::Stdio,
            source: "test".into(),
            command: Some(command),
            args,
            env: BTreeMap::new(),
            cwd: None,
            startup_timeout_ms: None,
            tool_timeout_ms: None,
        }
    }

    #[tokio::test]
    async fn launch_envelope_round_trips_octal_and_keeps_banners_out_of_protocol() {
        let temp = tempfile::tempdir().unwrap();
        let cwd = temp.path().join("project space 'é'\n");
        std::fs::create_dir(&cwd).unwrap();
        let login_shell = temp.path().join("login shell");
        std::fs::write(
            &login_shell,
            "#!/bin/sh\nprintf 'login banner\\n'\nexport PATH=/login/path\nexec /bin/sh -c \"$2\"\n",
        ).unwrap();
        std::fs::set_permissions(&login_shell, std::fs::Permissions::from_mode(0o700)).unwrap();
        let command = temp.path().join("mock MCP");
        let mut script = std::fs::File::create(&command).unwrap();
        script
            .write_all(b"#!/bin/sh\nexec /usr/bin/env python3 -u -c \"$1\" \"$2\" \"$3\"\n")
            .unwrap();
        drop(script);
        std::fs::set_permissions(&command, std::fs::Permissions::from_mode(0o700)).unwrap();
        let special = "space 'quotes' \" $PATH\\ λ\n\n";
        let environment = format!("environment {special}");
        let script = r#"
import json, os, sys
if sys.platform.startswith("linux"):
    assert all(os.environ["SPECIAL"].encode() not in arg
               for arg in open("/proc/self/cmdline", "rb").read().split(b"\0"))
for line in sys.stdin:
    m = json.loads(line)
    if m["method"] == "initialize":
        result = {"protocolVersion": "test"}
    elif m["method"] == "tools/list":
        result = {"tools": []}
    elif m["method"] == "tools/call":
        result = {"cwd": os.getcwd(), "secret": os.environ["SPECIAL"],
                  "empty": os.environ["EMPTY"], "args": sys.argv[1:],
                  "path": os.environ["PATH"]}
    else:
        continue
    print(json.dumps({"jsonrpc": "2.0", "id": m["id"], "result": result}), flush=True)
"#;
        let mut server = bootstrap_config(
            "~/mock MCP".into(),
            vec![script.into(), format!("argument {special}"), String::new()],
        );
        server.cwd = Some("~/project space 'é'\n".into());
        server
            .env
            .insert("HOME".into(), temp.path().to_str().unwrap().into());
        server.env.insert("EMPTY".into(), String::new());
        server.env.insert("SPECIAL".into(), environment.clone());
        // The executable needs python3 on PATH after the configured override.
        let path = std::env::var("PATH").unwrap();
        server.env.insert("PATH".into(), path.clone());
        let bootstrap = Bootstrap::new(&server, None).unwrap();
        assert!(
            !bootstrap
                .envelope
                .windows(environment.len())
                .any(|window| window == environment.as_bytes())
        );
        assert!(!BOOTSTRAP.contains(special));

        let manager = RemoteMcpManager::default();
        let lease = manager
            .get_or_start(&key("bootstrap"), &CancellationToken::new(), || async {
                let child = piped(
                    Command::new("sh")
                        .arg("-c")
                        .arg(format!(
                            "printf 'SSH banner\\n'\nexec sh -c {}",
                            shell_word(BOOTSTRAP).unwrap()
                        ))
                        .env("SHELL", &login_shell),
                )
                .spawn()
                .unwrap();
                Ok(Launch {
                    process: ProcessLaunch {
                        child,
                        bootstrap: Some(bootstrap),
                        secrets: vec![environment.clone()],
                        transport: None,
                    },
                    context: context(),
                    warnings: Vec::new(),
                    startup_timeout_ms: Some(TEST_TIMEOUT.as_millis() as u64),
                    tool_timeout_ms: None,
                })
            })
            .await
            .unwrap();
        let result = echo(&lease).await;
        assert_eq!(result["cwd"], cwd.canonicalize().unwrap().to_str().unwrap());
        assert_eq!(result["secret"], environment);
        assert_eq!(result["empty"], "");
        assert_eq!(result["args"], json!([format!("argument {special}"), ""]));
        assert_eq!(result["path"], path);
        {
            let tail = lease.0.process.io.stderr.lock().unwrap();
            assert!(tail.sanitized(&[]).contains("login banner"));
        }
        manager.shutdown().await;
    }

    #[tokio::test]
    async fn bootstrap_times_out_before_protocol_when_ready_token_is_missing() {
        let manager = RemoteMcpManager::default();
        let error = manager
            .get_or_start(&key("no-token"), &CancellationToken::new(), || async {
                let mut launch = mock_launch("flood");
                launch.startup_timeout_ms = Some(150);
                launch.process.bootstrap = Some(Bootstrap {
                    token: "never printed".into(),
                    envelope: Vec::new(),
                });
                Ok(launch)
            })
            .await
            .err()
            .unwrap();
        assert_eq!(error.code, ErrorCode::CommandTimeout);
        assert!(error.message.contains("remote MCP startup"));
        assert_eq!(manager.tool_count("mock-host", "no-token"), None);
        manager.shutdown().await;
    }

    #[test]
    fn rejects_secret_bearing_invalid_environment_keys_and_values() {
        let mut config = bootstrap_config("test".into(), Vec::new());
        config
            .env
            .insert("INVALID='private-secret'".into(), "value".into());
        let error = Bootstrap::new(&config, None).err().unwrap();
        assert_eq!(error.code, ErrorCode::InvalidConfig);
        assert!(!error.message.contains("private-secret"));
        config.env.clear();
        config
            .env
            .insert("SECRET".into(), "private-secret\0".into());
        let error = Bootstrap::new(&config, None).err().unwrap();
        assert_eq!(error.code, ErrorCode::InvalidConfig);
        assert!(!error.message.contains("private-secret"));
    }
}
