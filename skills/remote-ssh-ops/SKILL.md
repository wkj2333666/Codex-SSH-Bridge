---
name: remote-ssh-ops
description: Use when operating SSH aliases from local Codex for remote file discovery, bounded reads, patches, writes, commands, tests, logs, or connectivity troubleshooting without installing or authenticating Codex remotely.
---

# Remote SSH Ops

## Core boundary

Keep Codex, credentials, approvals, and the bridge on the local machine. Every path, file, process, and result from these tools is remote.

Use only aliases returned by `remote_hosts`. Never construct raw SSH commands or invent a hostname. The bridge owns host resolution, transport quoting, capability probes, limits, and shell selection.

`remote_hosts` returns `structuredContent.hosts` as an array of exact aliases
and repeats the same aliases as newline-delimited `content.text` for direct
reading. Use one exact returned alias and do not run configuration
troubleshooting or add hosts when either representation contains aliases. Only
an empty hosts array together with empty text means that no aliases were
discovered.

Successful text tools expose their model-readable result in
`structuredContent.output`; standard MCP clients receive the same bounded text
in `content.text`. Read `output` directly when present: it contains listings,
stat records, search matches, file bodies, write confirmations, retained
pages, or labeled stdout/stderr. The remaining structured fields carry only
state such as `exit_code`, `truncated`, `output_ref`, `next_offset`, and `eof`.

For seeing a remote PNG or JPEG, use `remote_view_image` rather than reading
Base64 chunks through `remote_run`. It returns native MCP image content, not
`structuredContent.output`. When the user asks to see the image, follow
[Showing a remote image](#showing-a-remote-image) to emit it into the chat;
a successful read alone does not ensure that the user sees a picture.
Default `detail:"high"` fits a 1536-pixel box; use `detail:"original"` when
original pixel dimensions matter.
The metadata reports original (orientation-corrected) and displayed dimensions.
Source transfers are internally chunked to temporary disk, independently of
text read limits; do not split them into multiple tool calls. Output/spool
quotas and the 16-megapixel decode limit still apply. Previews adapt to the
response budget; original mode reports an error rather than silently resizing.

The bridge keeps one local-owned persistent SSH session per configured alias and multiplexes independent requests over it. The first request resolves local SSH policy and probes capabilities. On a supported Linux host it verifies or installs a private mode-0700 helper under the remote account's `~/.local/share/codex-ssh-bridge/helpers/<bridge-version>/<target>/helper`; the helper process ends with the SSH session, while the verified file is reused after a bridge restart. Warm requests send one framed command with no per-request `ssh -G`, root observation, installation probe, hash, lock, or upload. Unsupported hosts and pre-request helper failures use the ordered temporary-helper then POSIX-dispatcher fallback. Transport mode remains internal diagnostic data. Each request still has its own process group, cwd, stdin, stdout, stderr, timeout, and cancellation state.
The selected dispatcher applies the absolute cwd, requested shell, and timeout
directly; the bridge does not insert an additional `sh` or GNU `timeout`
wrapper around the model's command.

Successful `remote_write` and `remote_apply_patch` calls may first update a
bounded in-memory edit cache. Later complete reads and edits in this task see
that latest local generation immediately. The bridge synchronizes within 30
seconds, after 16 KiB of edit payload, before `remote_run`, `remote_stat`,
`remote_list`, or `remote_search`, and once on clean MCP shutdown. Do not
manage generations or request extra synchronization during normal editing. If
the connection is interrupted or the bridge exits abnormally, a buffered write
may fail; when synchronization fails, the requested barrier command or
observation does not run. If the bridge reports uncertain buffered edits, call
`remote_edit_status` for facts. Use `remote_sync_edits` when preserving the
cached edit is intended, or `remote_discard_edits` when restoring observation
of the remote state is more important.

## Default workflow

1. Call `remote_hosts` with `{}`; select one exact alias from `structuredContent.hosts` or the equivalent newline-delimited `content.text`.
2. Discover narrowly with `remote_search`, then inspect the relevant files with `remote_read`. Use `remote_list` when the project location is unknown.
3. Group closely related edits into one logical change, then make each smallest justified change with `remote_apply_patch`. Use `remote_read` to inspect the latest cached generation. Do not use `remote_run` with `cat`, `sed`, `nl`, or `grep` merely to reread edited files. Inspect partial-progress fields before retrying any failed mutation.
4. Verify once with `remote_run` at a meaningful behavior boundary. Do not batch unrelated changes or postpone a required RED→GREEN verification. Read `output`, then check `exit_code`, truncation, mutation uncertainty, and process-continuation uncertainty when present.
5. When `truncated` is true and `output_ref` is present, page it with `remote_output_read` and read each page's `output`; do not rerun a command merely to recover omitted output.

## Remote skills and MCP servers

- Use `remote_skills` with the selected `host` to discover skill metadata. Pass an absolute remote `cwd` to include project skills, which take precedence over user skills with the same name. Use `query` to filter by name or description and `remote_read` to open the returned `SKILL.md` path.
- Use `remote_mcp_list` with `host` and an optional absolute `cwd` to discover configured stdio, Streamable HTTP, and Legacy SSE MCP servers without starting or connecting to them. Add `server` for a compact tool catalog, `query` to filter it, and `tools` with exact names to load only the schemas you need. Use `refresh: true` with `server` to refresh its catalog. Configured headers and environment values stay out of discovery output.
- Use `remote_mcp_call` with `host`, `server`, `tool`, and the schema's `arguments`. Keep the same project `cwd` when using a project server. Calls synchronize buffered edits and reuse the host's live session (stdio process, Streamable HTTP session, or Legacy SSE stream), preserving session state. Plain `http://` endpoints tunnel over SSH direct-TCP (`-W`) without extra remote utilities; `https://` endpoints use remote `curl` with headers passed over stdin. Page an `output_ref` with `remote_output_read`.
- Use `remote_mcp_close` with `host` and `server` when done, or pass just `host` to close all of its sessions. Repeated closes are safe. Use `remote_forward_port` when you also need direct local access to a remote loopback service.

## Showing a remote image

When the user asks to see a remote image in Codex, invoke `remote_view_image`
through code-mode and emit every returned image block with `image(block)` in
the same execution. A direct MCP call may show only a JSON tool card, even
when the model receives the image. Use this pattern after discovering the
exact host alias and absolute image path:

```javascript
const viewImageTool = ALL_TOOLS.find(t => t.name.endsWith("__remote_view_image"));
const result = await tools[viewImageTool.name]({host, path});
for (const block of result.content ?? []) {
  if (block.type === "image") image(block);
  else if (block.type === "text") text(block.text);
}
```

Do not use `text(result)`, `JSON.stringify(result)`, or a Base64 text dump to
present the image. A sentence such as "here is the image" does not display it.
If code-mode or image output is unavailable, state that the image could not
be displayed in this client instead of claiming it is visible. A remote path
is not a local image attachment and must not be passed to a local file viewer.

## Tool contract

- `remote_list`: `{host, path, depth?, include_hidden?, max_entries?}`; `path` must be an absolute remote path.
- `remote_stat`: `{host, paths:[...]}`; `paths` is plural.
- `remote_search`: `{host, query, path, globs?, max_results?, binary?}`; `path` must be absolute. `query` is a case-sensitive literal, not a regex. A glob without `/` matches basenames at any depth; a glob with `/` is relative to `path`. Use `globs`, not invented exclude or kind fields.
- `remote_read`: `{host, paths:[...], start_line?, max_lines?, max_bytes?}`; reads are line-based and bounded.
- `remote_view_image`: `{host, path, detail?:"high"|"original"}`; views a PNG or JPEG as native image content. `path` must be absolute.
- `remote_forward_port`: `{host, remote_port, local_port?}`; listen on the bridge machine's `127.0.0.1` and forward TCP to the selected host's `127.0.0.1:remote_port`. Omit `local_port` for automatic allocation.
- `remote_list_forwards`: `{}`; list forwards owned by this bridge process.
- `remote_close_forward`: `{forward_id}`; close one owned forward and its active connections. Repeated close returns `closed:false`.
- `remote_output_read`: `{output_ref, stream:"stdout"|"stderr", offset?, max_bytes?}`; do not add a host.
- `remote_edit_status`: `{host}`; inspects local buffered edit state without touching the remote host.
- `remote_sync_edits`: `{host}`; retries synchronization of buffered edits for one host.
- `remote_discard_edits`: `{host}`; discards local buffered or uncertain edits for one host.
- `remote_apply_patch`: `{host, patch}`; accepts one native Codex `*** Begin Patch` envelope with Add, Update, Delete, and `*** Move to:` operations. Sources and destinations must use absolute paths. Do not add a cwd or format field.
- `remote_write`: `{host, path, content, encoding, mode}`. Prefer patching. For replacement, supply the observed SHA-256 when available.
- `remote_run`: `{host, command, cwd, shell?, timeout_ms?, stdin?}`; `cwd` must be absolute. `command` is one shell command string. stdin is an object `{encoding:"utf8"|"base64", value}`.
- `remote_job_start`: `{host, command, cwd, shell?, timeout_ms?, stdin?, label?}`; starts a durable long-running command and returns its opaque `job_id`.
- `remote_job_status`: `{host, job_id}`; reads durable state and verified process identity.
- `remote_job_logs`: `{host, job_id, stdout_offset?, stderr_offset?, max_bytes?}`; reads bounded incremental stdout and stderr and returns the next offsets.
- `remote_job_cancel`: `{host, job_id}`; idempotently cancels the verified process group.
- `remote_job_list`: `{host, max_jobs?}`; lists newest summaries without command or stdin content.
- `remote_job_delete`: `{host, job_id}`; deletes retained files only after the job is terminal.

All schemas are closed. Follow the live schema if it differs from this quick reference.

## Shell and mutation safety

Omit `shell` (or set `shell:"bash"`) for the Bash default. Set `shell:"sh"` explicitly only when POSIX sh is intended, and use `shell:"login"` only when the account login environment is required. The selected value controls the actual shell on the remote host. There is no `auto` value and no silent Bash-to-sh fallback: if Bash is unavailable, the factual capability error reports `requested_shell` and `available_shells`; decide whether the command is POSIX-compatible before retrying with `shell:"sh"`.

Commands that use Bash-only syntax must request Bash explicitly (or rely on the omitted Bash default); the bridge never labels a POSIX `sh` execution as an implicit Bash fallback.

Requests are multiplexed over the host session. The bridge does not impose a host count, task window, global concurrency limit, or per-host concurrency limit. Buffered edits and filesystem barriers coordinate same-host visibility, but do not rely on ordering between otherwise concurrent calls. A timeout or cancellation targets only its request; if termination is not confirmed, that result reports that the remote process may continue while unrelated request IDs remain usable. Absolute paths are authoritative and are never derived from a Codex task ID or a previous request.

The account/forced login shell must be able to start the POSIX dispatcher. A failed dispatcher handshake is a hard error; never ask the bridge to silently fall back to a one-shot SSH command.

Treat `remote_run` as mutating even for apparently read-only commands. A timeout or cancellation can leave a remote process running; inspect the process-continuation flag and do not retry blindly. Obtain authorization for destructive or high-impact work.

remote_run remains synchronous. Use `remote_job_start` for an HTTP server,
viewer, training run, download, or other long-lived work; do not hand-roll
detachment with `&`, `nohup`, tmux, or inherited bridge pipes. A remote Job
survives the initiating MCP call, Codex task, bridge disconnect, and local
Desktop restart because its runner and records live on the server. It has no automatic restart after a remote reboot. Preserve the returned `job_id`; after
an interrupted start or control call, inspect `remote_job_status` or
`remote_job_list` and never submit the command again blindly.

When a shell parent exits while a descendant still owns a bridge pipe, the
bridge returns the parent result after a bounded drain grace and sets
the process-may-continue flag; later requests on that host remain usable.
This flag means the descendant may still be running, not that a mutation can be
retried safely. The stdout/stderr preview is only the bounded snapshot observed
before completion and may omit later service output. Keep the service PID/log
path from the command and manage it explicitly on the remote host.

## Viewing services behind another SSH host

If Codex and the bridge run on pi while a web service runs on tkmain, first
call `remote_forward_port` with `host:"tkmain"` and the service's port. The
returned `bridge_host`, `listen_address`, and `local_port` identify the listener
on pi. The desktop or mobile client must then forward that pi port to the
user's device. A URL using localhost always refers to the machine where it
is opened; do not present tkmain's localhost URL as already reachable on the
user's laptop or phone.

`state:"listening"` confirms the bridge listener; `target_reachable:null` means
the remote application has not been checked. Starting a forward does not
start the application. Inspect the application's existing status or use its
known health endpoint when needed. Report the actual selected local port,
especially when the requested remote and local ports differ.

Forwards persist across tool calls within the MCP process. Closing a forward
also closes its active TCP connections. MCP shutdown or process exit removes
the listeners; they do not persist across task or bridge restarts. The bridge
owns the SSH transport; do not launch ad hoc SSH tunnels through `remote_run`.
After an interrupted start, inspect `remote_list_forwards` before retrying.

## SSHFS

SSHFS is human-only, CLI-explicit, and not an Agent workspace. Never request a mount through MCP or treat a mounted path as local source. If the user explicitly wants browsing, direct them to the bridge CLI; continue builds, tests, Git, and services through `remote_run`.

Read [operations.md](references/operations.md) for setup, exact examples, retained output, SSHFS, or troubleshooting.
