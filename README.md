# Codex SSH Bridge

Use Codex on this local machine to inspect, edit, and run commands on SSH aliases from the local OpenSSH configuration without installing or signing in to Codex on those servers.

```text
local Codex
    │ local stdio MCP
    ▼
native Rust bridge
    │ local OpenSSH + local keys/agent/known_hosts
    ▼
remote sshd ── files, compilers, tests, services

optional, human-only: local SSHFS mount over SFTP
```

The bridge keeps one local-owned SSH session per alias. On supported Linux
architectures it installs a matching Rust helper under the remote account's
`~/.local/share/codex-ssh-bridge/helpers/<bridge-version>/<target>/helper`
with mode `0700`, then reuses that file for later bridge starts. The helper
process itself lives only as long as the SSH session; unsupported hosts and
startup-incompatible helpers fall back to the POSIX dispatcher. No Codex
binary, API key, plugin, daemon, or service is installed remotely.

## Why this design

| Approach | Strength | Problem for this use case | Role |
|---|---|---|---|
| Raw `ssh` | Universal and minimal | Leaves target selection, quoting, limits, shell detection, cancellation, and output handling to the Agent | Transport below the bridge |
| SSHFS | Convenient human browsing | Makes remote files look local while commands still run locally; adds FUSE/SFTP latency and reconnect semantics | Explicit optional CLI only |
| Native local MCP | Closed schemas, local SSH aliases, bounded I/O, shared policy, explicit Bash/sh choice | Non-interactive by design | Default Agent interface |

The bridge is Rust rather than a Bash program because strict MCP framing, bounded parsing, async concurrency, process-group cancellation, and spool quotas need one auditable state machine. Bash and POSIX sh remain supported as the *remote command shells*; Bash is the default and sh is always an explicit choice.

SSHFS is intentionally absent from the MCP tool list. This prevents an Agent from silently treating a FUSE path as a local workspace.

For long-running work, `remote_job_start` creates a durable remote Job and
returns an opaque ID used by `remote_job_status`, `remote_job_logs`,
`remote_job_cancel`, `remote_job_list`, and `remote_job_delete`. The short-lived
runner and records survive a Codex task, bridge disconnect, and local Desktop
restart; there is no remote daemon and no automatic restart after a remote
reboot. `remote_run` remains synchronous.

## Requirements

- Local Linux, macOS, or 64-bit Windows host with Rust 1.91.1 or newer to build the bridge.
- Local OpenSSH client at `/usr/bin/ssh` on Linux/macOS or the Windows OpenSSH client at `%SystemRoot%\System32\OpenSSH\ssh.exe`.
- Key-based or local-agent authentication and verified host keys.
- Remote `sshd`, a POSIX sh, a GNU- or BSD-compatible `stat`, and the ordinary utilities checked by `doctor`; Bash is optional. `shell=login` additionally needs an account shell that can be resolved through `getent passwd` or, when `getent` is absent, one unique readable `/etc/passwd` record.
- Optional local `sshfs` and `fusermount3` for the Linux-only human mount commands.
- Common Linux remote architectures use the bundled helper; new or unsupported hosts remain usable through the shell fallback. The local bridge binary must match the local host.

## Build and package locally

```bash
cargo build --release
./target/release/codex-ssh-bridge --help
```

There is no Python runtime or remote build step.

## CI and release builds

GitHub Actions runs formatting, Clippy, the full test suite, release builds,
and source-package checks. Release archives are published from version tags.

Release tags build three editions for each target. All share the remote helpers.

- Codex is the default build, packaged as `codex-ssh-bridge-<version>-<target>`.
- Antigravity uses Cargo's `antigravity` feature and is packaged as
  `codex-ssh-bridge-antigravity-<version>-<target>`. See the [Antigravity integration](integrations/antigravity/README.md).
- Claude Code uses Cargo's `claude-code` feature and is packaged as
  `codex-ssh-bridge-claude-code-<version>-<target>`. See the [Claude Code integration](integrations/claude-code/README.md).

The release tag must match the version in `Cargo.toml`; for example:

```bash
git tag v<version>
git push origin v<version>
```

The release workflow publishes binaries and SHA-256 files for:

- `x86_64-unknown-linux-gnu`
- `aarch64-unknown-linux-gnu`
- `armv7-unknown-linux-gnueabihf`
- `x86_64-unknown-linux-musl`
- `aarch64-unknown-linux-musl`
- `riscv64gc-unknown-linux-gnu`
- `powerpc64le-unknown-linux-gnu`
- `s390x-unknown-linux-gnu`
- `aarch64-apple-darwin`
- `x86_64-apple-darwin`
- `x86_64-pc-windows-msvc`

Linux and macOS use `.tar.gz`; Windows uses `.zip`. Each archive contains the
native bridge under `bin/`, the Skill and configuration
templates, and `remote-helpers/` with helpers for all six supported Linux
architectures: static musl helpers for `x86_64`, `aarch64`, and `armv7l`, plus
GNU-target helpers for `riscv64`, `ppc64le`, and `s390x`.
When a GNU helper cannot run because the remote loader or libc is incompatible,
the bridge reports the startup fallback and uses the POSIX dispatcher.
Keep that directory beside the bridge binary. The bridge probes `uname -s` and
`uname -m`, verifies the local helper length and SHA-256, and installs the
matching helper once per bridge-version/target on each remote account. A later
cold connection reports a persistent cache hit and uploads zero helper bytes;
warm requests do not probe, hash, lock, or upload. If persistent startup fails,
the fallback order is temporary helper, then POSIX dispatcher. For local
development or a custom package, set `CODEX_SSH_BRIDGE_HELPERS_DIR` to a
private directory containing files named by their Rust target triple.

The selected transport remains available to bridge diagnostics and profiling,
but is omitted from normal model-visible MCP results. To remove all installed
helper versions for one verified SSH account, run this explicitly (it is not
an automatic operation):

```bash
ssh ALIAS -- 'find ~/.local/share/codex-ssh-bridge/helpers -mindepth 1 -maxdepth 1 -type d -exec rm -rf -- {} +'
```

This deletes every bridge helper version for that account. Verify `ALIAS`
before running it; do not paste an unverified host name into the command.

Download the archive matching the local Codex host and extract it to a private
path. On Linux or macOS, run `bin/codex-ssh-bridge install --user --apply`; the
installer registers the stable local MCP path and links the Skill. On Windows,
register the absolute `bin\codex-ssh-bridge.exe` path with the single `mcp`
argument and copy `skills\remote-ssh-ops` into the local Codex Skills directory;
the Windows build intentionally does not mutate Codex installation state yet.

## Configure hosts

Define and manually verify aliases in local `~/.ssh/config`:

```sshconfig
Host devbox
  HostName devbox.example.com
  User deploy
  IdentityFile ~/.ssh/id_ed25519
  ForwardAgent no
```

```bash
ssh devbox
./target/release/codex-ssh-bridge doctor devbox
```

Future aliases are discovered automatically from `~/.ssh/config` (or
`%USERPROFILE%\.ssh\config` on Windows) and its
supported `Include` files. MCP operations do not use a configured root to
infer paths. The default local config is
`~/.config/codex-ssh-bridge/config.toml` on Unix and
`%APPDATA%\codex-ssh-bridge\config.toml` on Windows;
[config.example.toml](config.example.toml)
documents limits. It accepts configuration `version = 2` and contains only
global transport and bounded-I/O limits—never credentials.

On first use, the bridge validates the local SSH configuration and probes the
remote shell and utility capabilities. It reuses the connection for later
requests without repeating transport diagnostics in ordinary MCP output.
Writes and patches use expected hashes, no-follow checks, atomic replacement,
and explicit conflict or unknown-outcome reporting.

## Install for local Codex

Release archives contain the native Rust bridge, its Skill, and only the public
documentation needed by users. On Linux and macOS, run the packaged binary from
its extracted directory; installation is a dry-run until `--apply` is supplied:

```bash
./bin/codex-ssh-bridge install --user
./bin/codex-ssh-bridge install --user --apply
codex mcp get ssh-bridge --json
```

The installer verifies the extracted bundle, copies it atomically into
`~/.local/share/codex-ssh-bridge/<version>+release`, updates the stable
executable at `~/.local/bin/codex-ssh-bridge`, registers Codex against that
stable path, and links the Skill at `~/.codex/skills/remote-ssh-ops`. It can
migrate an older bridge-managed MCP entry, Skill symlink, or Skill copy, but
refuses unrelated files. Older bridge-managed release directories are pruned
only after the new MCP entry and Skill have been verified.

Start a new Codex task after installing or updating so the MCP and Skill
surfaces are reloaded. `.mcp.json.example` is a template for integrations that
do not use the installer; it is not a machine-specific configuration.

For a direct MCP entry, Codex can prompt only for tools not marked read-only:

```toml
[mcp_servers.ssh-bridge]
default_tools_approval_mode = "writes"
```

## Agent workflow

Invoke the Skill explicitly when useful:

```text
Use $remote-ssh-ops to inspect the devbox repository, patch the timeout bug, and run its focused tests.
Use $remote-ssh-ops to search devbox logs without downloading unbounded output.
```

The file and command MCP tools are:

| Read-oriented | Mutation/command |
|---|---|
| `remote_hosts`, `remote_list`, `remote_stat`, `remote_search`, `remote_read`, `remote_view_image`, `remote_output_read`, `remote_edit_status` | `remote_apply_patch`, `remote_write`, `remote_run`, `remote_sync_edits`, `remote_discard_edits` |
| `remote_list_forwards` | `remote_forward_port`, `remote_close_forward` |

The default flow is bounded search/read → Codex patch → remote verification.
Calls are synchronous. Normal results mirror familiar local tools: listings,
search matches, file bodies, and stdout/stderr are exposed as concise
`structuredContent.output`; matching `content.text` remains available to
standard MCP clients. Other structured fields contain only state such as
`exit_code`, truncation, or uncertain outcomes. The logical model-visible
text payload is capped at 32 KiB; oversized detail is retained under an opaque
`output_ref` and paged with
`remote_output_read`, so the Agent never needs to reconstruct transport logic.
Errors report factual codes and relevant state without prescribing an action.

`remote_view_image({"host":"devbox","path":"/absolute/image.jpg"})` returns
native MCP image content, with no Base64 text dump or duplicate image in
`structuredContent`. PNG and JPEG are detected by their contents, decoded and
validated locally, and returned over the existing persistent SSH transport.
The default `detail:"high"` fits a 1536-pixel box without upscaling;
`detail:"original"` preserves pixel dimensions. EXIF orientation is applied and
PNG transparency is retained. Metadata reports original and displayed sizes.
The source streams in transport chunks into a private temporary file and is
decoded from that file, independently of the 1 MiB text `max_read_bytes` limit.
Disk capture uses `max_output_bytes` (default 64 MiB, less 1025 bytes reserved
for status/growth detection) and the shared spool quota; files are cleaned up
after decoding or failure. Decoding is bounded to 16 megapixels and 128 MiB of
decoder allocations, with two concurrent decoders. The default preview shrinks
further if needed to fit the MCP frame budget; original mode errors if its
re-encoded pixels cannot fit, and never silently reduces dimensions. The tool
returns pixels, not a byte-identical download of the source container. Unsupported,
corrupt or over-budget images return an error, never a truncated image. No image
server, remote Python dependency, public URL, or extra SSH connection is needed.

To show the result to the user in Codex, call the tool through code-mode and
emit each returned image block with `image(block)` in the same execution.
Forward error text with `text(block.text)`. A direct MCP tool card may display
only the raw JSON, so a successful image read alone does not confirm that the
user can see it. See the Skill's [image display workflow](skills/remote-ssh-ops/SKILL.md#showing-a-remote-image).

All MCP file paths and `remote_run.cwd` are absolute remote paths. The bridge never derives them from a Codex task ID, SSH home, configured root, or previous request. `remote_apply_patch` accepts one native Codex `*** Begin Patch` envelope with Add, Update, Delete, and `*** Move to:` operations; every source and destination path embedded in the patch must be absolute. `remote_run` accepts one command string plus `shell: bash|sh|login`; omission means `bash`. Bash is never silently changed to sh: if Bash is unavailable, the capability error records that Bash was requested and which shells are available, leaving the next decision to the model. `login` resolves the account shell from NSS or `/etc/passwd`, never from `$SHELL`, and fails closed when it cannot do so safely. Inspect `exit_code`, warnings, truncation, mutation uncertainty, and process-continuation uncertainty when present.

Writes and patches use a bounded per-process in-memory write-back cache.
Complete cached reads and consecutive edits are local-memory operations after
the first guarded snapshot. Dirty edits synchronize within 30 seconds, after
16 KiB of edit payload, before commands and filesystem-wide observations, or
on clean MCP shutdown. An SSH interruption or abnormal bridge exit can lose an
unsynchronized edit; a failed synchronization prevents its barrier operation
from starting. If a host enters an uncertain edit state, inspect the local
cache with `remote_edit_status`, retry synchronization with `remote_sync_edits`,
or discard the local uncertain edits with `remote_discard_edits` before
observing the remote state again.

Operational requests use one persistent SSH session per alias and are
multiplexed without bridge-defined host or concurrency admission limits.
Requests remain bounded by frame, read, write, output, and spool limits and are cancellable;
mutations report conflicts or unknown outcomes and are never blindly retried.
The internally selected helper transport does not change command shell
selection (`bash` remains the default unless the caller explicitly requests
`sh` or `login`).

## Remote skills and MCP servers

Codex, Antigravity, and Claude Code can use skills and stdio, Streamable HTTP,
and Legacy SSE MCP servers already configured on the selected SSH host. Pass an
absolute remote `cwd` to include project skills and server configuration.

1. Use `remote_skills` to list skill metadata. Project skills take precedence
   over user skills with the same name. Filter with `query` and open a returned
   `SKILL.md` path with `remote_read`.
2. Use `remote_mcp_list` with `host` and optional `cwd` to discover configured
   stdio, Streamable HTTP, and Legacy SSE servers without starting or
   connecting to them. Add `server` to lazily load its compact tool catalog,
   and pass exact tool names in `tools` to retrieve just those input schemas.
3. Use `remote_mcp_call` with `host`, `server`, `tool`, and `arguments`. Keep the
   same `cwd` for a project server. Calls synchronize buffered edits and reuse
   the live session (stdio process, Streamable HTTP session, or Legacy SSE
   stream), so session state survives across calls. Page large text results
   with `remote_output_read` when they include an `output_ref`.
4. Use `remote_mcp_close` with `host` and `server` to end a session, or with
   `host` alone to end all of that host's sessions. Repeated closes are safe.

Plain `http://` MCP endpoints connect through OpenSSH direct-TCP (`-W`) over
the host's persistent SSH session with no extra remote utilities; `https://`
endpoints use remote `curl` with headers and request bodies passed over stdin
so secrets stay out of command lines and temporary files. Server environment
values and headers stay out of discovery results. Use `remote_forward_port`
when you also need direct local access to a remote loopback service.

## Port forwarding

`remote_forward_port({"host":"tkmain","remote_port":9860,"local_port":9860})`
listens on `127.0.0.1:9860` on the machine running the bridge and sends TCP
traffic to `127.0.0.1:9860` on tkmain over SSH. Omit `local_port` to allocate a
free port; a requested port that is occupied returns an error. Results identify
`bridge_host`, `listen_scope:"bridge_host"`, both endpoints, and `forward_id`.

For a laptop connected to Codex on pi, this supplies the pi-to-tkmain leg.
Forward the returned pi port through the desktop client's existing SSH
connection to view it from the laptop or phone. A tkmain localhost URL alone
does not establish either forwarding leg. `state:"listening"` confirms only
the local listener; `target_reachable:null` means application reachability has
not been checked. The tool does not start the application.

`remote_list_forwards({})` lists owned listeners. Close a listener and its active
connections with `remote_close_forward({"forward_id":"forward-1"})`.
Listeners survive tool-call completion but end on MCP shutdown or bridge exit.
They are bound only to IPv4 loopback and target only the SSH host's IPv4
loopback. Binary TCP data streams through OpenSSH direct-TCP channels, reusing
the private master on Linux/macOS; Windows OpenSSH opens a connection per TCP
stream. No HTTP server, extra remote dependency, or detached tunnel is needed.

## Human direct CLI

The direct CLI accepts argv and handles shell-word encoding inside the bridge:

```bash
./target/release/codex-ssh-bridge hosts list
./target/release/codex-ssh-bridge run devbox --cwd /absolute/remote/project --shell bash -- git status --short
```

This is convenient for a person or a diagnostic. Model-driven work should use MCP so results remain structured and approvals follow tool annotations.

## Optional SSHFS

Mount only when a person explicitly wants local browsing:

```bash
mkdir -p /absolute/local/mountpoint
./target/release/codex-ssh-bridge mount devbox /absolute/local/mountpoint --remote-path .
./target/release/codex-ssh-bridge mount-status /absolute/local/mountpoint
./target/release/codex-ssh-bridge unmount /absolute/local/mountpoint
```

The CLI requires a real absolute current-user-owned mountpoint, refuses nonempty directories without `--allow-nonempty`, and never enables `allow_other`. It prints that the mount is remote and not a local workspace.

Use SSHFS for browsing or narrow human editing. Keep builds, Git, tests, containers, and services on the server through `remote_run`. SFTP/FUSE workloads add a round trip to many metadata operations; caching, permissions, hardlinks, rename behavior, and broken-connection recovery also differ from a native filesystem. See the [SSHFS documentation](https://github.com/libfuse/sshfs).

## Security and performance

The bridge forces non-interactive authentication, strict host keys, no agent/X11 or inherited port forwarding, no local command, no TTY, bounded connection time, `ServerAliveInterval=15`, `ServerAliveCountMax=3`, and a private hashed ControlMaster socket for ordinary SSH and SSHFS. It never accepts arbitrary SSH options from MCP. Explicit MCP port forwards connect only the bridge's IPv4 loopback listener to the selected SSH host's IPv4 loopback port. Remote output remains untrusted and remote Unix permissions are the hard isolation boundary.

Read [docs/security.md](docs/security.md) for the complete trust model and flags. Read [docs/performance.md](docs/performance.md) for performance notes.
