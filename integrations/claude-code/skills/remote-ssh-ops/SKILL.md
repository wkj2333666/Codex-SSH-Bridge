---
name: remote-ssh-ops
description: Use the SSH Bridge MCP from Claude Code to inspect and edit files, run commands and durable jobs, view images, or forward ports through configured SSH aliases.
---

# Remote SSH Ops

1. Call `remote_hosts` and select an exact returned SSH alias. Follow the live
   tool schemas and use absolute remote paths for files and command working
   directories.
2. Use `remote_list` and `remote_search` to locate files, then use
   `remote_read` for bounded reads. Read `structuredContent.output` or the
   equivalent text result.
3. Use `remote_edit` with `host`, `path`, `old_string`, and `new_string` to
   replace literal text in an existing UTF-8 file. Pass the exact text,
   including whitespace and line endings, with no line numbers. By default
   `old_string` must match once. Set `replace_all: true` to replace all
   non-overlapping matches. Use `remote_write` to create or replace a whole
   file.
4. Reads can see buffered edits before they reach disk. The bridge
   synchronizes before remote commands and filesystem-wide observations.
   Use `remote_edit_status` to inspect uncertain buffered edits,
   `remote_sync_edits` to retry synchronization, or `remote_discard_edits`
   to drop the local buffered state.
5. Use `remote_run` for synchronous commands and check the exit code,
   truncation, and whether the process may still be running. The default
   shell is Bash. Choose `shell: "sh"` for POSIX sh or `shell: "login"` for
   the account login shell. Page retained output with `remote_output_read`
   when the result includes an `output_ref`. Set `run_in_background: true`
   to start a durable Job, which requires the remote binary helper and returns
   a `job_id`. Use that ID with `remote_job_status`, `remote_job_logs`, and
   `remote_job_cancel`.
6. Use `remote_view_image` for a PNG or JPEG at an absolute remote path.
   Present the native MCP image block without printing Base64 or treating the
   remote path as a local attachment.
7. Use `remote_forward_port` to forward a remote loopback service. The
   listener is on the bridge host's loopback interface. Check service
   readiness separately, use `remote_list_forwards` to inspect active
   listeners, and use `remote_close_forward` when done.
8. Use `remote_skills` on the selected `host` to discover skill metadata. Pass
   an absolute project `cwd` to include project skills and use `remote_read`
   to open a returned `SKILL.md` path.
9. Use `remote_mcp_list` with `host` and an optional absolute project `cwd`
   to discover configured stdio, Streamable HTTP, and Legacy SSE MCP servers
   without starting or connecting to them (headers and environment values stay
   out of discovery output). Add `server` for a compact catalog and `tools`
   with exact names to load selected schemas. Invoke a tool with
   `remote_mcp_call`, keeping the same `cwd` for project servers. Calls
   synchronize buffered edits and reuse the live session across stdio,
   Streamable HTTP, and Legacy SSE servers (`http://` over SSH direct-TCP `-W`,
   `https://` via remote `curl`), preserving session state. Use
   `remote_mcp_close` with `host` and `server` when done, or close all sessions
   for that host by omitting `server`.
