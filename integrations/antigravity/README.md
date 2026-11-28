# SSH Bridge for Google Antigravity

This plugin connects Antigravity to the SSH Bridge over stdio. It uses the Antigravity build, which exposes a consistent `remote_*` `snake_case` MCP surface: `remote_hosts`, `remote_list`, `remote_stat`, `remote_search`, `remote_read`, `remote_write`, `remote_edit`, `remote_run`, `remote_view_image`, `remote_output_read`, `remote_job_*`, and `remote_forward_*`. Every host-targeted tool requires the `host` SSH alias. The bridge uses the OpenSSH aliases, keys, and known hosts of the machine where Antigravity launches it.

## Install

1. Extract the `codex-ssh-bridge-antigravity-<version>-<target>` [release archive](https://github.com/wkj2333666/Codex-SSH-Bridge/releases) matching the machine running the Antigravity agent. Keep `remote-helpers/` next to `bin/`.
2. Pass the directory containing `plugin.json` to `agy plugin install`. This can be the extracted Antigravity release, the extracted plugin-only ZIP, or `./integrations/antigravity` in a source checkout.
3. Enable **SSH Bridge** in Antigravity App under **Customizations → Installed**, or in the CLI via `/plugin`. Set **SSH Bridge executable** to the absolute path of `bin/codex-ssh-bridge-antigravity` (append `.exe` on Windows) on that machine.
4. Check `/mcp` in the CLI or the MCP Servers settings in the App. The plugin registers `ssh-bridge_remote`. Ask Antigravity to list your SSH aliases as a first check.

For an MCP-only setup, merge this entry into `~/.gemini/config/mcp_config.json` or the workspace's `.agents/mcp_config.json`. Use either the plugin or the manual entry to avoid registering the same tools twice.

```json
{
  "mcpServers": {
    "ssh-bridge": {
      "command": "/absolute/path/to/bin/codex-ssh-bridge-antigravity",
      "args": ["mcp"]
    }
  }
}
```

In the CLI, `agy mcp add ssh-bridge /absolute/path/to/bin/codex-ssh-bridge-antigravity mcp` writes the equivalent stdio entry. The manual setup also works in Antigravity IDE.

The build uses Cargo's `antigravity` feature. Instead of Codex's `remote_apply_patch` patch DSL, it exposes structured `remote_edit` (`edits` array with 1-based inclusive `start_line`/`end_line`, `target`, `replacement`, and optional `allow_multiple`). `remote_run` accepts optional `shell` (`bash`, `sh`, or `login`), `timeout_ms`, and `stdin`. When `wait_ms` is supplied or `persistent` is true, it starts a durable bridge Job and returns a `job_id` for `remote_job_status`, `remote_job_logs`, and `remote_job_cancel` if the command is still running after the wait. The Job path requires the remote binary helper; without either option, `remote_run` uses the synchronous bridge runner.

## Choose where the bridge runs

If you open an [Antigravity SSH window](https://antigravity.google/docs/ssh/) to a jump host or workstation, apply this setup on that machine. Port forwards created by the MCP listen on that bridge host's loopback interface. If you only need a single native workspace on one target server, you can open an Antigravity SSH window directly to that server instead. The bridge gives a task access to additional hosts selected by SSH alias.

The MCP's `cwd` setting controls the local server process. `remote_run.cwd` is the directory on the selected SSH host. The bridge returns standard text, structured results, and native MCP image blocks. Image display depends on the client. Interactive [MCP Apps](https://antigravity.google/docs/mcp-apps/) use a separate UI extension.
