# SSH Bridge for Claude Code

SSH Bridge connects Claude Code to your configured OpenSSH aliases over stdio
MCP. The bridge uses the SSH configuration, keys, agent, and known hosts of
the machine where Claude Code launches it.

## Load the release plugin

1. Extract the `codex-ssh-bridge-claude-code-<version>-<target>` archive for
   the machine running Claude Code. Keep `remote-helpers/` beside `bin/`.
   [GitHub Releases](https://github.com/wkj2333666/Codex-SSH-Bridge/releases)
2. Launch Claude Code with the extracted directory containing
   `.claude-plugin/plugin.json` and `.mcp.json`.

   ```bash
   claude --plugin-dir /absolute/path/to/extracted-archive
   ```

3. Check `/mcp` in Claude Code and ask it to list your SSH aliases with
   `remote_hosts`. The plugin also provides the `remote-ssh-ops` skill.

## Register the MCP server manually

For MCP-only setup, point Claude Code at the binary in the extracted release.

```bash
claude mcp add --transport stdio ssh-bridge -- /absolute/path/to/bin/codex-ssh-bridge-claude-code mcp
```

On Windows, use the absolute path ending in `codex-ssh-bridge-claude-code.exe`.
Quote paths that contain spaces. Choose one setup per session to avoid
duplicate server registrations.

## Claude Code edition

The `claude-code` Cargo feature selects Claude Code's `remote_edit` and
`remote_run` schemas. `remote_edit` replaces exact strings in UTF-8 files
using `old_string`, `new_string`, and optional `replace_all`. `remote_run`
is synchronous by default. With `run_in_background: true`, it starts a
durable Job through the remote binary helper and returns a `job_id` for
status, logs, or cancellation. `remote_view_image` returns native MCP image
content.

For the bridge binary, `claude-code` and `antigravity` are mutually
exclusive. Use Claude Code to register and remove the MCP server. The
bridge's `install` and `uninstall` subcommands print setup guidance and
exit with status 2 in this edition.
