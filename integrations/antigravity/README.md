# SSH Bridge for Google Antigravity

This plugin connects Antigravity to the existing Codex SSH Bridge executable over stdio. It bundles the MCP configuration and an Antigravity skill. The bridge uses the OpenSSH aliases, keys, and known hosts of the machine where Antigravity launches it.

## Install

1. Extract the [bridge release](https://github.com/wkj2333666/Codex-SSH-Bridge/releases) matching the machine running the Antigravity agent. Keep `remote-helpers/` next to `bin/`.
2. In a source checkout, run `agy plugin install ./integrations/antigravity`. For the Antigravity plugin ZIP, extract it and pass the directory containing `plugin.json` to `agy plugin install`.
3. Enable **SSH Bridge** in Antigravity App under **Customizations → Installed**, or in the CLI via `/plugin`. Set **SSH Bridge executable** to the absolute path of `bin/codex-ssh-bridge` (`bin/codex-ssh-bridge.exe` on Windows) on that machine.
4. Check `/mcp` in the CLI or the MCP Servers settings in the App. The plugin registers `ssh-bridge_remote`. Ask Antigravity to list your SSH aliases as a first check.

For an MCP-only setup, merge this entry into `~/.gemini/config/mcp_config.json` or the workspace's `.agents/mcp_config.json`. Use either the plugin or the manual entry to avoid registering the same tools twice.

```json
{
  "mcpServers": {
    "ssh-bridge": {
      "command": "/absolute/path/to/bin/codex-ssh-bridge",
      "args": ["mcp"]
    }
  }
}
```

In the CLI, `agy mcp add ssh-bridge /absolute/path/to/bin/codex-ssh-bridge mcp` writes the equivalent stdio entry. The manual setup also works in Antigravity IDE.

## Choose where the bridge runs

If you open an [Antigravity SSH window](https://antigravity.google/docs/ssh/) to pi, apply this setup on pi. Port forwards created by the MCP listen on pi loopback. If you only need a native workspace on tkmain, you can open an Antigravity SSH window directly to tkmain. The bridge gives a task access to additional hosts selected by SSH alias.

The MCP's `cwd` setting controls the local server process. `remote_run.cwd` is the directory on the selected SSH host. The bridge returns standard text, structured results, and native MCP image blocks. Image display depends on the client. Interactive [MCP Apps](https://antigravity.google/docs/mcp-apps/) use a separate UI extension.
