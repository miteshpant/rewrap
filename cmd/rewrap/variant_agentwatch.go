//go:build rewrap_agentwatch && !rewrap_scanner && !rewrap_remediator && !rewrap_finder

package main

// rewrap-agentwatch finds the AI agents on a machine: which are installed
// for which user, which are running, and which MCP servers they start. It
// reads configuration files and the process list and keeps metadata only:
// never a command line's arguments, an environment variable's value, or
// anything an agent was asked or answered. It changes nothing.
const canWrite = false

const progName = "rewrap-agentwatch"

const usage = `Usage: rewrap-agentwatch <command> [flags] [args]

Find the AI agents on this machine (Claude Code, Claude Desktop, Cursor,
VS Code with Copilot, Codex, Gemini CLI, Windsurf, Aider, Continue): who
has them, which are running, and which MCP servers they start. Read-only:
keeps metadata only, never arguments, secret values or prompts.

  agents                           Agents for you, or for every user when run as an administrator
  agents --home USER=PATH          Read one home folder (repeatable)
  agents --format json -o agents.json   Save the report
  agents --families                List the agent families it recognizes
  enforce --policy policy.json -o settings   Each agent's own deny settings for the protected paths, to deploy
  version                          Print the version

Run 'rewrap-agentwatch <command> -h' for the flags of one command.
`
