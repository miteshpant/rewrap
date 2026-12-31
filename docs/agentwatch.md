# AI agents: rewrap-agentwatch

AI coding agents (Claude Code, Cursor, Copilot's agent mode, Codex and
others) run with their user's access: they can read files, run commands and
start MCP servers that reach other systems. `rewrap-agentwatch` answers the
first question a security team asks about them: **which agents are on this
machine, for which user, which are running, and what do they start?**

Later steps cross this with Rewrap's inventory of keys and secrets: which
agents can reach a private key or a token, who owns them, and whether a
policy allows it.

## What it finds

```bash
rewrap-agentwatch agents
```

```
AI agents on dev-laptop-12: 3 found (2 running), 4 MCP servers. Read: /Users/ana.

AGENT        USER  STATE      VERSION  APPROVAL  SHELL  SANDBOX          MCP SERVERS
Claude Code  ana   running    -        bypass    any    none             2
Cursor       ana   running    1.4.2    unknown   ask    none             1
Codex        ana   installed  -        ask       ask    workspace-write  1

Claude Code (ana):
  Acts without asking and without a sandbox (bypass)
  Told not to read: ~/.ssh/**
  MCP github: stdio npx, env: GITHUB_TOKEN
  MCP db in /work/payments: http mcp.internal.example:8443
...
```

For each agent: its family and vendor, the user, whether it is installed
(its configuration is there), whether it is running, its version where the
install shows it, the configuration files it read, and every MCP server it
is configured to start or reach: name, the project it belongs to, transport,
the executable or host, and the **names** of the environment variables it is
given.

| Agent | Recognized by |
| --- | --- |
| Claude Code | `~/.claude/`, `~/.claude.json` (user and per-project MCP servers), the `claude` process |
| Claude Desktop | `claude_desktop_config.json`, the app's process and version |
| Cursor | `~/.cursor/mcp.json`, the app's process and version |
| VS Code with GitHub Copilot | the Copilot Chat extension (its version), VS Code's `mcp.json` and `settings.json` |
| OpenAI Codex CLI | `~/.codex/config.toml` (`[mcp_servers.*]`), the `codex` process |
| Gemini CLI | `~/.gemini/settings.json`, the `gemini` process |
| Windsurf | `~/.codeium/windsurf/mcp_config.json`, the app's process |
| Aider | `~/.aider.conf.yml`, the `aider` process |
| Continue | `~/.continue/`, its VS Code extension |

`rewrap-agentwatch agents --families` prints this list. Paths follow each
operating system's layout (macOS, Linux and Windows).

## MCP configurations anywhere in the home

Many MCP servers are configured per project, not in the agent's own folder:
a repository's `.mcp.json` (Claude Code), `.cursor/mcp.json`,
`.vscode/mcp.json` or `.vscode/settings.json`, `.gemini/settings.json`,
`.codex/config.toml`, or a tool's own `*-mcp.json`. Agentwatch looks
through each home folder for them (up to 12 folders deep, skipping
dependencies, caches and version-control folders, at most 300,000 files or
20 seconds per home; a note says when a limit was reached) and:

- adds a project file to the agent it belongs to (a repository's
  `.mcp.json` to Claude Code), so that agent's policy applies to its
  servers;
- reads a project's own Claude Code settings (`.claude/settings.json` and
  `settings.local.json`): what they allow (bypass mode, any command) counts
  in the agent's capabilities, and credentials in their `env` are reported;
- lists every other one under **MCP configurations outside the known
  agents' folders**, with its servers, credentials written in plain text
  (by name only: an API token, a database URL with a password) and
  violations of `allowed_mcp` and `plaintext_credentials`.

`--no-sweep` (or `"no_sweep": true` in `agent.json`) turns it off.

## Possible AI agents it does not recognize

Beyond the families it knows, agentwatch reports running processes that
**look like** AI agents, so new tools and in-house agents surface even before
anyone describes them:

| Signal | Means |
| --- | --- |
| `mcp-server` | an MCP server that no known agent started (a server a known agent starts belongs to it and is not reported) |
| `agent-tool:<name>` | an AI coding agent whose settings agentwatch does not read yet: Goose, OpenCode, OpenHands, gpt-engineer, Plandex, Qwen Code, Cline CLI, Amp, Crush, Kiro, Augment CLI |
| `ai-api-key:<NAME>` | a program holding an AI provider's API key (`OPENAI_API_KEY`, `ANTHROPIC_API_KEY`, `CLAUDE_CODE_OAUTH_TOKEN`, `AWS_BEARER_TOKEN_BEDROCK`, `<PROVIDER>_API_KEY` for the main providers, and others) in its environment; read on Linux, names only, never values |
| `started-by-known-agent` | added when a known agent started it: an agent tool it launched, or a key the known agent does not hold itself (its MCP servers, and the keys it hands down, are expected and not reported) |

Shells, terminals, editors and system programs are never reported. A key
held by most of a user's programs was exported in their shell: it marks no
program on its own, and is reported once instead ("every program they start
can read it"), which is worth fixing in itself.

Each is a low violation (`unknown-agents`) asking to classify it: describe it
in a families file to get its full picture, or list its executable under
`ignore_unknown` in the policy. `"unknown_agents": "off"` turns the rule
off.

## Agents it does not know yet: custom families

Agentwatch recognizes the agents above by their processes and config files.
An in-house agent, or a new tool before a Rewrap release knows it, is added
with a **families file**:

```json
{"families": [
  {"id": "custom-acme-assist", "name": "Acme Assist", "vendor": "Acme (internal)",
   "executables": ["acme-assist"],
   "command_markers": ["acme_assist/main.py"],
   "configs": [{"path": "~/.acme-assist/config.json", "mcp": true},
               {"path": "{appdata}/AcmeAssist"}]}]}
```

```bash
rewrap-agentwatch agents --families-file families.json
```

- **id** starts with `custom-`, so a policy can name it
  (`"allowed_families": ["custom-acme-assist"]`) and a typo in a built-in
  family is still refused.
- An agent is **installed** when one of its `configs` exists in a user's
  home (`~` is the home; `{appdata}` is Application Support on macOS,
  AppData\Roaming on Windows, `~/.config` on Linux), and **running** when a
  process's executable is one of its `executables` or its command line holds
  one of its `command_markers` (6 characters at least, so it cannot match
  everything).
- `"mcp": true` reads the file's `mcpServers` like Claude Desktop's, with
  plain-text credentials reported by name only.
- A custom agent's approval mode is `unknown`, and it reads what its user
  can read.

**From the control plane:** an administrator sets the families once
(`PUT /api/v1/ee/agentwatch/families`), and every `rewrap-agent` with
agentwatch on uses them, along with any local `families_file` in its
`agent.json` (a local family with the same id wins).

## What each agent may do

Every agent family keeps its permissions in its own format. Agentwatch reads
them into one set of **capabilities**, so agents can be compared and
checked by policy:

| Capability | Values |
| --- | --- |
| `approval` | `ask` (asks before acting), `auto-edit` (edits without asking), `auto` (acts without asking, inside a sandbox), `bypass` (acts without asking and without a sandbox), `unknown` |
| `shell` | `none`, `ask`, `some` (some commands without asking), `any`, `unknown` |
| `network` | `allowed`, `restricted` (blocked by its sandbox), `unknown` |
| `sandbox` | `none`, `read-only`, `workspace-write`, `unknown` |
| `reads` | `user` (whatever its user can read), `mcp` (only through its MCP servers) |
| `extra_dirs` | folders it is given beyond its project: Claude Code's `additionalDirectories`, Codex's `writable_roots`, the folders an MCP file server is given |
| `deny_read` | paths it is told not to read |
| `commands` | commands it may run without asking (the command's name only) |
| `hooks` | commands it runs by itself on events (Claude Code's `hooks`), as `Event: program` |

Each agent's `why` list says how every value was decided. What is read:

| Agent | Settings |
| --- | --- |
| Claude Code | `~/.claude/settings.json` and `settings.local.json`, joined (`permissions.defaultMode`, `allow`, `deny`, `additionalDirectories`, `hooks`, `apiKeyHelper`, `env`), and projects' own `.claude/settings*.json` found by the sweep; the organization's managed settings, which can turn bypass mode off |
| Codex | `~/.codex/config.toml` (`approval_policy`, `sandbox_mode`, `[sandbox_workspace_write]`, and the profile chosen with `profile`; another profile that acts without asking is named in `why`) |
| Gemini CLI | `~/.gemini/settings.json` (sandbox, excluded and core tools) |
| Cursor | `~/.cursor/cli-config.json` (`permissions`); the editor's auto-run setting is kept in its own database and shows as `unknown` |
| VS Code with Copilot | `chat.tools.autoApprove` and `chat.tools.terminal.autoApprove` in settings |
| Aider | `yes-always` in `~/.aider.conf.yml` |
| Claude Desktop | reaches files and commands only through its MCP servers |
| Windsurf, Continue | approval settings live in the app: `unknown` |

A **running** agent started in a bypass mode (`claude
--dangerously-skip-permissions` or `--permission-mode bypassPermissions`,
`codex --yolo` or `-a never -s danger-full-access`, `gemini --yolo` or
`-y`, `cursor-agent --force` or `-f`, `aider --yes-always`) shows as
`bypass` even when its settings say otherwise. The flag is recognized and
the command line is then dropped. On Linux, an agent started with its
settings folder moved (`CLAUDE_CONFIG_DIR`, `CODEX_HOME`) is judged by the
settings in that folder, with a note.

## Which secrets they can reach

Agentwatch crosses each agent's capabilities with where the keys are:

- **Keys a Rewrap scan found:** pass the scan with `--with` (repeatable).
  Private keys, SSH and PuTTY keys, age identities, unencrypted OpenPGP
  keys and keystores count; certificates and public keys do not. A scan of
  another machine is refused.
  `rewrap-agent` does this by itself: the keys its own newest scan of each
  of its sources found count in the next report.
- **Well-known credential files**, found by name in each home: SSH keys,
  AWS, Google Cloud and Azure CLI credentials, kubeconfig, Docker and
  npm/PyPI registry credentials, `.netrc`, `.git-credentials`, the GitHub
  CLI's token, GnuPG private keys and Rewrap's own keyring. Files that hold
  credentials in clear text by design (AWS and Google Cloud credentials,
  the Azure token cache, `.netrc`, `.git-credentials`) count as
  unencrypted; an SSH key counts as unencrypted when it has no passphrase
  (its header is looked at, nothing of it is kept). So the built-in
  `secrets_in_reach` rule applies without a scan, as on `rewrap-agent`.

```bash
rewrap-scanner scan ~ --format json -o scan.json
rewrap-agentwatch agents --with scan.json
```

```
Secrets: 14 checked; 2 agents can reach at least one; 1 credential written in plain text in agent configs.
...
Claude Code (ana):
  Acts without asking and without a sandbox (bypass)
  Can read /Users/ana/deploy/site.key (private key, unencrypted, via home)
  Plain-text credential OPENAI_API_KEY in /Users/ana/.claude/settings.json (value not shown)
```

An agent can reach a secret **via** its user's `home`, an `extra-folder` it
is given, a folder its `mcp` file server is given (the only way for Claude
Desktop), or as `admin` when it runs as root or Administrator. A secret
that matches one of its deny-read rules (`~/.ssh/**`, `**/*.pem`) does not
count, unless the agent may run any shell command without asking (an
`allow` rule for every `Bash` command, or bypass): a deny-read rule binds
its file tools, not `cat` in a shell, so the secret stays in its reach,
with the reason.

**Plain-text credentials:** a token, password or API key written out in an
agent's configuration (an MCP server's `env` or `headers`, a URL with a
password or a token in it, Claude Code's `env` settings and an
`apiKeyHelper` that prints a key, Aider's `*-api-key`).
References such as `${GITHUB_TOKEN}`, `env:NAME` or `op://` do not count.
Only the file, the MCP server and the setting's name are reported, never the
value.

## Who owns them

Every agent gets an **owner**: the person who runs it and the system
(application) its machine or folders belong to, with that system's owner
and team.

- **The person:** a people file maps OS accounts to people, as CSV with
  `user,email,name` columns or a JSON list. A `user` of `HOST/ACCOUNT`
  applies to one machine only (shared build accounts).
- **The system:** the planning file you already keep for `rewrap board`
  (`--config plan.json`, [docs/planning.md](planning.md)). A system's
  `host:NAME` pattern (globs allowed) claims the whole machine; a folder
  pattern claims agents whose home or extra folders fall under it.

```bash
rewrap-agentwatch agents --people people.csv --config plan.json
```

```csv
user,email,name
ana,ana@example.com,Ana Lima
build-07/ci,platform@example.com,CI account
```

An agent with neither a person nor a system owner or team is **unowned**:
the text report says so, and the JSON has `"known": false`. In the control
plane, people come from single sign-on and SCIM instead.

## Are they allowed?

Every agent is checked against a policy, and each way it breaks it is a
**violation** with a severity (low, medium, high, critical). Without
`--policy`, the built-in **baseline** applies:

| Rule | Severity | Baseline |
| --- | --- | --- |
| `bypass` | high; critical when it can also reach a secret | no agent acts without asking and without a sandbox |
| `secrets-in-reach` | high | no agent can read an unencrypted key |
| `plaintext-credentials` | high | no credential written in plain text in an agent's or MCP server's configuration |
| `require-owner` | low | every agent has a known owner |

A policy file adds your own rules (every field is optional; an unknown
field or value is refused, so a typo cannot silently turn a rule off):

```json
{
  "name": "engineering",
  "allowed_families": ["claude-code", "vscode-copilot", "cursor"],
  "min_versions": {"vscode-copilot": "0.30.0"},
  "bypass": "forbid",
  "secrets_in_reach": "unencrypted",
  "forbidden_paths": ["/srv/keys/**", "~/.ssh/**"],
  "protected_paths": ["/srv/keys/**", "~/.ssh/**"],
  "allowed_mcp": {"commands": ["npx @modelcontextprotocol/server-github", "/usr/local/bin/mcp-files"], "hosts": ["mcp.linear.app"]},
  "no_shell_hosts": ["build-*", "jump-*"],
  "plaintext_credentials": "forbid",
  "require_owner": true
}
```

| Field | Violation when |
| --- | --- |
| `allowed_families` | an agent of another family is installed or running (medium) |
| `min_versions` | an agent is older than this version (medium) |
| `bypass` | `forbid` (default): an agent runs in a bypass mode |
| `secrets_in_reach` | `unencrypted` (default): it can read an unencrypted key; `any`: any key or credential file; `off` |
| `forbidden_paths` | it can read a secret, or is given a folder, under one of these (high) |
| `allowed_mcp` | it starts an MCP server not listed by command or host (medium); see below |
| `no_shell_hosts` | on a matching machine, it runs shell commands without asking (high) |
| `plaintext_credentials` | `forbid` (default): a credential is written out in its configuration |
| `protected_paths` | it can reach one (high), or its log shows it touched one (critical); alerts go out for both |
| `secrets_touched` | `forbid` (default): with `--logs`, its own log shows it touching a key or credential file (high) |
| `unknown_agents`, `ignore_unknown` | `report` (default): a process looks like an AI agent agentwatch does not recognize (low), unless its executable is in `ignore_unknown`; `off` |
| `require_owner` | `true` (default): it has no known owner (low) |

**`allowed_mcp`:** a local server is checked against `commands`, a remote
one against `hosts`. A launcher (`npx`, `uvx`, `docker`, `node`,
`python`) runs whatever its arguments name, so list what it runs: the
package, image or script (`@modelcontextprotocol/server-github`, or
`npx @modelcontextprotocol/server-github`; a version such as `@latest` is
ignored). `"npx"` alone allows no server. A server's name is chosen by
whoever writes the configuration, so `names` allow a server only when the
policy lists no `commands` (for a local server) or no `hosts` (for a remote
one) to check it against.

In CI or a login script, `--fail-on` exits with code 3 when any violation
(of an agent, of an MCP configuration outside the agents' folders, or of a
possible agent it does not recognize) is at or above a severity:

```bash
rewrap-agentwatch agents --policy policy.json --fail-on high
```

## What they touched (from their own logs, opt-in)

Configuration says what an agent *may* do. Some agents also keep a log of
what they *did*: Claude Code (`~/.claude/projects/*/*.jsonl`) and Codex
(`~/.codex/sessions/`) record every tool call. With `--logs`, agentwatch
reads them and reports each time an agent read, wrote, or named in a
command a key or credential file:

```bash
rewrap-agentwatch agents --logs --logs-since 30d
```

```
Logs: read since 2026-11-23; 7 records of an agent touching a key or credential file.
...
Claude Code (ana):
  [HIGH] Claude Code's log shows it touching 3 keys or credential files (secrets-touched)
  Touched /Users/ana/deploy/site.key (private key): 2 times with Read, Bash, last 2026-12-20 10:04 UTC
  Touched /Users/ana/work/app/.env (environment file): 1 time with Bash, last 2026-12-19 16:22 UTC
```

A file counts when a scan (`--with`) listed it, or by its name: `.env`
files, `*.key`, `*.p12`, `*.jks`, `id_rsa` and friends, `.netrc`,
`~/.aws/credentials`. PEM files named as certificates or public keys
(`cert.pem`, `pub.pem`, `chain.pem`) do not count, and a bare word in a
command counts only if it is a strong name such as `.env` or the file
exists, so code like `w.Content.Key` is not mistaken for a key.

**What is kept:** the path, the kind of file, the tool (`Read`, `Edit`,
`Bash`, `shell`, `apply_patch`), whether it read, wrote or named it in a
command, the time, and the log file's name. **Never** the command, the
file's content, or what the agent was asked or answered. Tests plant
secrets in prompts, commands, file contents and tool results and fail if
any reaches the output.

**Opt-in:** logs are read only with `--logs`. They can describe a
person's work in detail, so decide with your privacy officer and works
council before turning this on across an organization, and tell people it
is on. The policy rule `secrets_touched` (default `forbid`) turns each
agent with such records into a high violation.

## In the control plane

![The AI agents page: tiles, owners and every agent with its violations](assets/ai-agents.png)

`rewrap-server` collects reports from every machine and shows them on the
**AI agents** page: totals, agents by owner (worst first), and each agent
with what it may do, the keys in its reach and its violations.

**Getting reports in**, either way:

- `rewrap-agent` with agentwatch turned on in its `agent.json` reports every
  6 hours (turning it on is the consent; logs stay off unless `logs` is
  set too):

  ```json
  "agentwatch": {"enabled": true, "interval": "6h", "logs": false}
  ```

- Or run `rewrap-agentwatch` and upload its report with an operator token:

  ```bash
  rewrap-agentwatch agents --format json -o agents.json
  curl -H "Authorization: Bearer $REWRAP_TOKEN" --data-binary @agents.json https://rewrap.example.com/api/v1/ee/agentwatch/reports
  ```

**One policy for everyone:** an administrator sets the organization's
policy on the page (or `PUT /api/v1/ee/agentwatch/policy`). It applies to
every report, including those already received. Owners the machine did not
know come from the planning file's systems (`host:` patterns) and from the
single sign-on and SCIM directory (an OS account matches the part of a
person's email before the @).

**Alerts, tickets and export:**

| What | How |
| --- | --- |
| SIEM | every new violation of medium or above is an audit event (`agentwatch.violation`), forwarded with the rest of the audit log |
| Tickets | **File tickets** opens one ticket per owner in the plan's Jira or ServiceNow, updates it when violations change and closes it when none remain (**Preview tickets** shows what would happen) |
| CSV | one row per agent per machine |
| Export | `GET /api/v1/ee/agentwatch/export`: the inventory as JSON (`rewrap.agentwatch.export/v1`) for AI-security platforms and data lakes, metadata only |

| Route | Role |
| --- | --- |
| `POST /api/v1/agent/agentwatch` | agent token |
| `POST /api/v1/ee/agentwatch/reports` | operator |
| `GET /api/v1/ee/agentwatch` (`?format=csv`), `GET /api/v1/ee/agentwatch/export` | viewer |
| `GET /api/v1/ee/agentwatch/policy` / `PUT` | viewer / admin |
| `POST /api/v1/ee/agentwatch/tickets` (`?apply=true` files them) | operator to preview, admin to file |
| `DELETE /api/v1/ee/agentwatch/reports/{id}` | admin |

## Protected resources and alerts

An administrator lists what must never be touched, in the policy:

```json
{"protected_paths": ["/srv/keys/**", "~/.ssh/**", "~/.aws/**"]}
```

- An agent that **can reach** a protected path is a high violation
  (`protected-reach`); one whose own log shows it **touched** one is
  critical (`protected-touched`). Matching ignores case, as macOS and
  Windows disks do.
- **Any file in a protected path counts.** Elsewhere, agentwatch records
  from an agent's log only the key and credential files it touched; inside
  a protected path it records every file (`/srv/payments/customers.csv`
  as well as `/srv/payments/tls.key`), because an administrator chose
  that path. `rewrap-agent` gets the protected paths from the control
  plane's policy, so the alerts below cover them too.
- **Alerts within about two minutes:** with `logs` and `alert_interval` in
  `agent.json`, `rewrap-agent` reads only the new lines of the agents' logs
  every minute and sends each key or credential file touched to the control
  plane at once, between full reports:

  ```json
  "agentwatch": {"enabled": true, "logs": true, "alert_interval": "1m"}
  ```

- **Where alerts go:** every alert is an audit event (`agentwatch.alert`),
  so it reaches your SIEM through audit forwarding. On the AI agents page an
  administrator can also send them to a webhook (JSON) and to Slack, from a
  chosen severity (high by default), and send a test alert.

**Hardened against abuse**, and tested that way: the host in an alert is
always the reporting agent's own, never what an event claims (and a
report an agent uploads is shown under its own host name, or its name, when
the report names another machine); the same
alert is sent once an hour; a flood is capped (500 events a request, 300
alerts an hour per agent, then one "suppressed" alert); every field is
stripped of control characters, cut to 300 characters and escaped for Slack
(no `<!channel>`); alert URLs must use https (plain http only to this
machine) and may not point at cloud metadata or link-local addresses, or
at an IP address written in another form (`0x7f000001`, `2130706433`),
also after DNS resolution, and redirects are not followed. A server
serving several organizations (`--tenants`) also refuses private
(10/8, 172.16/12, 192.168/16), carrier-grade NAT, unique local IPv6,
NAT64 addresses and this machine, unless it is started with
`REWRAP_ALERTS_ALLOW_PRIVATE=1`; a single-organization server may send to
a receiver on its own network, such as an internal SIEM. The URLs are
credentials: they are never shown again, nor written to the audit log,
and they are stored encrypted, as a ticket tracker's token is.
Alerts are sent directly, not through an HTTP proxy, so that the address
checked is the one connected to, and in the background, so that a slow
channel never holds up an agent (at most 1,000 wait; beyond that an alert
is still audited and shown on the page, and the failure is audited).

**What a log cannot show:** agentwatch reads the command an agent ran, not
what it opened. It follows `~` and `$HOME` (also quoted), `..` and `//`,
quotes, `KEY=path` and `--key=path`, `cd` earlier in the same command,
symlinks to a key and linked folders, globs whose names are keys (`*.key`,
`id_*`), the folders `Grep`, `Glob` and `LS` look through, and the paths
given to MCP file tools. A whole folder counts too: a protected folder
named in any command (`tar czf - /srv/keys`), and a folder holding keys
when it is copied, archived, sent or searched through (`cp -r ~/.ssh /tmp`,
`grep -r`). It cannot see a path built at run time or encoded
(`base64 -d`), or what a program reads by itself. Agents that keep no log are seen through their
configuration only. Kernel-level file monitoring is EDR's job and out of
scope.

## Prevention: each agent's own deny rules

Alerts say an agent touched a protected key; better is that it cannot. From
the policy's `protected_paths`, agentwatch writes the settings each agent
enforces itself, for an administrator to deploy with MDM or configuration
management. It installs nothing.

```bash
rewrap-agentwatch enforce --policy policy.json -o agent-settings
```

| Agent | File | Deploy to | What it does |
| --- | --- | --- | --- |
| Claude Code | `managed-settings.json` | `/Library/Application Support/ClaudeCode/` (macOS), `/etc/claude-code/` (Linux), `C:\Program Files\ClaudeCode\` (Windows; Claude Code no longer reads the older `C:\ProgramData\ClaudeCode\`) | **blocks**: `Read` and `Edit` denied on every protected path, bypass mode turned off, for every user; users cannot override managed settings |
| Cursor | `cli-config.json` | `~/.cursor/` for each user | **blocks** reads and writes by the command-line agent; set the editor's agent to ask before running tools |
| VS Code with Copilot | `settings.json` | user, workspace or organization settings | **asks**: no per-path deny exists, so every tool asks first |
| Codex | `config.toml` | `~/.codex/` for each user | **limits**: Codex cannot deny reading a path; a sandbox without network that asks before leaving it, but commands inside it run without asking and can still read protected paths; a user's profile or start flag can override it |
| Gemini CLI | `settings.json` | `~/.gemini/` for each user | **limits**: no per-path deny; a sandbox, and never `--yolo` |

The control plane serves the same files from the central policy for a
deployment pipeline: `GET /api/v1/ee/agentwatch/enforce?family=claude-code&format=file`.
After deploying, agentwatch confirms it: bypass shows as turned off, and
the protected keys leave the reach of agents that ask before running shell
commands. An agent that may still run any shell command without asking
keeps them in its reach, since a path rule does not stop `cat`.

Protected paths are written with forward slashes and start with `/`, `~/`,
`**/` or, on Windows, a drive (`C:/keys/**`, which Claude Code's rules
write as `//c/keys/**`). A path with characters that could break or widen an agent's rule
(parentheses, quotes, backslashes, line breaks), or one that would deny
everything (`/**`, `**/*`, `/*`, `~/*`, `C:/**/*`), is refused when the
policy is saved.

**Limit:** path rules cover an agent's file tools; a shell command that
names the file (`cat`, `cp`) is a command, not a file read. Keep shell
commands on approval rather than bypass, and let the alerts above catch
the rest.

## What it reads, and what it never keeps

It reads the configuration files above and the process list (`ps`, or
`tasklist` on Windows). It keeps metadata only:

- **never** a process's command-line arguments (they can hold tokens or a
  prompt): only the executable. For an MCP server, only the program its
  `command` runs (`env GITHUB_TOKEN=... npx` is kept as `npx`) and, for a
  launcher such as `npx`, `uvx` or `docker`, the package, image or script it
  runs (its first argument that is not an option), so that an allow list can
  name it; a name or value in a token's shape is replaced by `[redacted]`;
- **never** an environment variable's value: only its name
  (`GITHUB_TOKEN`, not the token);
- **never** a URL's path, query or credentials: only its host;
- **never** anything an agent was asked or answered.

Tests plant secrets in every one of these places and fail if any reaches the
output. A configuration file it cannot parse is reported as a note on that
agent; the scan goes on.

It changes nothing, starts nothing and connects to nothing. Its build links
no code that changes data, holds keys, files tickets or scans
(`scripts/check-split.sh`, run in CI).

## Whose agents

Run as yourself, it reads your home folder. Run as an administrator (root,
or an elevated prompt on Windows), it reads every user's home and every
process, so one run covers a shared build server or a developer machine
with several accounts. Agents running for a user whose home it does not
read are not reported. To read particular homes:

```bash
rewrap-agentwatch agents --home ana=/Users/ana --home build=/var/lib/build
```

## Save the report

```bash
rewrap-agentwatch agents --format json -o agents.json
```

The JSON has one entry per agent and user, with the fields above. Use
`--no-processes` to report installed agents only.

## Install

`rewrap-agentwatch` is its own binary, so it can be approved and deployed on
its own, and the all-in-one `rewrap` has the same command (`rewrap agents`).
From source:

```bash
go build -tags rewrap_agentwatch -o rewrap-agentwatch ./cmd/rewrap
```

From v0.8.6, each release has `rewrap-agentwatch_…` archives, the install
script takes `REWRAP_BINARY=rewrap-agentwatch`, and Homebrew has its own
formula (`brew install miteshpant/tap/rewrap-agentwatch`).

## Limits

It reports what agents are configured to do and which are running at the
moment it runs. It is not real-time monitoring and does not see an agent's
individual file reads; an agent it does not know is not listed. A custom
agent built on an SDK shows up only if it uses one of the configurations
above.
