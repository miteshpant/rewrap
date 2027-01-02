# MCP server for AI agents

`rewrap-scanner mcp` (also `rewrap mcp`) lets an AI coding agent, such as
Claude Code, Cursor, Codex or Windsurf, ask Rewrap where the cryptography a
quantum computer will break is, and get Rewrap's own findings back. It is a
[Model Context Protocol](https://modelcontextprotocol.io) server that the
agent starts on your machine and talks to over standard input and output.
There is nothing to host, and nothing leaves your machine.

Every tool is read-only: it needs no keys, decrypts nothing, writes no file
and changes nothing it reads.

## Set it up

Install the scanner (`brew install miteshpant/tap/rewrap-scanner`, or a
[release](https://github.com/miteshpant/rewrap/releases)), then add it to
your agent.

**Claude Code**, in the repository you want it to read:

```bash
claude mcp add rewrap -- rewrap-scanner mcp
```

**Cursor** (`.cursor/mcp.json`), **Windsurf**, **VS Code** and other clients
that take a JSON configuration:

```json
{
  "mcpServers": {
    "rewrap": {
      "command": "rewrap-scanner",
      "args": ["mcp", "--root", "/path/to/your/repository"]
    }
  }
}
```

Then ask, for example: *"Which cryptography in this repository will a
quantum computer break, and what should I fix first?"*, or *"What would NIST's
2027 cutoff for P-256 mean for this code?"*

## Tools

| Tool | What it does |
| --- | --- |
| `scan` | Finds keys, certificates, encrypted files, archives, code and configuration that use quantum-vulnerable cryptography, with algorithm, risk and what to fix first. `format`: `text` (default) or `json`. |
| `libs` | Finds OpenSSL, BoringSSL, LibreSSL, wolfSSL, GnuTLS, Mbed TLS, Go and Bouncy Castle in binaries, root filesystems and image tarballs, and whether each version supports post-quantum key exchange. |
| `misuse` | Finds static nonces, non-secure randomness for keys, disabled certificate checks, hard-coded keys, weak KDFs and ECB in Go, Python and Java code. |
| `drill` | Scans a target and runs a [crypto-agility drill](drill.md) on it: what would have to change, in what order and how long, for a scenario such as `nist-2027` (NIST's cutoff for curves under 384 bits) or `quantum`. |
| `explain` | How Rewrap rates one algorithm name (`ECDSA-P256`, `X25519MLKEM768`…): quantum-vulnerable or not, its risk, what to use instead, and whether NIST disallows it after 2027. |

Each tool runs the same code as the command of the same name and returns
what it prints, cut at 100 kB with a note saying so.

## What it may read and connect to

An agent decides which tools to call from what it reads, and what it reads
can include text written to mislead it (a "prompt injection" in a README or
an issue). So the server limits what any call can do:

- **One folder.** Tools read only inside `--root` (the folder the server was
  started in, if not given). Relative paths are taken from there. A path
  outside it is refused before anything is looked up, so the answer does not
  even tell whether it exists, and a symbolic link that leads out of the
  folder is refused too.
- **No network by default.** `tls://`, `ssh://`, `s3://`, `postgres://` and
  `mysql://` targets are refused unless the server was started with
  `--network`. With it, they get what `rewrap-scanner scan` does: handshakes
  and read requests, no application data. File access stays confined.
- **No writes.** A target that looks like a flag (`-o …`) and any argument
  a tool does not list are refused, so a call cannot make a command write a
  report file.
- **Nothing that changes things.** The server is in `rewrap-scanner`, which
  is built without any code that migrates data, reissues certificates,
  manages keys or files tickets ([security review](security-review.md)).
- **A time limit.** Each call stops after `--timeout` (5 minutes by default).

Findings name locations and algorithms, never key material or secret
values, as in every Rewrap report.

## Flags

| Flag | Default | |
| --- | --- | --- |
| `--root DIR` | the current folder | the only folder the tools may read, with symbolic links resolved |
| `--network` | off | allow `tls://`, `ssh://`, `s3://` and database targets |
| `--timeout` | `5m` | the longest one tool call may run |

## Protocol

JSON-RPC 2.0, one message per line on standard input and output (MCP's stdio
transport), protocol versions 2025-06-18, 2025-03-26 and 2024-11-05. The
server answers `initialize`, `ping`, `tools/list` and `tools/call`; every
tool is annotated read-only. Its own messages go to standard error.

## How it is tested

`cmd/rewrap/mcp_cmd_test.go` drives the server as an agent would:

- the protocol, including notifications, unknown methods, parse errors and
  version negotiation;
- confinement: every way out of the root (`../`, an absolute path, a
  symbolic link out, a file through that link) is refused without being
  looked up;
- network targets need `--network`, and flag-like targets and unknown
  arguments are refused;
- no file in or around the root changes during a session.
