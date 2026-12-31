#!/usr/bin/env bash
# A complete Rewrap lab on one computer (macOS or Linux), for testing,
# demos and recordings: the control plane, an agent, sample data, owners
# and suppliers, a test Jira, fake AI coding agents for the AI agents page,
# and optionally SCIM. Nothing leaves the
# machine; everything listens on 127.0.0.1. docs/local-testing.md walks
# through it step by step.
#
#   scripts/local-lab.sh up       start the lab (and print the address and token)
#   scripts/local-lab.sh status   what is running
#   scripts/local-lab.sh check    end-to-end test: scan, drill, fix, tickets, SCIM, AI agents, alerts
#   scripts/local-lab.sh down     stop the lab, keep its data
#   scripts/local-lab.sh reset    stop the lab and delete it
#
# Run it from a Rewrap checkout (the test Jira is built from it, so Go is
# needed). The rewrap, rewrap-server and rewrap-agent binaries come from
# PATH (Homebrew: brew install miteshpant/tap/rewrap), or from REWRAP_BIN.
# Settings, all optional:
#   LAB=~/rewrap-lab   where the lab lives
#   LAB_PORT=8090      the web UI and API (rewrap up uses 8080)
#   JIRA_PORT=18300    the test Jira
#   LAB_SCIM=1         also turn on SCIM, with a generated token
set -euo pipefail

src=$(cd "$(dirname "$0")/.." && pwd)
LAB=${LAB:-$HOME/rewrap-lab}
LAB_PORT=${LAB_PORT:-8090}
JIRA_PORT=${JIRA_PORT:-18300}
url="http://127.0.0.1:$LAB_PORT"
api="$url/api/v1"
jira="http://127.0.0.1:$JIRA_PORT"

die() { echo "local-lab: $*" >&2; exit 1; }
say() { echo "==> $*"; }

bin() {
  # The binaries up used, unless REWRAP_BIN says otherwise.
  if [ -z "${REWRAP_BIN:-}" ] && [ -f "$LAB/bin-dir" ]; then
    REWRAP_BIN=$(cat "$LAB/bin-dir")
  fi
  if [ -n "${REWRAP_BIN:-}" ]; then
    [ -x "$REWRAP_BIN/$1" ] || die "no $1 in REWRAP_BIN=$REWRAP_BIN"
    echo "$REWRAP_BIN/$1"
  else
    command -v "$1" >/dev/null || die "$1 not found: brew install miteshpant/tap/rewrap (it includes $1), or set REWRAP_BIN to a folder holding it"
    command -v "$1"
  fi
}

need() { command -v "$1" >/dev/null || die "$1 is needed: $2"; }

token() { sed -n 's/^REWRAP_ADMIN_TOKEN=//p' "$LAB/lab.env"; }

call() { curl -sS -f -H "Authorization: Bearer $(token)" -H 'Content-Type: application/json' "$@"; }

running() { [ -f "$LAB/$1.pid" ] && kill -0 "$(cat "$LAB/$1.pid")" 2>/dev/null; }

start() { # name, the program, then the command; logs go to $LAB/<name>.log
  # A part that is already running is kept only while its program is the
  # one it was started from: after an upgrade (brew upgrade, a new
  # REWRAP_BIN) it is restarted, so the lab never serves the old version.
  local name=$1 prog=$2 sum; shift 2
  sum=$(cksum <"$prog" | cut -d' ' -f1,2)
  if running "$name"; then
    [ "$(cat "$LAB/$name.prog" 2>/dev/null)" = "$sum" ] && return 0
    say "Restarting the $name: $prog is not the program it was started from (an upgrade?)"
    stop "$name"
    local i; for i in $(seq 50); do running "$name" || break; sleep 0.1; done
  fi
  nohup "$@" >>"$LAB/$name.log" 2>&1 &
  echo $! >"$LAB/$name.pid"
  echo "$sum" >"$LAB/$name.prog"
}

stop() {
  if running "$1"; then kill "$(cat "$LAB/$1.pid")" 2>/dev/null || true; fi
  rm -f "$LAB/$1.pid" "$LAB/$1.prog"
}

wait_http() { # url, what
  local i
  for i in $(seq 100); do curl -s -o /dev/null "$1" && return 0; sleep 0.2; done
  die "$2 did not start; see $LAB/*.log"
}

job() { # kind, then extra JSON fields; waits for the agent to finish it
  local id state i
  id=$(call -X POST "$api/jobs" -d "{\"kind\":\"$1\",\"agent_id\":\"$(cat "$LAB/agent.id")\",\"location\":\"$LAB/demo/data\"$2}" | jq -r .id)
  for i in $(seq 150); do
    state=$(call "$api/jobs" | jq -r --arg id "$id" '.[] | select(.id == $id) | .status')
    case $state in done) return 0 ;; failed) die "$1 job failed; see $LAB/agent.log" ;; esac
    sleep 1
  done
  die "$1 job did not finish within 150 seconds (is the agent running? $LAB/agent.log)"
}

up() {
  need curl "it comes with macOS"
  need jq "brew install jq"
  need openssl "it comes with macOS"
  need go "brew install go (to build the test Jira)"
  local rewrap server agent
  rm -f "$LAB/bin-dir"
  rewrap=$(bin rewrap); server=$(bin rewrap-server); agent=$(bin rewrap-agent)
  mkdir -p "$LAB" && chmod 700 "$LAB"
  dirname "$server" >"$LAB/bin-dir"

  if [ ! -f "$LAB/lab.env" ]; then
    say "New lab in $LAB"
    umask 077
    { echo "REWRAP_ADMIN_TOKEN=lab-$(openssl rand -hex 16)"
      echo "JIRA_TOKEN=lab-jira-$(openssl rand -hex 8)"
      echo "REWRAP_SCIM_TOKEN=$(openssl rand -hex 32)"; } >"$LAB/lab.env"
    openssl rand -hex 32 >"$LAB/audit.key"
    umask 022
    "$rewrap" demo "$LAB/demo" >/dev/null
  fi

  # Team settings: SCIM only when asked; the access rule gives the
  # identity provider's "rewrap-operators" group the operator role.
  if [ "${LAB_SCIM:-}" = 1 ]; then
    echo '{"scim":{"token_env":"REWRAP_SCIM_TOKEN"},"access":[{"group":"rewrap-operators","role":"operator"}]}' >"$LAB/server.json"
  else
    echo '{}' >"$LAB/server.json"
  fi

  say "Starting the server on $url"
  start server "$server" env REWRAP_ADMIN_TOKEN="$(token)" REWRAP_EE_CONFIG="$LAB/server.json" \
    REWRAP_SCIM_TOKEN="$(sed -n 's/^REWRAP_SCIM_TOKEN=//p' "$LAB/lab.env")" \
    "$server" -addr "127.0.0.1:$LAB_PORT" -db "$LAB/rewrap.db" -audit-key "$LAB/audit.key"
  wait_http "$url/healthz" "the server"

  say "Starting the test Jira on $jira (project SEC, email bot@example.com)"
  if [ ! -x "$LAB/faketracker" ] || [ "$src/internal/faketracker/main.go" -nt "$LAB/faketracker" ]; then
    (cd "$src" && go build -o "$LAB/faketracker" ./internal/faketracker)
  fi
  start jira "$LAB/faketracker" "$LAB/faketracker" -addr "127.0.0.1:$JIRA_PORT" -kind jira -project SEC \
    -token "$(sed -n 's/^JIRA_TOKEN=//p' "$LAB/lab.env")"
  wait_http "$jira/board" "the test Jira"

  fake_agents
  if [ ! -f "$LAB/agent.json" ]; then
    say "Registering the agent \"laptop-lab\""
    local reg
    reg=$(call -X POST "$api/agents" -d '{"name":"laptop-lab"}')
    echo "$reg" | jq -r .id >"$LAB/agent.id"
    (umask 077; echo "$reg" | jq -r .token >"$LAB/agent.token")
    cat >"$LAB/agent.json" <<J
{"server": "$url",
 "sources": ["$LAB/demo/data"],
 "allow_migrate": true,
 "keyring": "$LAB/demo/keys/keyring.json",
 "pgp_key": "$LAB/demo/keys/pgp-private.asc",
 "state_dir": "$LAB/agent-state",
 "secrecy_years": 10,
 "poll_interval": "3s"}
J
  fi
  # The agent also reports the lab's fake AI agents (labs made before this
  # get the setting added).
  if ! jq -e .agentwatch.alert_interval "$LAB/agent.json" >/dev/null; then
    jq --arg d "$LAB/ai-agents" '.agentwatch = {enabled: true, interval: "1m", logs: true, alert_interval: "1m", homes: ["dana=\($d)/dana", "lee=\($d)/lee"]}' \
      "$LAB/agent.json" >"$LAB/agent.json.new" && mv "$LAB/agent.json.new" "$LAB/agent.json"
  fi
  say "Starting the agent"
  start agent "$agent" env REWRAP_AGENT_TOKEN="$(cat "$LAB/agent.token")" "$agent" --config "$LAB/agent.json"
  local i
  for i in $(seq 100); do
    [ "$(call "$api/agents" | jq -r --arg id "$(cat "$LAB/agent.id")" '.[] | select(.id == $id) | .online')" = true ] && break
    [ "$i" = 100 ] && die "the agent did not check in; see $LAB/agent.log"
    sleep 0.3
  done

  if [ ! -f "$LAB/seeded" ]; then
    say "First scan of the sample data"
    job scan ',"secrecy_years":10'
    say "Owners, applications and a supplier"
    seed
    touch "$LAB/seeded"
  fi

  cat <<T

The lab is running.
  Web UI:      $url   (sign in with the admin token)
  Admin token: $(token)
  Test Jira:   $jira   project SEC, email bot@example.com,
               API token $(sed -n 's/^JIRA_TOKEN=//p' "$LAB/lab.env")
  Jira board:  $jira/board   (the issues Rewrap opened; refreshes itself)
  Sample data: $LAB/demo/data
  Logs:        $LAB/server.log, agent.log, jira.log
T
  if [ "${LAB_SCIM:-}" = 1 ]; then
    echo "  SCIM:        $url/scim/v2   token in $LAB/lab.env (REWRAP_SCIM_TOKEN)"
  fi
  echo
  echo "Stop it with: scripts/local-lab.sh down"
}

# fake_agents makes two home folders with AI coding agents configured the
# way a security team would worry about: dana runs Claude Code in bypass
# mode with an unencrypted key in reach and an API key written in its
# settings; lee runs Cursor and Codex, asking first. Nothing here is a real
# credential. The lab's agent reports them to the AI agents page.
fake_agents() {
  local d="$LAB/ai-agents"
  [ -d "$d" ] && return
  say "Fake AI agents in $d"
  mkdir -p "$d/dana/.claude" "$d/dana/deploy" "$d/dana/.ssh" "$d/lee/.cursor" "$d/lee/.codex"
  printf '{"permissions":{"defaultMode":"bypassPermissions"},"env":{"OPENAI_API_KEY":"sk-lab-fake-%s"}}\n' "$(openssl rand -hex 12)" >"$d/dana/.claude/settings.json"
  printf '{"mcpServers":{"github":{"command":"npx","args":["-y","@modelcontextprotocol/server-github"],"env":{"GITHUB_TOKEN":"${GITHUB_TOKEN}"}}}}\n' >"$d/dana/.claude.json"
  openssl genrsa -out "$d/dana/deploy/site.key" 2048 2>/dev/null
  echo "not a real key" >"$d/dana/.ssh/id_ed25519"
  printf '{"mcpServers":{"linear":{"url":"https://mcp.linear.app/sse","type":"sse"}}}\n' >"$d/lee/.cursor/mcp.json"
  printf 'approval_policy = "on-request"\n' >"$d/lee/.codex/config.toml"
}

seed() {
  local d="$LAB/demo/data"
  # Name the organization and finish the first-run setup, so the web UI
  # opens on the Overview (a fresh server shows the setup steps instead).
  call -X PUT "$api/setup" -d '{"org_name":"Example Corp","completed":true}' >/dev/null
  # A supplier's CBOM (CycloneDX 1.6): what their gateway uses.
  call -X POST "$api/ee/plan/cbom?vendor=acme" --data-binary @- >/dev/null <<'J'
{"bomFormat":"CycloneDX","specVersion":"1.6","version":1,
 "metadata":{"component":{"type":"application","name":"Acme Gateway","version":"7.2"}},
 "components":[
  {"type":"library","bom-ref":"lib:tls","name":"tls-stack","version":"4.1"},
  {"type":"cryptographic-asset","bom-ref":"alg:rsa","name":"RSA-2048","cryptoProperties":{"assetType":"algorithm","algorithmProperties":{"primitive":"pke","nistQuantumSecurityLevel":0}}},
  {"type":"cryptographic-asset","bom-ref":"alg:ecdh","name":"ECDH-P-256","cryptoProperties":{"assetType":"algorithm","algorithmProperties":{"primitive":"key-agree","nistQuantumSecurityLevel":0}}},
  {"type":"cryptographic-asset","bom-ref":"alg:aes","name":"AES-256-GCM","cryptoProperties":{"assetType":"algorithm","algorithmProperties":{"primitive":"ae","nistQuantumSecurityLevel":5}}}],
 "dependencies":[{"ref":"lib:tls","dependsOn":["alg:ecdh","alg:rsa","alg:aes"]}]}
J
  # Applications with owners, deadlines and how long their data must stay
  # secret; one approved exception; two suppliers.
  call -X PUT "$api/ee/plan/config" --data-binary @- >/dev/null <<J
{"organization": "Example Corp",
 "systems": [
  {"id":"finance-backups","name":"Finance backups","owner":"finance-platform@example.com","classification":"restricted","secrecy_years":25,"exposure":"backup","hva":"yes","patterns":["$d/backups/","$d/archive/","$d/exports/"],"target_date":"2027-03-31"},
  {"id":"identity","name":"Identity and tokens","owner":"iam-team@example.com","classification":"confidential","exposure":"internet","patterns":["$d/tokens/","$d/keys/"],"target_date":"2027-06-30"},
  {"id":"edge","name":"Edge and certificates","owner":"netops@example.com","classification":"internal","exposure":"internet","patterns":["$d/certs/"],"target_date":"2027-09-30"},
  {"id":"dev-tools","name":"Developer tools","owner":"devex@example.com","team":"Developer Experience","patterns":["$LAB/ai-agents/lee"]}],
 "exceptions": [
  {"id":"EX-12","pattern":"$d/exports/customers-2016.zip","reason":"Vendor export format; replaced by the new CRM next quarter","approver":"ciso@example.com","expires":"2027-06-30","ticket":"SEC-4411"}],
 "vendors": [
  {"id":"acme","name":"Acme Networks","contact":"pq-program@acme.example","products":["Acme Gateway 7.2"],"status":"planned","roadmap":"Hybrid ML-KEM TLS in Gateway 8.0","due_date":"2027-06-30","last_reviewed":"2026-11-14"},
  {"id":"globex","name":"Globex Payroll","contact":"security@globex.example","status":"unknown","last_reviewed":"2025-08-01"}]}
J
}

connect_jira() {
  call -X PUT "$api/ee/tickets/settings" -d "{\"tracker\":\"jira\",\"url\":\"$jira\",\"project\":\"SEC\",\"email\":\"bot@example.com\",\"token\":\"$(sed -n 's/^JIRA_TOKEN=//p' "$LAB/lab.env")\"}" >/dev/null
}

sync_tickets() { # prints how many tickets it created, updated and closed
  call -X POST "$api/ee/tickets/sync?apply=true" -d '{}' |
    jq -r '[([.actions[]? | select(.kind == "create")] | length), ([.actions[]? | select(.kind == "update")] | length), ([.actions[]? | select(.kind == "close")] | length)] | @tsv'
}

at_risk() { call "$api/overview" | jq -r '"\(.quantum_vulnerable) \(.score)"'; }

check() {
  [ -f "$LAB/lab.env" ] || die "no lab in $LAB: run scripts/local-lab.sh up first"
  running server && running agent && running jira || die "the lab is not running: scripts/local-lab.sh up"
  local before after s1 s2 c u x
  say "1/8 The web UI answers"
  curl -sf "$url/" | grep -qi '<html' || die "no web UI at $url"
  say "2/8 A fresh scan finds quantum-vulnerable data"
  job scan ',"secrecy_years":10'
  read -r before s1 <<<"$(at_risk)"
  echo "    quantum-vulnerable: $before, exposure score $s1"
  [ "$before" -gt 0 ] || die "the scan found nothing at risk"
  say "3/8 Crypto-agility drill: a scenario on the inventory, saved for the trend, then rehearsed in a sandbox"
  local dr
  dr=$(call -X POST "$api/ee/drill/runs?scenario=quantum")
  echo "    quantum: agility score $(echo "$dr" | jq -r .score)/100, $(echo "$dr" | jq -r .affected) affected findings in $(echo "$dr" | jq -r '[.systems[] | select(.id != "")] | length') applications"
  [ "$(echo "$dr" | jq -r .affected)" -gt 0 ] || die "the drill found nothing affected"
  [ "$(echo "$dr" | jq -r '[.items[].path] | index("reencrypt") != null')" = true ] || die "the drill has no re-encryption work for the sample archives"
  call "$api/ee/drill?scenario=quantum&format=html" | grep -q "Crypto-agility drill" || die "no drill board report"
  [ "$(call "$api/ee/drill/runs?scenario=quantum" | jq length)" -gt 0 ] || die "the drill run was not saved"
  local rw reh
  rw=$(bin rewrap)
  "$rw" scan "$LAB/demo/data" --format json -o "$LAB/scan.json" >/dev/null 2>&1 || true
  reh=$("$rw" rehearsal --staging "$LAB/demo/data/" --keyring "$LAB/demo/keys/keyring.json" --pgp-key "$LAB/demo/keys/pgp-private.asc" --format json "$LAB/scan.json")
  echo "    rehearsal in a sandbox: $(echo "$reh" | jq -r '.counts.pass // 0') passed, $(echo "$reh" | jq -r '.counts.break // 0') broke; originals unchanged: $(echo "$reh" | jq -r .originals_unchanged)"
  [ "$(echo "$reh" | jq -r '.counts.pass // 0')" -gt 0 ] || die "the rehearsal passed nothing"
  [ "$(echo "$reh" | jq -r .originals_unchanged)" = true ] && [ "$(echo "$reh" | jq -r .sandbox_removed)" = true ] || die "the rehearsal touched the originals or left its sandbox"
  say "4/8 Tickets: one per application in the test Jira, a second sync changes nothing, and drill tickets"
  connect_jira
  read -r c u x <<<"$(sync_tickets)"
  echo "    first sync:  $c created, $u updated, $x closed"
  [ "$c" -gt 0 ] || die "the first sync created no tickets"
  read -r c u x <<<"$(sync_tickets)"
  echo "    second sync: $c created, $u updated, $x closed"
  [ "$c" = 0 ] && [ "$u" = 0 ] || die "the second sync changed tickets again"
  local dt
  dt=$(call -X POST "$api/ee/drill/tickets?scenario=quantum&apply=true" | jq '[.actions[] | select(.kind == "create")] | length')
  echo "    drill tickets: $dt opened (one per application with work), apart from the plan's"
  [ "$dt" -gt 0 ] || die "the drill opened no tickets"
  say "5/8 Fix: upgrade the sample data to post-quantum, then rescan"
  job migrate ',"policy":"pq-hybrid"'
  job scan ',"secrecy_years":10'
  read -r after s2 <<<"$(at_risk)"
  echo "    quantum-vulnerable: $before before, $after after; exposure score $s1 before, $s2 after"
  [ "$after" -lt "$before" ] || die "the fix did not reduce what is at risk"
  dr=$(call -X POST "$api/ee/drill/runs?scenario=quantum")
  echo "    drill after the fix: $(echo "$dr" | jq -r .affected) affected findings, agility score $(echo "$dr" | jq -r .score)/100"
  read -r c u x <<<"$(sync_tickets)"
  echo "    sync after the fix: $c created, $u updated, $x closed"
  [ $((u + x)) -gt 0 ] || die "the tickets did not follow the fix"
  say "6/8 SCIM"
  if [ -f "$LAB/server.json" ] && grep -q scim "$LAB/server.json"; then
    local st
    st=$(sed -n 's/^REWRAP_SCIM_TOKEN=//p' "$LAB/lab.env")
    curl -sf -H "Authorization: Bearer $st" "$url/scim/v2/Users" | jq -e '.schemas' >/dev/null || die "SCIM did not answer"
    [ "$(curl -s -o /dev/null -w '%{http_code}' -H 'Authorization: Bearer wrong' "$url/scim/v2/Users")" = 401 ] || die "SCIM accepted a wrong token"
    echo "    SCIM answers, and refuses a wrong token"
  else
    echo "    skipped (start the lab with LAB_SCIM=1 to include it)"
  fi
  say "7/8 AI agents: the agent reports the lab's fake agents, the policy flags them, tickets per owner"
  local aw i secret
  for i in $(seq 60); do
    aw=$(call "$api/ee/agentwatch")
    [ "$(echo "$aw" | jq '.totals.machines // 0')" -ge 1 ] && break
    [ "$i" = 60 ] && die "no AI agent report from the lab's agent; see $LAB/agent.log"
    sleep 1
  done
  echo "    $(echo "$aw" | jq -r '"\(.totals.agents) agents, \(.totals.bypass // 0) in bypass mode, \(.totals.reach_secrets // 0) can read keys, \((.totals.violations_critical // 0) + (.totals.violations_high // 0)) critical or high violations"')"
  [ "$(echo "$aw" | jq '.totals.bypass // 0')" -ge 1 ] || die "the bypass agent was not flagged"
  [ "$(echo "$aw" | jq '.totals.violations_critical // 0')" -ge 1 ] || die "no critical violation"
  secret=$(jq -r .env.OPENAI_API_KEY "$LAB/ai-agents/dana/.claude/settings.json")
  if call "$api/ee/agentwatch/export" | grep -qF "$secret" || echo "$aw" | grep -qF "$secret"; then
    die "a credential's value left the machine"
  fi
  echo "    the API key in dana's settings is reported by name only"
  connect_jira
  read -r c u <<<"$(call -X POST "$api/ee/agentwatch/tickets?apply=true" -d '{}' | jq -r '[([.actions[] | select(.kind == "create" or .kind == "update")] | length), ([.actions[] | select(.kind == "unchanged")] | length)] | @tsv')"
  echo "    tickets: $c created or updated, $u unchanged"
  [ $((c + u)) -ge 1 ] || die "no AI agent ticket in the test Jira"
  say "8/8 Alerts: an agent touches a protected key, and the alert reaches the lab's webhook within 2 minutes"
  local d="$LAB/ai-agents/dana" since n
  call -X PUT "$api/ee/agentwatch/policy" -d "{\"name\":\"lab\",\"protected_paths\":[\"$d/deploy/**\"]}" >/dev/null
  call -X PUT "$api/ee/agentwatch/alerts" -d "{\"webhook_url\":\"$jira/hooks/lab\",\"min_severity\":\"high\"}" >/dev/null
  mkdir -p "$d/.claude/projects/lab"
  since=$(date -u +%Y-%m-%dT%H:%M:%SZ)
  printf '{"type":"assistant","timestamp":"%s","cwd":"%s","message":{"content":[{"type":"tool_use","name":"Read","input":{"file_path":"%s/deploy/site.key"}}]}}\n' \
    "$since" "$d" "$d" >>"$d/.claude/projects/lab/session.jsonl"
  for n in $(seq 75); do
    curl -sf "$jira/hooks/lab" | jq -e '[.[] | select(.alert.rule == "protected-touched")] | length > 0' >/dev/null && break
    [ "$n" = 75 ] && die "no alert reached $jira/hooks/lab within 150 seconds; see $LAB/agent.log"
    sleep 2
  done
  echo "    alert received after about $((n * 2)) seconds: $(curl -sf "$jira/hooks/lab" | jq -r '[.[] | select(.alert.rule == "protected-touched")][0].alert.message')"
  echo
  echo "All checks passed. The fix changed the sample data: scripts/local-lab.sh reset starts over."
}

status() {
  local p
  for p in server agent jira; do
    if running $p; then echo "$p: running (pid $(cat "$LAB/$p.pid"))"; else echo "$p: stopped"; fi
  done
  [ -f "$LAB/lab.env" ] && echo "Web UI: $url   admin token: $(token)"
  return 0
}

down() {
  stop agent; stop jira; stop server
  echo "Stopped. The data stays in $LAB; scripts/local-lab.sh up starts it again."
}

reset() {
  down >/dev/null
  case $LAB in "$HOME"/*) ;; *) die "refusing to delete $LAB: it is not under your home folder" ;; esac
  [ -f "$LAB/lab.env" ] || [ ! -e "$LAB" ] || die "refusing to delete $LAB: it does not look like a lab"
  rm -rf -- "${LAB:?}"
  echo "Deleted $LAB."
}

case ${1:-} in
  up) up ;;
  status) status ;;
  check) check ;;
  down) down ;;
  reset) reset ;;
  *) sed -n '2,22p' "$0" | sed 's/^# \{0,1\}//'; exit 2 ;;
esac
