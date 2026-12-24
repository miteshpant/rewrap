#!/usr/bin/env bash
# Runs every command in docs/testing-every-command.md, in order, in one
# shell, and checks each step's output (<!-- expect: REGEX -->) and exit
# code (<!-- exit: N -->, default 0). Steps marked <!-- skip --> need a
# person, the internet, Docker or Windows; <!-- background --> steps keep
# running. The corpus, results and lab go in a temporary folder under the
# home, with their own ports; nothing of yours is used.
#
#   scripts/test-every-command.sh            build the binaries from this checkout
#   REWRAP_BIN=dir scripts/test-every-command.sh   test released binaries in dir
#
# The steps run under zsh when it is installed (macOS's own shell, and the
# stricter one: it does not split "$VAR" into words), else bash; TEST_SHELL
# chooses.
set -uo pipefail
cd "$(dirname "$0")/.."
repo=$(pwd)
work=$(mktemp -d "$HOME/.rewrap-every-command.XXXXXX")
LAB_PORT=${LAB_PORT:-18971}
JIRA_PORT=${JIRA_PORT:-18972}
export LAB="$work/lab" LAB_PORT JIRA_PORT
cleanup() {
  "$repo/scripts/local-lab.sh" down >/dev/null 2>&1
  # Everything this run started has its folder in its command line.
  pkill -f -- "$work/" 2>/dev/null
  sleep 0.5
  rm -rf "${work:?}"
}
trap cleanup EXIT

if [ -z "${REWRAP_BIN:-}" ]; then
  mkdir -p "$work/bin"
  for c in rewrap rewrap-server rewrap-agent; do go build -o "$work/bin/$c" "./cmd/$c" || exit 1; done
  go build -tags rewrap_agentwatch -o "$work/bin/rewrap-agentwatch" ./cmd/rewrap || exit 1
  REWRAP_BIN="$work/bin"
fi
export REWRAP_BIN PATH="$REWRAP_BIN:$PATH"
# The corpus program, built once (go run would rebuild it in each step).
go build -o "$work/corpus-gen" ./internal/corpus || exit 1

python3 - "$repo/docs/testing-every-command.md" "$work" "$repo" "$LAB_PORT" "$JIRA_PORT" >"$work/steps.sh" <<'PY'
import re, shlex, sys
doc, work, repo, lab_port, jira_port = sys.argv[1:]
text = open(doc).read()
subs = [("~/src/rewrap", repo), ("~/rewrap-corpus", work + "/corpus"), ("~/rewrap-test", work + "/test"),
        ("$HOME/rewrap-test", work + "/test"), ("~/rewrap-lab", work + "/lab"),
        ("127.0.0.1:8090", "127.0.0.1:" + lab_port), ("127.0.0.1:18300", "127.0.0.1:" + jira_port),
        ("go run ./internal/corpus", work + "/corpus-gen")]
title = ""
n = 0
pos = 0
out = []
for m in re.finditer(r"^(###? [^\n]*)$|^```bash\n(.*?)^```\n((?:<!--.*?-->\n)*)", text, re.M | re.S):
    if m.group(1):
        title = m.group(1).lstrip("# ")
        continue
    block, marks = m.group(2), m.group(3)
    if "<!-- skip -->" in marks:
        continue
    for a, b in subs:
        block = block.replace(a, b)
    n += 1
    expect = re.search(r"<!-- expect: (.*?) -->", marks)
    code = re.search(r"<!-- exit: (\d+) -->", marks)
    label = f"{n}. {title}"
    if "<!-- background -->" in marks:
        out.append(f"echo {shlex.quote('== ' + label + ' (background)')}\n(\n{block}) >\"$out/{n}.txt\" 2>&1 &\n"
                   f"for i in $(seq 100); do [ -s {shlex.quote(work)}/corpus/endpoints/targets.txt ] && break; sleep 0.3; done\n")
        continue
    out.append(f"echo {shlex.quote('== ' + label)}\n{{\n{block}}} >\"$out/{n}.txt\" 2>&1\n"
               f"check {n} $? {code.group(1) if code else 0} {shlex.quote(expect.group(1) if expect else '')} {shlex.quote(label)}\n")
print("".join(out))
PY

out="$work/out"; mkdir -p "$out"
shell=${TEST_SHELL:-$(command -v zsh || command -v bash)}
total=$(grep -c '^check ' "$work/steps.sh")
{
  printf 'out=%q\nfails=0\n' "$out"
  cat <<'SH'
check() { # step exit-code wanted-code regex label
  local why=""
  [ "$2" = "$3" ] || why="exit $2, wanted $3"
  if [ -z "$why" ] && [ -n "$4" ] && ! grep -Eq -- "$4" "$out/$1.txt"; then why="no line matches /$4/"; fi
  if [ -n "$why" ]; then
    fails=$((fails + 1))
    echo "FAIL $5: $why" >&2
    sed 's/^/    /' "$out/$1.txt" | tail -25 >&2
  fi
}
SH
  cat "$work/steps.sh"
  echo 'exit $fails'
} >"$work/run.sh"
echo "running the steps with $shell"
"$shell" "$work/run.sh"
fails=$?
if [ "$fails" -gt 0 ]; then
  echo "every-command test: $fails of $total steps failed ($(basename "$shell"))" >&2
  exit 1
fi
echo "every-command test: all $total steps passed ($(basename "$shell"))"
