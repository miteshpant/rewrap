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
#   REWRAP_KEEP=1 ...    leave the lab running and the corpus in place
#   REWRAP_SPLIT=1 ...   run each step's command in the program that ships it
#                        (rewrap-finder, rewrap-scanner, rewrap-remediator,
#                        rewrap-agentwatch; rewrap only for its own commands),
#                        check each program refuses the others' commands, and
#                        list which program ran what
#
# The steps run under zsh when it is installed (macOS's own shell, and the
# stricter one: it does not split "$VAR" into words), else bash; TEST_SHELL
# chooses.
set -uo pipefail
cd "$(dirname "$0")/.."
repo=$(pwd)
if [ -n "${REWRAP_WORK:-}" ]; then # a fixed folder, such as /srv/example for a recording
  mkdir -p "$REWRAP_WORK" && [ -z "$(ls -A "$REWRAP_WORK")" ] || { echo "REWRAP_WORK must be a new or empty folder" >&2; exit 1; }
  work=$REWRAP_WORK
else
  work=$(mktemp -d "$HOME/.rewrap-every-command.XXXXXX")
fi
LAB_PORT=${LAB_PORT:-18971}
JIRA_PORT=${JIRA_PORT:-18972}
export LAB="$work/lab" LAB_PORT JIRA_PORT
cleanup() {
  if [ "${REWRAP_KEEP:-}" = 1 ]; then
    # Keep the lab and the corpus (to record or look around): stop with
    # LAB=$LAB scripts/local-lab.sh down, then delete the folder.
    echo "kept: $work (lab $LAB on port $LAB_PORT)"
    return
  fi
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
  for v in finder scanner remediator; do
    go build -tags "rewrap_$v" -o "$work/bin/rewrap-$v" ./cmd/rewrap || exit 1
  done
  REWRAP_BIN="$work/bin"
fi
export REWRAP_BIN PATH="$REWRAP_BIN:$PATH"
if [ "${REWRAP_SPLIT:-}" = 1 ]; then
  # Which program ships each command (cmd/rewrap/variants_test.go).
  finder="assign discover reconcile"
  scanner="aws azure drill gcp import-cbom k8s libs misuse report scan traffic windows inspect pqcheck policies verify"
  remediator="age cert cms decrypt demo encrypt fix keygen keys migrate pgp plan rehearsal remediate sign"
  agentwatch="agents enforce"
  for b in rewrap-finder rewrap-scanner rewrap-remediator rewrap-agentwatch; do
    [ -x "$REWRAP_BIN/$b" ] || { echo "REWRAP_SPLIT needs $REWRAP_BIN/$b" >&2; exit 1; }
  done
  # The boundary: each program runs its own commands and refuses the others'.
  bad=0
  for pair in "rewrap-finder:$finder" "rewrap-scanner:$scanner" "rewrap-remediator:$remediator" "rewrap-agentwatch:$agentwatch"; do
    b=${pair%%:*} own=${pair#*:}
    for c in $finder $scanner $remediator $agentwatch board owners tickets up index; do
      out=$("$REWRAP_BIN/$b" "$c" -h 2>&1)
      case " $own " in
        *" $c "*) if printf '%s' "$out" | grep -q "unknown command"; then echo "FAIL boundary: $b does not run $c" >&2; bad=$((bad + 1)); fi ;;
        *) case "$b:$c" in rewrap-remediator:inspect | rewrap-remediator:pqcheck | rewrap-remediator:policies | rewrap-remediator:verify) continue ;; esac
           if ! printf '%s' "$out" | grep -q "unknown command"; then echo "FAIL boundary: $b accepts $c" >&2; bad=$((bad + 1)); fi ;;
      esac
    done
  done
  [ "$bad" = 0 ] || { echo "every-command test: $bad boundary failures" >&2; exit 1; }
  echo "boundary: each program runs its own commands and refuses the others'"
  # A rewrap in front of the real one sends each command to its program.
  mkdir -p "$work/split"
  {
    echo '#!/usr/bin/env bash'
    printf 'bin=%q log=%q\n' "$REWRAP_BIN" "$work/dispatch.log"
    echo 'c=${1:-}; p=rewrap'
    echo 'case " '"$finder"' " in *" $c "*) p=rewrap-finder ;; esac'
    echo 'case " '"$scanner"' " in *" $c "*) p=rewrap-scanner ;; esac'
    echo 'case " '"$remediator"' " in *" $c "*) p=rewrap-remediator ;; esac'
    echo 'case " '"$agentwatch"' " in *" $c "*) p=rewrap-agentwatch ;; esac'
    echo '[ "$c" = version ] && p=rewrap'
    echo 'echo "$p $c" >>"$log"'
    echo 'exec "$bin/$p" "$@"'
  } >"$work/split/rewrap"
  chmod +x "$work/split/rewrap"
  # Steps that name a program directly are logged too.
  for b in rewrap-finder rewrap-scanner rewrap-remediator rewrap-agentwatch; do
    printf '#!/usr/bin/env bash\necho "%s ${1:-}" >>%q\nexec %q "$@"\n' "$b" "$work/dispatch.log" "$REWRAP_BIN/$b" >"$work/split/$b"
    chmod +x "$work/split/$b"
  done
  export PATH="$work/split:$PATH"
fi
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
if [ "${REWRAP_SPLIT:-}" = 1 ]; then
  echo "commands run, by program:"
  sort "$work/dispatch.log" | uniq -c | awk '{print "  " $2 ": " $3 " (" $1 "x)"}' | sort
  for pair in "rewrap-finder:$finder" "rewrap-scanner:$scanner" "rewrap-remediator:$remediator" "rewrap-agentwatch:$agentwatch"; do
    b=${pair%%:*}
    grep -q "^$b " "$work/dispatch.log" || { echo "every-command test: no step ran $b" >&2; exit 1; }
    missed=""
    for c in ${pair#*:}; do grep -q "^$b $c\$" "$work/dispatch.log" || missed="$missed $c"; done
    [ -z "$missed" ] || echo "  not run by any step in $b:$missed"
  done
fi
echo "every-command test: all $total steps passed ($(basename "$shell"))"
