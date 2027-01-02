#!/usr/bin/env bash
# rewrap-finder and rewrap-scanner write nothing but their output file.
#
# They are meant to run on machines that hold sensitive data, so a security
# reviewer asks: does a read-only scan leave anything behind? This test runs
# both programs on a planted folder (keys, an archive, a compressed file, a
# symlink out of the folder, a named pipe, an unreadable file, a read-only
# file), with HOME, TMPDIR, XDG folders and the working folder all inside a
# sandbox, and checks two things:
#   1. every file and folder in the sandbox, the scanned data included, is
#      exactly as before (type, mode, size, modification time, contents),
#      apart from the output folder;
#   2. with strace (Linux), no system call by either program or its children
#      opened a file for writing, created, renamed, removed or linked one, or
#      changed a mode or owner, anywhere but the output folder (and /dev/null
#      or /dev/tty).
#   scripts/test-writes-nothing.sh <bin dir with rewrap-finder and rewrap-scanner>
set -euo pipefail
bin=$(cd "$1" && pwd)
here=$(cd "$(dirname "$0")" && pwd)
for b in rewrap-finder rewrap-scanner; do [ -x "$bin/$b" ] || { echo "FAIL: no $bin/$b"; exit 1; }; done
sand=$(mktemp -d) snaps=$(mktemp -d)
trap 'chmod -R u+rwX "$sand" 2>/dev/null; rm -rf "$sand" "$snaps"' EXIT
fail() { echo "FAIL: $*"; exit 1; }

data=$sand/data out=$sand/out
mkdir -p "$data/keys" "$data/nested/deep" "$out" "$sand/home" "$sand/tmp" "$sand/cwd" "$sand/outside"
openssl genrsa -out "$data/keys/server.key" 2048 2>/dev/null
openssl req -x509 -new -key "$data/keys/server.key" -subj /CN=test -days 30 -out "$data/keys/server.crt" 2>/dev/null
printf 'ssl_ciphers ECDHE-RSA-AES128-GCM-SHA256;\nssl_protocols TLSv1.2;\n' >"$data/nested/nginx.conf"
(cd "$data/keys" && zip -q ../bundle.zip server.crt)
gzip -c "$data/keys/server.crt" >"$data/nested/deep/cert.pem.gz"
echo secret >"$sand/outside/target.txt"
ln -s "$sand/outside/target.txt" "$data/link-out"
mkfifo "$data/pipe"
echo hidden >"$data/unreadable.key"; chmod 000 "$data/unreadable.key"
cp "$data/keys/server.key" "$data/keys/readonly.key"; chmod 444 "$data/keys/readonly.key"

# Everything in the sandbox but the output folder: type, mode, size and
# modification time of each entry, and a checksum of each readable file.
snapshot() {
  (cd "$sand" && find . -path ./out -prune -o -printf '%y %m %s %T@ %p\n' | sort) >"$1"
  (cd "$sand" && find . -path ./out -prune -o -type f -readable -print0 | sort -z | xargs -0 -r sha256sum) >>"$1"
}
snapshot "$snaps/before"

# Run a program in the sandbox, under strace when it is installed. -y
# names the file behind every descriptor, so calls on descriptors and
# paths relative to a directory descriptor can be checked.
traced=0
calls=open,openat,openat2,creat,mkdir,mkdirat,rmdir,unlink,unlinkat,rename,renameat,renameat2,link,linkat,symlink,symlinkat,truncate,ftruncate,fallocate,chmod,fchmod,fchmodat,chown,fchown,fchownat,lchown,utime,utimes,futimesat,utimensat,mknod,mknodat,setxattr,lsetxattr,fsetxattr,removexattr,lremovexattr,fremovexattr,connect,sendto,sendmsg,sendmmsg,io_uring_setup,open_by_handle_at,name_to_handle_at
if [ "${REWRAP_REQUIRE_STRACE:-}" = 1 ] && ! command -v strace >/dev/null; then
  fail "strace is required (REWRAP_REQUIRE_STRACE=1) but not installed"
fi
run() { # run <trace name> <program> <args...>
  local name=$1; shift
  local env=(env -i PATH=/usr/bin:/bin HOME="$sand/home" TMPDIR="$sand/tmp" XDG_CONFIG_HOME="$sand/home/.config" XDG_CACHE_HOME="$sand/home/.cache" XDG_DATA_HOME="$sand/home/.local/share" XDG_STATE_HOME="$sand/home/.local/state")
  if command -v strace >/dev/null; then
    traced=1
    (cd "$sand/cwd" && "${env[@]}" strace -f -y -qq -o "$snaps/$name.trace" -e trace="$calls" "$@")
  else
    (cd "$sand/cwd" && "${env[@]}" "$@")
  fi
}
writes() { python3 "$here/lib/strace_writes.py" "$out" "$sand/cwd" "$@"; }

run discover "$bin/rewrap-finder" discover --path "$data" -o "$out/sources.json" >/dev/null
[ -s "$out/sources.json" ] || fail "the finder wrote no source list"
set +e
run scan-list "$bin/rewrap-scanner" scan --sources "$out/sources.json" --format json -o "$out/scan.json" >/dev/null 2>&1
code=$?
run scan-path "$bin/rewrap-scanner" scan --format cbom -o "$out/cbom.json" "$data" >/dev/null 2>&1
code2=$?
# The MCP server for AI agents runs the same read-only commands: a whole
# session (scan, libs, misuse, drill, explain) must write nothing either.
printf '%s\n' \
  '{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-06-18"}}' \
  '{"jsonrpc":"2.0","method":"notifications/initialized"}' \
  '{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"scan","arguments":{"target":"."}}}' \
  '{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"libs","arguments":{"target":"."}}}' \
  '{"jsonrpc":"2.0","id":4,"method":"tools/call","params":{"name":"misuse","arguments":{"target":"."}}}' \
  '{"jsonrpc":"2.0","id":5,"method":"tools/call","params":{"name":"drill","arguments":{"target":".","scenario":"nist-2027"}}}' \
  '{"jsonrpc":"2.0","id":6,"method":"tools/call","params":{"name":"explain","arguments":{"algorithm":"ECDSA-P256"}}}' \
  >"$out/mcp-in.jsonl"
run scan-mcp "$bin/rewrap-scanner" mcp --root "$data" <"$out/mcp-in.jsonl" >"$out/mcp-out.jsonl" 2>/dev/null
code3=$?
set -e
[ "$code" -le 3 ] || fail "the scanner exited $code (source list)"
[ "$code2" -le 3 ] || fail "the scanner exited $code2 (folder)"
[ -s "$out/scan.json" ] && [ -s "$out/cbom.json" ] || fail "the scanner wrote no report"
grep -q 'server.key' "$out/scan.json" || fail "the scan found nothing: the test would prove nothing"
[ "$code3" -eq 0 ] || fail "the MCP server exited $code3"
grep -q 'server.key' "$out/mcp-out.jsonl" || fail "the MCP session found nothing: the test would prove nothing"

snapshot "$snaps/after"
if ! diff -u "$snaps/before" "$snaps/after" >"$snaps/diff"; then
  cat "$snaps/diff"; fail "something outside the output folder changed"
fi
[ "$(cat "$sand/outside/target.txt")" = secret ] || fail "the file behind the symlink changed"

if [ "$traced" = 1 ]; then
  bad=$(writes "$snaps"/discover.trace "$snaps"/scan-*.trace)
  [ -z "$bad" ] || { echo "$bad" | head -20; fail "a program wrote outside the output folder"; }
  echo "traced: no write or network connection outside the output folder"
else
  echo "strace is not installed: checked the sandbox snapshot only"
fi

# Self-check: each kind of write must be caught, or the test proves
# nothing. The snapshot must see a planted file; the trace, each of these
# (review PF-6): a write under a folder whose name contains "open", the
# second path of a rename, an out/../ escape, a call on a descriptor, a
# relative path, and a network connection.
run leak /bin/sh -c 'echo x >"$HOME/.leak"'
snapshot "$snaps/leaked"
diff -q "$snaps/before" "$snaps/leaked" >/dev/null && fail "self-check: the snapshot did not see a planted write"
if [ "$traced" = 1 ]; then
  echo keep >"$out/to-move"; echo ro >"$sand/outside/ro"
  for planted in \
    'import os; os.makedirs(os.environ["HOME"]+"/.cache/openssl/x")' \
    'import os,sys; os.rename(sys.argv[1]+"/to-move", sys.argv[2]+"/moved")' \
    'import sys; open(sys.argv[1]+"/../outside/trav","w").write("x")' \
    'import os,sys; fd=os.open(sys.argv[2]+"/ro", os.O_RDONLY); os.fchmod(fd, 0o600)' \
    'import os; open("relative-leak","w").write("x")' \
    'import socket; s=socket.socket(); s.settimeout(1)
try: s.connect(("127.0.0.1", 9))
except OSError: pass'; do
    run planted /usr/bin/python3 -c "$planted" "$out" "$sand/outside" 2>/dev/null || true
    [ -n "$(writes "$snaps/planted.trace")" ] || fail "self-check: the trace missed: $planted"
  done
fi
echo "finder and scanner wrote nothing outside their output: ok"
