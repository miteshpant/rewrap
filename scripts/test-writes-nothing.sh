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

# Run a program in the sandbox, under strace when it is installed.
traced=0
run() { # run <trace name> <program> <args...>
  local name=$1; shift
  local env=(env -i PATH=/usr/bin:/bin HOME="$sand/home" TMPDIR="$sand/tmp" XDG_CONFIG_HOME="$sand/home/.config" XDG_CACHE_HOME="$sand/home/.cache" XDG_DATA_HOME="$sand/home/.local/share" XDG_STATE_HOME="$sand/home/.local/state")
  if command -v strace >/dev/null; then
    traced=1
    (cd "$sand/cwd" && "${env[@]}" strace -f -qq -o "$snaps/$name.trace" \
      -e trace=open,openat,openat2,creat,mkdir,mkdirat,rename,renameat,renameat2,unlink,unlinkat,rmdir,link,linkat,symlink,symlinkat,truncate,ftruncate,chmod,fchmod,fchmodat,chown,fchown,fchownat,lchown,utimensat,mknod,mknodat \
      "$@")
  else
    (cd "$sand/cwd" && "${env[@]}" "$@")
  fi
}

run discover "$bin/rewrap-finder" discover --path "$data" -o "$out/sources.json" >/dev/null
[ -s "$out/sources.json" ] || fail "the finder wrote no source list"
set +e
run scan-list "$bin/rewrap-scanner" scan --sources "$out/sources.json" --format json -o "$out/scan.json" >/dev/null 2>&1
code=$?
run scan-path "$bin/rewrap-scanner" scan --format cbom -o "$out/cbom.json" "$data" >/dev/null 2>&1
set -e
[ "$code" -le 3 ] || fail "the scanner exited $code"
[ -s "$out/scan.json" ] && [ -s "$out/cbom.json" ] || fail "the scanner wrote no report"
grep -q 'server.key' "$out/scan.json" || fail "the scan found nothing: the test would prove nothing"

snapshot "$snaps/after"
if ! diff -u "$snaps/before" "$snaps/after" >"$snaps/diff"; then
  cat "$snaps/diff"; fail "something outside the output folder changed"
fi
[ "$(cat "$sand/outside/target.txt")" = secret ] || fail "the file behind the symlink changed"

# The calls in a trace that wrote outside the output folder: an open with
# O_WRONLY, O_RDWR, O_CREAT or O_TRUNC, or any other call traced, unless it
# failed (= -1). A call strace shows as unfinished counts as made.
writes() {
  cat "$@" | grep -v ' = -1 ' | awk -v out="$out/" '
    /open/ && !/O_WRONLY|O_RDWR|O_CREAT|O_TRUNC/ { next }
    {
      if (match($0, /"[^"]*"/)) { p = substr($0, RSTART + 1, RLENGTH - 2) } else { next }
      if (index(p, out) == 1 || p == "/dev/null" || p == "/dev/tty") next
      print
    }'
}
if [ "$traced" = 1 ]; then
  bad=$(writes "$snaps"/discover.trace "$snaps"/scan-*.trace)
  [ -z "$bad" ] || { echo "$bad" | head -20; fail "a program wrote outside the output folder"; }
  echo "traced: no write outside the output folder"
fi

# Self-check: a program that does write outside the output folder must be
# caught by both checks, or the test proves nothing.
run leak /bin/sh -c 'echo x >"$HOME/.leak"; mkdir "$TMPDIR/cache"'
snapshot "$snaps/leaked"
diff -q "$snaps/before" "$snaps/leaked" >/dev/null && fail "self-check: the snapshot did not see a planted write"
if [ "$traced" = 1 ] && [ -z "$(writes "$snaps/leak.trace")" ]; then
  fail "self-check: the trace did not see a planted write"
fi
echo "finder and scanner wrote nothing outside their output: ok"
