#!/usr/bin/env bash
# Builds one container image target of the Dockerfile for this machine and
# checks what it holds: /usr/local/bin has exactly that image's binaries
# (a split image carries only its own program, so the scanner image cannot
# migrate), and its entry point prints the version.
#   scripts/check-images.sh [all|finder|scanner|remediator|agentwatch ...]   (default: all five)
set -euo pipefail
cd "$(dirname "$0")/.."
targets=("$@"); [ ${#targets[@]} -gt 0 ] || targets=(all finder scanner remediator agentwatch)
fail() { echo "FAIL: $*"; exit 1; }
for t in "${targets[@]}"; do
  case "$t" in
    all) want="rewrap rewrap-agent rewrap-server" ;;
    finder|scanner|remediator|agentwatch) want="rewrap-$t" ;;
    *) fail "unknown target $t" ;;
  esac
  tag="rewrap-check-$t:local"
  docker build -q --target "$t" --build-arg VERSION=v0.0.0-check -t "$tag" . >/dev/null
  id=$(docker create "$tag")
  got=$(docker export "$id" | tar -t | sed -n 's#^usr/local/bin/\(..*\)$#\1#p' | sort | tr '\n' ' ' | sed 's/ $//')
  docker rm -f "$id" >/dev/null
  [ "$got" = "$want" ] || fail "$t image: /usr/local/bin holds \"$got\", want \"$want\""
  # Read all of it, then keep the first line: "| head -1" can kill docker
  # with SIGPIPE, which pipefail turns into a failure (exit 141).
  out=$(docker run --rm "$tag" version 2>&1)
  out=${out%%$'\n'*}
  case "$out" in *v0.0.0-check*) ;; *) fail "$t image: version printed \"$out\"" ;; esac
  if [ "$t" = scanner ]; then
    refused=$(docker run --rm "$tag" migrate /work 2>&1 || true)
    case "$refused" in *'unknown command "migrate"'*) ;; *) fail "scanner image: migrate not refused: $refused" ;; esac
  fi
  echo "$t image: $got; $out"
done
