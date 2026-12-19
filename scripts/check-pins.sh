#!/usr/bin/env bash
# Fails when a workflow or the Action uses a third-party action by a
# movable tag or branch instead of a full commit SHA. Tags can be moved
# by whoever controls the upstream repository; a SHA cannot.
set -euo pipefail
cd "$(dirname "$0")/.."
bad=$(grep -HnE '^\s*-?\s*uses:\s' .github/workflows/*.yml action.yml \
  | grep -vE 'uses:\s*\./' \
  | grep -vE 'uses:\s*[^@[:space:]]+@[0-9a-f]{40}(\s|$)' || true)
if [ -n "$bad" ]; then
  echo "actions not pinned to a commit SHA:" >&2
  echo "$bad" >&2
  exit 1
fi
# Container base images: pinned by digest for the same reason. A FROM that
# names an earlier stage of the same Dockerfile (FROM base AS scanner) pulls
# nothing, so it needs no digest.
bad=$(awk '
  /^FROM[ \t]/ {
    img = $2; for (i = 2; i <= NF; i++) if ($i !~ /^--/) { img = $i; break }
    if (!(img in stage) && img !~ /@sha256:[0-9a-f]{64}$/) printf "Dockerfile:%d:%s\n", NR, $0
    for (i = 1; i < NF; i++) if (toupper($i) == "AS") stage[$(i+1)] = 1
  }' Dockerfile)
if [ -n "$bad" ]; then
  echo "base images not pinned by digest:" >&2
  echo "$bad" >&2
  exit 1
fi
