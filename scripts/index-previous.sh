#!/usr/bin/env bash
# Restores an index's previous results (latest.json, history.json) into DIR.
#
#   scripts/index-previous.sh BRANCH ARTIFACT DIR
#
# The results normally live on a data branch (BRANCH). If that branch is
# missing (for example deleted by a branch clean-up), they are rebuilt from
# the index's earlier workflow runs: the newest run's latest.json, and the
# history of every run still kept (GitHub keeps artifacts for 90 days).
# Needs GH_TOKEN with actions: read when the branch is missing.
set -euo pipefail
branch=$1 artifact=$2 dir=$3
mkdir -p "$dir"
if git ls-remote --exit-code --heads origin "$branch" >/dev/null; then
  git fetch -q origin "$branch"
  git show "origin/$branch:latest.json" > "$dir/latest.json" || true
  git show "origin/$branch:history.json" > "$dir/history.json" || true
  echo "Previous results from the $branch branch"
  exit 0
fi
echo "::warning::The $branch branch is missing; rebuilding history from earlier runs' artifacts"
tmp=$(mktemp -d)
ids=$(gh api "repos/$GITHUB_REPOSITORY/actions/artifacts?name=$artifact&per_page=20" \
  --jq '.artifacts[] | select(.expired | not) | .id' || true)
n=0
for id in $ids; do
  mkdir -p "$tmp/$n"
  if gh api "repos/$GITHUB_REPOSITORY/actions/artifacts/$id/zip" > "$tmp/$n.zip" 2>/dev/null &&
     unzip -q -o "$tmp/$n.zip" -d "$tmp/$n" latest.json history.json 2>/dev/null; then
    n=$((n + 1))
  fi
done
if [ "$n" = 0 ]; then
  echo "No earlier results found; starting a new history"
  exit 0
fi
# Artifacts are listed newest first: the first holds the latest snapshot.
cp "$tmp/0/latest.json" "$dir/latest.json"
python3 - "$tmp" "$n" "$dir/history.json" <<'PY'
import json, sys
tmp, n, out = sys.argv[1], int(sys.argv[2]), sys.argv[3]
points = {}
for i in reversed(range(n)):  # oldest first, so newer runs win for the same day
    try:
        for p in json.load(open(f"{tmp}/{i}/history.json")):
            points[p["date"]] = p
    except (OSError, ValueError, KeyError, TypeError):
        pass
json.dump([points[d] for d in sorted(points)], open(out, "w"), indent=1)
print(f"History rebuilt from {n} earlier runs: {len(points)} dated points")
PY
