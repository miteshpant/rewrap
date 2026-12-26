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
tmp=$(mktemp -d)

# fetch_artifacts downloads the index's earlier results (newest first) into
# $tmp/0, $tmp/1, ... and sets n to how many it got.
n=0
fetch_artifacts() {
  local ids id
  ids=$(gh api "repos/$GITHUB_REPOSITORY/actions/artifacts?name=$artifact&per_page=20" \
    --jq '.artifacts[] | select(.expired | not) | .id' || true)
  for id in $ids; do
    mkdir -p "$tmp/$n"
    if gh api "repos/$GITHUB_REPOSITORY/actions/artifacts/$id/zip" > "$tmp/$n.zip" 2>/dev/null &&
       unzip -q -o "$tmp/$n.zip" -d "$tmp/$n" latest.json history.json 2>/dev/null; then
      n=$((n + 1))
    fi
  done
}

# fill_categories adds each category's percentage to history points that
# lack it (points written before categories were kept), from the earlier
# runs' latest.json, so per-category trend lines reach back that far.
fill_categories() {
  python3 - "$tmp" "$n" "$dir/history.json" <<'PY'
import json, sys
tmp, n, path = sys.argv[1], int(sys.argv[2]), sys.argv[3]
try:
    hist = json.load(open(path))
except (OSError, ValueError):
    sys.exit(0)
by_day = {}
for i in range(n):
    try:
        s = json.load(open(f"{tmp}/{i}/latest.json"))
        day = s["date"][:10]
        cats = s["summary"].get("categories") or {}
        if day not in by_day and cats:
            by_day[day] = {k: v.get("percent_pq", 0) for k, v in cats.items()}
    except (OSError, ValueError, KeyError, TypeError):
        pass
filled = 0
for p in hist:
    if not p.get("categories") and p.get("date") in by_day:
        p["categories"] = by_day[p["date"]]
        filled += 1
json.dump(hist, open(path, "w"), indent=1)
print(f"Filled category figures for {filled} earlier history points")
PY
}

if git ls-remote --exit-code --heads origin "$branch" >/dev/null; then
  git fetch -q origin "$branch"
  git show "origin/$branch:latest.json" > "$dir/latest.json" || true
  git show "origin/$branch:history.json" > "$dir/history.json" || true
  echo "Previous results from the $branch branch"
  if python3 -c 'import json,sys; sys.exit(0 if any("categories" not in p for p in json.load(open(sys.argv[1]))) else 1)' "$dir/history.json" 2>/dev/null; then
    fetch_artifacts
    fill_categories
  fi
  exit 0
fi
echo "::warning::The $branch branch is missing; rebuilding history from earlier runs' artifacts"
fetch_artifacts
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
fill_categories
