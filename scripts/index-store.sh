#!/usr/bin/env bash
# Stores an index's results (the out/ directory) on its data branch, with a
# dated snapshot, and pushes it.
#
#   scripts/index-store.sh BRANCH "Message"
#
# The docs site publishes the branch's site/ folder. Deleting the branch
# loses nothing for good: scripts/index-previous.sh rebuilds it from the
# runs' artifacts, which GitHub keeps for 90 days.
set -euo pipefail
branch=$1 message=$2
day=$(date -u +%F)
git config user.name "rewrap-index"
git config user.email "rewrap-index@users.noreply.github.com"
if git ls-remote --exit-code --heads origin "$branch" >/dev/null; then
  git fetch -q origin "$branch"
  git worktree add data "origin/$branch"
  git -C data checkout -B "$branch"
else
  git worktree add --detach data
  git -C data checkout --orphan "$branch"
  git -C data rm -rfq --ignore-unmatch .
fi
mkdir -p data/snapshots data/site
cp out/latest.json out/history.json data/
cp out/latest.json "data/snapshots/$day.json"
cp out/* data/site/
cat > data/README.md <<EOF
# $message: data

Written every week by the $GITHUB_WORKFLOW workflow and published on the
documentation site. Please do not delete this branch: the site's index page
and its trend are built from it.
EOF
git -C data add -A
git -C data commit -qm "$message $day" || echo "no changes"
git -C data push -q origin "$branch"
