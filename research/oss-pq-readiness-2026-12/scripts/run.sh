#!/usr/bin/env bash
# Clone each project in data/projects.tsv at its recorded commit, scan it with
# Rewrap, run the independent cross-check, and delete the clone.
#   REWRAP=/path/to/rewrap scripts/run.sh [workdir]
set -u
here=$(cd "$(dirname "$0")/.." && pwd)
work=${1:-$here/work}
rewrap=${REWRAP:-rewrap}
mkdir -p "$work/src" "$work/out"
tail -n +2 "$here/data/projects.tsv" | while IFS=$'\t' read -r lang repo commit files; do
  name=${repo/\//__}
  [ -s "$work/out/$name.json" ] && continue
  dir="$work/src/$name"
  git init -q "$dir" && git -C "$dir" fetch -q --depth 1 "https://github.com/$repo" "$commit" && git -C "$dir" checkout -q FETCH_HEAD \
    || { echo "$repo: fetch failed"; continue; }
  "$rewrap" scan "$dir" -o "$work/out/$name.json" >/dev/null
  "$here/scripts/baseline.sh" "$dir" "$work/out/$name.grep.tsv"
  printf '%s\t%s\t%s\n' "$lang" "$repo" "$commit" >> "$work/manifest.tsv"
  echo "$lang $repo done"
  rm -r -- "$dir"
done
