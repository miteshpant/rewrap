#!/usr/bin/env bash
# Creates or updates one summary comment on the pull request.
set -euo pipefail
[ -n "${PR_NUMBER:-}" ] || { echo "Not a pull request; no comment."; exit 0; }
api="repos/${GITHUB_REPOSITORY}/issues/${PR_NUMBER}/comments"
existing=$(gh api "$api?per_page=100" --jq '[.[] | select(.body | startswith("<!-- rewrap-report -->"))][0].id // empty')
if [ -n "$existing" ]; then
  gh api -X PATCH "repos/${GITHUB_REPOSITORY}/issues/comments/$existing" -F body=@"$SUMMARY_FILE" >/dev/null
  echo "Updated comment $existing."
else
  gh api -X POST "$api" -F body=@"$SUMMARY_FILE" >/dev/null
  echo "Posted a summary comment."
fi
