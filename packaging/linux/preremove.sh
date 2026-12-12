#!/bin/sh
# Stop the agent on removal (dpkg: "remove"; rpm: $1 = 0), not on upgrade.
set -e
case "$1" in
  remove|0)
    if [ -d /run/systemd/system ]; then
      systemctl disable --now rewrap-agent.service >/dev/null 2>&1 || true
    fi
    ;;
esac
