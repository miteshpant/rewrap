#!/bin/sh
# Create the system user the agent runs as.
set -e
if ! getent group rewrap >/dev/null 2>&1; then
  groupadd --system rewrap
fi
if ! getent passwd rewrap >/dev/null 2>&1; then
  nologin=/usr/sbin/nologin
  [ -x "$nologin" ] || nologin=/sbin/nologin
  useradd --system --gid rewrap --home-dir /var/lib/rewrap --no-create-home \
    --shell "$nologin" --comment "Rewrap agent" rewrap
fi
