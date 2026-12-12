#!/bin/sh
# Reload systemd; restart the agent on upgrade if it was running. A new
# install leaves it stopped until it is configured.
set -e
if [ -d /run/systemd/system ]; then
  systemctl daemon-reload >/dev/null 2>&1 || true
  systemctl try-restart rewrap-agent.service >/dev/null 2>&1 || true
fi
if [ ! -f /etc/rewrap/agent-token ]; then
  cat <<'MSG'
Rewrap installed. To run the agent:
  1. Register it on the server (Agents page) and save the token:
       sudo install -m 0640 -o root -g rewrap /dev/stdin /etc/rewrap/agent-token
  2. Set "server" and "sources" in /etc/rewrap/agent.json, and give the
     rewrap user read access to those sources.
  3. sudo systemctl enable --now rewrap-agent
MSG
fi
