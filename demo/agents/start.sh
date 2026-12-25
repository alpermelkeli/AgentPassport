#!/bin/sh
# Launches a task for a user (PRINCIPAL, default alper@cs.example.edu) and runs the shopping agent as that task.
set -eu
token=$(cat "$1"); shift
task=$(printf 'header = "Authorization: Bearer %s"\n' "$token" | curl -sf -K - -d "{\"principal\":\"${PRINCIPAL:-alper@cs.example.edu}\"}" http://127.0.0.1:9100/dev/tasks)
http_proxy=$(printf %s "$task" | python3 -c 'import json, sys; print(json.load(sys.stdin)["http_proxy"])')
# The agent gets the proxy address and nothing else: no token and no key.
exec env -i PATH="$PATH" http_proxy="$http_proxy" python3 "$(dirname "$0")/shopping_agent.py" "$@"
