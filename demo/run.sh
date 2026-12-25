#!/bin/sh
# Starts the whole demo: stand-in platform, shop, payments API and console. Run ./build.sh first. Ctrl-C stops everything.
set -eu
cd "$(dirname "$0")/.."
logs=${LOGS:-$(mktemp -d)}
export KYA_SERVICE_TOKEN="${KYA_SERVICE_TOKEN:-$(openssl rand -hex 32)}"
export KYA_EVENTSTOKEN=$KYA_SERVICE_TOKEN KYA_EVENTS_TOKEN=$KYA_SERVICE_TOKEN
events=http://127.0.0.1:9100/v1/ledger/events
pids=""
trap 'kill $pids 2>/dev/null' EXIT INT TERM
java -Dloader.main=dev.kya.devkit.DevPlatform -jar tools/kya-devkit/target/kya-devkit-0.1.0-SNAPSHOT-app.jar >"$logs/platform.log" 2>&1 & pids="$pids $!"
until curl -sf -o /dev/null http://127.0.0.1:9100/.well-known/jwks.json; do kill -0 $pids; sleep 0.2; done
java -jar demo/shop/target/shop-0.1.0-SNAPSHOT.jar --kya.events-url=$events --kya.revocation-refresh=5s --kya.require-signed-query=true >"$logs/shop.log" 2>&1 & pids="$pids $!"
KYA_EVENTS_URL=$events KYA_REVOCATION_REFRESH=5s demo/payments/target/payments >"$logs/payments.log" 2>&1 & pids="$pids $!"
java -jar console/server/target/console-0.1.0-SNAPSHOT.jar >"$logs/console.log" 2>&1 & pids="$pids $!"
until curl -s -o /dev/null http://127.0.0.1:8090/ && curl -s -o /dev/null http://127.0.0.1:8080/ && curl -s -o /dev/null http://127.0.0.1:8081/; do
  for pid in $pids; do kill -0 "$pid"; done
  sleep 0.3
done
# Start an agent in another terminal; the token is only readable by you.
umask 077; echo "$KYA_SERVICE_TOKEN" >"$logs/token"
echo "Console: http://127.0.0.1:8090    Logs: $logs"
echo "Agent:   demo/agents/start.sh $logs/token [--misbehave]"
wait
