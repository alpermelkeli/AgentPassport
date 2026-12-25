#!/bin/sh
# Runs the attack suite against freshly started services and writes results.md. Run ./build.sh first.
set -eu
cd "$(dirname "$0")/.."
logs=$(mktemp -d)
export CONTROL_API_KEY="control-$(openssl rand -hex 16)"
trap 'kill $pids 2>/dev/null' EXIT INT TERM
pids=""
shop="java -jar demo/shop/target/shop-0.1.0-SNAPSHOT.jar"
$shop --kya.revocation-refresh=1s >"$logs/shop.log" 2>&1 & pids="$pids $!"
SHOP_APIKEY=$CONTROL_API_KEY $shop --server.port=8180 --kya.enabled=false >"$logs/shop-control.log" 2>&1 & pids="$pids $!"
env -u CONTROL_API_KEY KYA_REVOCATION_REFRESH=1s demo/payments/target/payments >"$logs/payments.log" 2>&1 & pids="$pids $!"
ADDR=127.0.0.1:8181 demo/payments/target/payments >"$logs/payments-control.log" 2>&1 & pids="$pids $!"
java -Dloader.main=dev.kya.devkit.AttackSuite -jar tools/kya-devkit/target/kya-devkit-0.1.0-SNAPSHOT-app.jar attacks/results.md \
  || { echo "service logs: $logs" >&2; exit 1; }
