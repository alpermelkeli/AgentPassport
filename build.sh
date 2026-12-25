#!/bin/sh
# Tests and builds the verifiers, demo services, console and format checker. Needs Java 21, Maven, Go 1.25 and Node 22 or newer.
set -eu
cd "$(dirname "$0")"
(cd console/web && { [ -d node_modules ] || npm ci --no-fund --no-audit; } && npm test && npm run build)
(cd sdk/go/kyaverify && go vet ./... && go test -race ./...) & go=$!
(cd demo/payments && go vet ./... && go test -race ./... && go build -o target/payments .) & pay=$!
(cd integration && go vet ./... && go test -race ./...) & kit=$!
mvn -B -T 1C verify
wait $go; wait $pay; wait $kit
