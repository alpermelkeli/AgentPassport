#!/bin/sh
# Packs the note and the checker, with everything it needs to build, for teammates who do not have this folder.
set -eu
cd "$(dirname "$0")"
kit=$(mktemp -d)
trap 'rm -rf "$kit"' EXIT
mkdir "$kit/integration-kit"
cp FORMATS.md go.mod main.go report.go request.go tokens.go "$kit/integration-kit/"
go mod vendor -o "$kit/integration-kit/vendor"
rm -f integration-kit.zip
(cd "$kit" && zip -qr - integration-kit) >integration-kit.zip
echo "integration/integration-kit.zip"
