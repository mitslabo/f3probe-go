#!/bin/sh
# Build native + linux/arm64 static binaries into bin/.
# Uses $GO if set, else ~/workspace/tools/go/bin/go, else go on PATH.
set -eu
cd "$(dirname "$0")"
GO="${GO:-}"
if [ -z "$GO" ] && [ -x "$HOME/workspace/tools/go/bin/go" ]; then
  GO="$HOME/workspace/tools/go/bin/go"
fi
GO="${GO:-go}"
mkdir -p bin
CGO_ENABLED=0 "$GO" build -trimpath -ldflags='-s -w' -o bin/f3probe-go .
CGO_ENABLED=0 GOOS=linux GOARCH=arm64 "$GO" build -trimpath -ldflags='-s -w' -o bin/f3probe-go-linux-arm64 .
ls -l bin/
