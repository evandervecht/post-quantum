#!/bin/sh
# Build the pinned pqcheck (github.com/jverhoeks/postquantum) into ../bin. Needs Go 1.27+.
# Bump PIN deliberately: review the diff first, pqcheck runs with your credentials.
set -eu
PIN=ffc9f004f0c269eb73cad6aa0cb9fafb73e40ec1
DIR=$(cd "$(dirname "$0")/.." && pwd)
mkdir -p "$DIR/bin"
GOBIN="$DIR/bin" go install "github.com/jverhoeks/postquantum/cmd/pqcheck@$PIN"
"$DIR/bin/pqcheck" version
