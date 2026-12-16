#!/bin/bash
set -euo pipefail
cd "$(dirname "$0")"
mkdir -p build
(cd tunnel && CGO_ENABLED=0 go build -trimpath -o ../build/tunnel .)
digest=$(shasum -a 256 build/tunnel | cut -d' ' -f1)
echo "let helperDigest = \"$digest\"" >build/HelperDigest.swift
prefix=$(brew --prefix)
swiftc -I "$prefix/opt/libfido2/include" -I "$prefix/opt/openssl@4/include" \
    -import-objc-header Bridge.h -L "$prefix/opt/libfido2/lib" -lfido2 \
    Sources/*.swift build/HelperDigest.swift -o build/fidovpn
