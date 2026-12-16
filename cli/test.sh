#!/bin/bash
set -euo pipefail
cd "$(dirname "$0")"
./build.sh
(cd tunnel && go test ./...)
prefix=$(brew --prefix)
fido="$prefix/opt/libfido2"
swiftc -I "$fido/include" -I "$prefix/opt/openssl@4/include" -import-objc-header Bridge.h \
    -L "$fido/lib" -lfido2 Sources/{API,Tunnel,SecurityKey,Registration}.swift build/HelperDigest.swift Tests/Smoke.swift -o build/Smoke
build/Smoke "$@"
