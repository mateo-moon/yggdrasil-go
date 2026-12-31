#!/bin/sh
# Build the two daemon tools from the pinned sibling repositories.
set -eu
umask 077
here=$(CDPATH= cd -- "$(dirname "$0")" && pwd)
cd "$here/../.."
for module in ironwood quic-go; do
    if [ ! -f "../$module/go.mod" ]; then
        echo "Missing sibling checkout $module. See contrib/both2/README.md." >&2
        exit 1
    fi
done
export CGO_ENABLED=0 GOOS=linux GOARCH=amd64 GOAMD64=v1 GOWORK=off GOTOOLCHAIN=local
export GOPROXY=off GONOPROXY=none
if [ "$(go env GOVERSION)" != go1.27.1 ]; then
    echo "The approved binary hashes require Go 1.27.1." >&2
    exit 1
fi
version=github.com/yggdrasil-network/yggdrasil-go/src/version
mkdir -p "$here/bin"
go build -buildvcs=false -mod=readonly -trimpath \
    -ldflags="-s -w -X $version.buildName=Yggdrasil-Both2-39.2 -X $version.buildVersion=0.5.16" \
    -o "$here/bin/" ./cmd/yggdrasil ./cmd/yggdrasilctl
cd "$here"
if command -v sha256sum >/dev/null 2>&1; then
    sha256sum -c SHA256SUMS
else
    shasum -a 256 -c SHA256SUMS
fi
