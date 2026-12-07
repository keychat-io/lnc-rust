#!/usr/bin/env bash
# SPDX-License-Identifier: AGPL-3.0-only
set -euo pipefail

mode="${1:---check}"
if [[ $# -gt 1 || ( "$mode" != "--check" && "$mode" != "--write" ) ]]; then
  printf 'Usage: %s [--check|--write]\n' "$0" >&2
  exit 2
fi

root="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
output="$(mktemp -d "${TMPDIR:-/tmp}/lnc-catalogs.XXXXXX")"
trap 'rm -rf "$output"' EXIT

export GOWORK=off GOTOOLCHAIN=go1.25.10
cd "$root/tools/cataloggen"
go mod download github.com/lightningnetwork/lnd
schema="$(go list -mod=readonly -m -f '{{.Dir}}' github.com/lightningnetwork/lnd)"
tags="appengine autopilotrpc chainrpc invoicesrpc neutrinorpc peersrpc signrpc wtclientrpc watchtowerrpc routerrpc walletrpc verrpc"

go run -mod=readonly -tags "$tags" ./wallet "$output"
go run -mod=readonly -tags "$tags dev" ./full "$schema/lnrpc" "$output"

files=(wallet_rpc.protoset rpc_permissions.go lnd_rpc.protoset lnd_rpc_permissions.json)
for file in "${files[@]}"; do
  if [[ "$mode" == "--write" ]]; then
    install -m 0644 "$output/$file" "$root/resources/$file"
  else
    cmp "$output/$file" "$root/resources/$file"
  fi
done
printf 'Catalogs %s.\n' "$([[ "$mode" == "--check" ]] && printf verified || printf updated)"
