# Two-node regression probe

The `regtest` example runs against local disposable Lightning services on a
Unix host. It implements real RPC checks and expects the fixture operator to
start the nodes and provision sessions.

1. Run Bitcoin Core in regtest, one Lightning Terminal node, and one separate
   LND node. Open a funded channel between them and give both ends outbound
   liquidity. The original validation used Bitcoin Core 31.0, Lightning
   Terminal v0.17.11, and an LND v0.21.4-beta peer.
2. Run an Aperture mailbox on loopback with a private test CA. Give the probe the
   root certificate in DER form. Set the same mailbox authority on the
   Lightning Terminal grants.
3. Create a new Terminal grant when starting each first pairing. The fixture
   keeps a distinct first-connection deadline even when a grant has a longer
   expiry. Use a full wallet grant for payment tests, and separate restricted
   grants for permission tests.
4. Generate an invoice on the peer for each outgoing payment. Record its BOLT11,
   hash and satoshi amount in the input JSON.

Keep input and saved credential JSON in a private directory. The probe accepts
the following fields.

| Field | Value |
| --- | --- |
| `mailboxHost` | A loopback mailbox authority with an explicit port, such as `localhost:11110` |
| `pairingPhrase` | An unused phrase from the selected Terminal grant |
| `paymentInvoice` | BOLT11 from the peer for `six-live`, `hold-send`, or `track` |
| `paymentHash` | The peer invoice hash, in hex or base64 |
| `paymentSats` | The peer invoice amount as a JSON number |
| `restrictedPhrase`, `noInfoPhrase`, `noTrack`, `noLookup` | Optional phrases for the corresponding `grant` cases |

Build the probe with `cargo build --locked --release --all-features --example regtest`.
Run `target/release/examples/regtest MODE INPUT_JSON CA_DER ARGUMENT`.
Use `LNC_REGTEST_TRACE=1` to include transport phase diagnostics.

| Mode | Argument and check |
| --- | --- |
| `pair` | New output file for saved credentials and node identity, or `-` to discard them |
| `reopen` | Saved credentials as input. Use `-` for no additional output file |
| `reopen-keys` | Same as `reopen`, with the phrase cleared before connecting |
| `six-live` | Path to a peer payment executable. Checks all six RPCs and completes payments in both directions |
| `hold-send` | Pass `kill` to leave the process running after the first in-flight update, or `-` for an orderly disconnect |
| `track` | Pass `-`. Connect with a separate tracking grant and follow the original hash through settlement |
| `grant` | Name of the grant field to load from the input JSON. Exercises the advertised scope and the node rejection of ungranted calls |
| `expiry` | Seconds to wait on a short-lived grant before verifying rejection |
| `untrusted` | Pass `-` for the certificate and argument. Confirms default trust rejects the fixture certificate |
| `full` | Pass `-`. Checks `WalletBalance`, `SubscribeState`, and duplex dispatch handling. The grant needs permissions for these methods |

For `six-live`, the peer payment executable receives the BOLT11 as its only
argument and returns the `lncli payinvoice --json` response on stdout. A wrapper
can be configured as follows.

```sh
#!/usr/bin/env sh
set -eu
exec lncli --network=regtest --lnddir="$REGTEST_PEER_LND_DIR" \
  --rpcserver="$REGTEST_PEER_RPC" payinvoice --force --json "$1"
```

For payment recovery, provision separate send and track sessions, run
`hold-send`, and check the invoice settles once on the peer. Recover by calling
`track` with the same payment hash. Use the Go reference client with the
output of `pair` to compare cold reconnects across transports.
