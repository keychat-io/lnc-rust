# Lightning Node Connect for Rust

`keychat-lnc` connects a Rust application to LND through a Lightning Node Connect
mailbox. It implements the Lightning Labs WebSocket, Go-Back-N and Noise
protocols, and tunnels gRPC with the session's original macaroon.

The default build includes six wallet RPCs. It uses checked-in protobuf
descriptors and builds without Go, `protoc`, or an LND installation.

| Method | Call type | Permission |
| --- | --- | --- |
| `GetInfo` | Unary | `info:read` |
| `ChannelBalance` | Unary | `offchain:read` |
| `AddInvoice` | Unary | `invoices:write` |
| `LookupInvoice` | Unary | `invoices:read` |
| `SendPaymentV2` | Server stream | `offchain:write` |
| `TrackPaymentV2` | Server stream | `offchain:read` |

## Connect and call GetInfo

Add the crate to an application using Tokio.

```sh
cargo add keychat-lnc --git https://github.com/keychat-io/lnc-rust
```

Use the mailbox authority and pairing phrase supplied by Lightning Terminal
for a first connection. Pass both saved static keys for a cold reconnect. A
cold reconnect can use an empty phrase.

```rust,no_run
use keychat_lnc::{Credentials, Method, Session};

async fn get_info(
    credentials: Credentials,
    save: impl FnOnce(&Credentials) -> std::io::Result<()>,
) -> Result<String, Box<dyn std::error::Error>> {
    let session = Session::connect(credentials).await?;
    // Save the reusable credentials in application-controlled secure storage.
    if let Err(error) = save(session.credentials()) {
        session.close().await;
        return Err(error.into());
    }

    let result = session.unary_json(Method::GetInfo, "{}").await;
    session.close().await;
    Ok(result?)
}
```

`Session::stream_json` sends one JSON request and returns a `RpcStream`.
`RpcStream::message` returns each protobuf JSON response in order and
returns `None` at a successful end of stream. Dropping the stream cancels the
call. `Session::has_permission` and `is_read_only` read the advertised bakery
operations. The node validates the signed macaroon and applies its caveats.

The SDK verifies the mailbox hostname with the platform trust store.
Call `Session::close` for an orderly disconnect. Create a new session with the
saved credentials after a transport failure. Resume an interrupted payment
by tracking its original payment hash. Pairing phrases and local static keys
are secrets. Store them outside logs and source control.

## Full LND catalog

Enable `full-rpc` to embed the LND v0.21.1-beta descriptor set and the Lightning
Terminal permissions v1.0.5 catalog.

`full::methods()` lists 148 unary, 19 server-streaming and four duplex methods
with their request and response types. `full::permissions(path)` looks up the
operations for a gRPC path. The pinned permissions module omits
`/routerrpc.Router/XFindBaseLocalChanAlias`, which remains in the descriptor.

Use `Session::unary_json_full` or `Session::stream_json_full` with a gRPC path
such as `/lnrpc.Lightning/WalletBalance`. These methods send one request per
call. The catalog can describe client and duplex streams, while the JSON
entry points support unary and server-streaming calls. Availability depends
on the node, its enabled services, and the session grant.

## Regenerating the catalogs

The generator uses Go 1.25.10 and the checked-in Go module versions and
checksums. A fresh regeneration downloads the pinned Go dependencies. The two
generator programs and their launcher live under [tools](tools/cataloggen/)
and are independent of the Cargo build.

```sh
tools/regenerate-catalogs.sh --check
tools/regenerate-catalogs.sh --write
cargo test --locked --all-features
```

To add a method to the small wallet profile, add the official method to
[the wallet generator](tools/cataloggen/wallet/main.go), regenerate the
descriptors and permissions, and update [the Rust method registry](src/rpc.rs).
Review the protobuf shapes and streaming directions against the pinned
catalog and verify the grant against a node.

For typed messages or conventional gRPC stubs in a separate application,
add `prost`, `prost-types`, and `tonic-prost-build` to that application's
generator. The generator can load the catalog directly.

```rust,ignore
use prost::Message;

let bytes = std::fs::read("resources/lnd_rpc.protoset")?;
let descriptors = prost_types::FileDescriptorSet::decode(bytes.as_slice())?;
tonic_prost_build::configure()
    .build_client(true)
    .build_server(false)
    .compile_fds(descriptors)?;
```

## Validation and provenance

```sh
cargo test --locked
cargo test --locked --all-features --all-targets
cargo package --locked
```

The optional `test-support` feature builds the [two-node regtest
probe](examples/regtest/README.md) and exposes a DER trust anchor for local TLS
fixtures. The test suite covers Noise vectors, hostname verification,
mailbox shutdown, the RPC catalogs, and permission decoding.

See [upstream provenance](UPSTREAM.md) for protocol references and
[license notices](LICENSES.md) for the Rust library, generated data, and
regeneration tools.
