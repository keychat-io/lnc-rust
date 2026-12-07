//! Optional LND v0.21.1-beta method catalog and JSON dispatch over LNC.
//!
//! A particular node can expose fewer methods based on its build and grants.
//! JSON dispatch accepts unary and server-streaming methods.

use std::collections::BTreeMap;
use std::sync::OnceLock;

use prost_reflect::{DescriptorError, DescriptorPool, MethodDescriptor};
use serde::Deserialize;

use crate::{rpc, Error, RpcStream, Session};

#[derive(Debug, PartialEq, Eq, Deserialize)]
pub struct Operation {
    pub entity: String,
    pub action: String,
}

pub(crate) fn pool() -> Result<&'static DescriptorPool, Error> {
    static POOL: OnceLock<Result<DescriptorPool, DescriptorError>> = OnceLock::new();
    POOL.get_or_init(|| {
        DescriptorPool::decode(&include_bytes!("../resources/lnd_rpc.protoset")[..])
    })
    .as_ref()
    .map_err(|_| Error::Response)
}

/// Enumerate all official service methods, including client and duplex streams.
pub fn methods() -> Result<impl Iterator<Item = MethodDescriptor>, Error> {
    Ok(pool()?
        .services()
        .flat_map(|service| service.methods().collect::<Vec<_>>()))
}

/// Find an official method by its case-sensitive gRPC path, such as
/// `/lnrpc.Lightning/GetInfo`.
pub fn method(uri: &str) -> Result<MethodDescriptor, Error> {
    let (service, name) = uri
        .strip_prefix('/')
        .and_then(|path| path.split_once('/'))
        .ok_or(Error::Method)?;
    pool()?
        .get_service_by_name(service)
        .and_then(|service| service.methods().find(|method| method.name() == name))
        .ok_or(Error::Method)
}

/// `Some([])` is a LiT-whitelisted method. `None` means LiT has no permission
/// mapping for the path. The server enforces the actual grants and caveats.
pub fn permissions(uri: &str) -> Result<Option<&'static [Operation]>, Error> {
    type Permissions = BTreeMap<String, Vec<Operation>>;
    static PERMISSIONS: OnceLock<Result<Permissions, serde_json::Error>> = OnceLock::new();
    let permissions = PERMISSIONS
        .get_or_init(|| serde_json::from_str(include_str!("../resources/lnd_rpc_permissions.json")))
        .as_ref()
        .map_err(|_| Error::Response)?;
    Ok(permissions.get(uri).map(Vec::as_slice))
}

impl Session {
    /// Invoke an optional catalog unary method through the authenticated session.
    pub async fn unary_json_full(&self, uri: &str, input: &str) -> Result<String, Error> {
        rpc::unary_json(self, method(uri)?, input).await
    }

    /// Invoke an optional catalog server-streaming method through the session.
    pub async fn stream_json_full(&self, uri: &str, input: &str) -> Result<RpcStream, Error> {
        rpc::stream_json(self, method(uri)?, input).await
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::Method;

    #[test]
    fn full_catalog_contains_the_wallet_contract() {
        let wallet =
            DescriptorPool::decode(&include_bytes!("../resources/wallet_rpc.protoset")[..])
                .unwrap();
        for service in wallet.services() {
            for wallet_method in service.methods() {
                let path = format!("/{}/{}", service.full_name(), wallet_method.name());
                let full = method(&path).unwrap();
                assert_eq!(full.input().full_name(), wallet_method.input().full_name());
                assert_eq!(
                    full.output().full_name(),
                    wallet_method.output().full_name()
                );
                assert_eq!(
                    full.is_client_streaming(),
                    wallet_method.is_client_streaming()
                );
                assert_eq!(
                    full.is_server_streaming(),
                    wallet_method.is_server_streaming()
                );
            }
        }
        for (variant, path) in [
            (Method::GetInfo, "/lnrpc.Lightning/GetInfo"),
            (Method::ChannelBalance, "/lnrpc.Lightning/ChannelBalance"),
            (Method::AddInvoice, "/lnrpc.Lightning/AddInvoice"),
            (Method::LookupInvoice, "/lnrpc.Lightning/LookupInvoice"),
            (Method::SendPaymentV2, "/routerrpc.Router/SendPaymentV2"),
            (Method::TrackPaymentV2, "/routerrpc.Router/TrackPaymentV2"),
        ] {
            let (entity, action) = variant.permission();
            assert_eq!(
                permissions(path).unwrap().unwrap(),
                [Operation {
                    entity: entity.into(),
                    action: action.into()
                }],
            );
        }
    }

    #[test]
    fn catalog_preserves_duplex_and_whitelisted_methods() {
        let acceptor = method("/lnrpc.Lightning/ChannelAcceptor").unwrap();
        assert!(acceptor.is_client_streaming());
        assert!(acceptor.is_server_streaming());
        assert!(permissions("/lnrpc.State/GetState")
            .unwrap()
            .unwrap()
            .is_empty());
        let unmapped = "/routerrpc.Router/XFindBaseLocalChanAlias";
        assert!(method(unmapped).is_ok());
        assert!(permissions(unmapped).unwrap().is_none());
        assert!(permissions("/lnrpc.Lightning/Missing").unwrap().is_none());
        assert!(matches!(
            method("/lnrpc.lightning/GetInfo"),
            Err(Error::Method)
        ));
    }
}
