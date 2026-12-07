#![doc = include_str!("../README.md")]

mod auth;
mod rpc;
mod transport;

#[cfg(feature = "full-rpc")]
pub mod full;

#[cfg(test)]
mod test_support;

use std::sync::Arc;

use parking_lot::Mutex;
use tokio_util::sync::CancellationToken;
use tonic::{Code, Status};
use zeroize::{Zeroize, ZeroizeOnDrop};

pub use rpc::{Method, RpcStream};
use transport::mailbox::Mailbox;

#[derive(Clone, Zeroize, ZeroizeOnDrop)]
pub struct Credentials {
    pub mailbox_host: String,
    pub pairing_phrase: String,
    pub local_static_key: Option<String>,
    pub remote_static_key: Option<String>,
}

#[derive(Debug, thiserror::Error)]
pub enum Error {
    #[error("invalid mailbox host")]
    InvalidHost,
    #[error("invalid Lightning Node Connect credentials")]
    InvalidCredentials,
    #[error("mailbox TLS verification failed")]
    Tls,
    #[error("Lightning Node Connect timed out")]
    TimedOut,
    #[error("Lightning Node Connect closed")]
    Closed,
    #[error("Lightning Node Connect authentication failed")]
    Authentication,
    #[error("Lightning Node Connect failed during {0}")]
    Connection(&'static str),
    #[error("invalid Lightning Node Connect RPC method or streaming direction")]
    Method,
    #[error("invalid Lightning Node Connect RPC request")]
    Request,
    #[error("invalid Lightning Node Connect RPC response")]
    Response,
    #[error(transparent)]
    Rpc(#[from] Status),
}

impl Error {
    pub fn is_not_found(&self) -> bool {
        matches!(self, Self::Rpc(status) if status.code() == Code::NotFound)
    }

    pub fn is_permission_denied(&self) -> bool {
        matches!(self, Self::Rpc(status) if status.code() == Code::PermissionDenied
            || (status.code() == Code::Unknown && status.message().to_ascii_lowercase().contains("permission denied")))
    }
}

/// One authenticated mailbox connection. Create a separate session for each account.
pub struct Session {
    credentials: Credentials,
    mailbox: Mutex<Option<Mailbox>>,
    closing: CancellationToken,
    closed: CancellationToken,
}

impl Session {
    pub async fn connect(credentials: Credentials) -> Result<Self, Error> {
        let tls = transport::mailbox::platform_tls()?;
        Self::connect_with_tls(credentials, tls).await
    }

    /// Connect to a test server with a dedicated trust anchor and hostname verification.
    #[cfg(feature = "test-support")]
    pub async fn connect_with_ca(
        credentials: Credentials,
        certificate_der: Vec<u8>,
    ) -> Result<Self, Error> {
        let tls = transport::mailbox::fixture_tls(certificate_der)?;
        Self::connect_with_tls(credentials, tls).await
    }

    async fn connect_with_tls(
        mut credentials: Credentials,
        tls: Arc<rustls::ClientConfig>,
    ) -> Result<Self, Error> {
        let mailbox = Mailbox::connect(&mut credentials, tls).await?;
        Ok(Self {
            credentials,
            mailbox: Mutex::new(Some(mailbox)),
            closing: CancellationToken::new(),
            closed: CancellationToken::new(),
        })
    }

    /// The local private and remote public keys are available before any wallet RPC.
    pub fn credentials(&self) -> &Credentials {
        &self.credentials
    }

    pub fn is_connected(&self) -> bool {
        self.mailbox.lock().as_ref().is_some_and(Mailbox::is_live)
    }

    /// The local hint mirrors Go mobile's bakery operation check.
    /// Every RPC still presents the original signed authorization to the node.
    pub fn has_permission(&self, method: Method) -> bool {
        self.mailbox.lock().as_ref().is_some_and(|mailbox| {
            let (entity, action) = method.permission();
            mailbox.is_live()
                && mailbox
                    .auth
                    .lock()
                    .as_ref()
                    .is_some_and(|auth| auth.has_permission(entity, action))
        })
    }

    pub fn is_read_only(&self) -> bool {
        self.mailbox.lock().as_ref().is_some_and(|mailbox| {
            mailbox.is_live()
                && mailbox
                    .auth
                    .lock()
                    .as_ref()
                    .is_some_and(crate::auth::Auth::is_read_only)
        })
    }

    pub async fn unary_json(&self, method: Method, input: &str) -> Result<String, Error> {
        let method = method.descriptor()?;
        rpc::unary_json(self, method, input).await
    }

    pub async fn stream_json(&self, method: Method, input: &str) -> Result<RpcStream, Error> {
        let method = method.descriptor()?;
        rpc::stream_json(self, method, input).await
    }

    /// Cancel active RPCs, write mailbox FIN, and release channel authorization.
    pub async fn close(&self) {
        let mailbox = self.mailbox.lock().take();
        if let Some(mailbox) = mailbox {
            self.closing.cancel();
            let closed = self.closed.clone();
            // A caller may cancel its wait. Path cleanup has an independent bounded lifetime.
            tokio::spawn(async move {
                let _finished = closed.drop_guard();
                mailbox.close().await;
            });
        }
        self.closed.cancelled().await;
    }
}

impl Drop for Session {
    fn drop(&mut self) {
        self.closing.cancel();
    }
}
