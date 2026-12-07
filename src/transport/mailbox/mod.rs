mod http2;
mod stretch;

use std::{sync::Arc, time::Duration};

use http::uri::Authority;
use hyper::client::conn::http2 as hyper_http2;
use hyper_util::rt::{TokioExecutor, TokioIo};
use k256::{
    elliptic_curve::{rand_core::OsRng, sec1::ToEncodedPoint},
    PublicKey, SecretKey,
};
use parking_lot::Mutex;
use rustls::ClientConfig;
use tokio::task::JoinHandle;
use zeroize::Zeroizing;

use super::lncmailbox::{
    aezeed,
    conn::{ClientConn, ClientConnError, ClientConnParams},
    gbn::GoBackNOptions,
    noise::{HANDSHAKE_VERSION0, HANDSHAKE_VERSION2},
    noise_conn::NoiseConn,
    noise_machine::{BrontideMachineConfig, NoiseError, PatternRef},
    sid,
    ws::WsTimeouts,
};
use crate::{auth::Auth, Credentials, Error};

pub(crate) use self::http2::Http2Channel;

const CONNECT_DEADLINE: Duration = Duration::from_secs(45);
const WS_RETRY: Duration = Duration::from_secs(2);

pub(crate) struct Mailbox {
    client: Arc<ClientConn>,
    pub(crate) channel: Http2Channel,
    pub(crate) auth: Arc<Mutex<Option<Auth>>>,
    driver: JoinHandle<()>,
}

impl Mailbox {
    pub(crate) async fn connect(
        credentials: &mut Credentials,
        tls: Arc<ClientConfig>,
    ) -> Result<Self, Error> {
        tokio::time::timeout(CONNECT_DEADLINE, Self::establish(credentials, tls))
            .await
            .map_err(|_| Error::TimedOut)?
    }

    async fn establish(
        credentials: &mut Credentials,
        tls: Arc<ClientConfig>,
    ) -> Result<Self, Error> {
        let host = authority(&credentials.mailbox_host)?;
        let (local, remote) = static_keys(credentials)?;
        let (entropy, stretched) = if remote.is_some() {
            // Noise KK and the static mailbox SID depend only on the saved keys.
            (Zeroizing::new(Vec::new()), Vec::new())
        } else {
            if credentials.pairing_phrase.len() > 4096 {
                return Err(Error::InvalidCredentials);
            }
            let words: Vec<_> = credentials.pairing_phrase.split_whitespace().collect();
            let entropy = Zeroizing::new(
                aezeed::mnemonic_to_entropy(&words)
                    .map_err(|_| Error::InvalidCredentials)?
                    .to_vec(),
            );
            let stretched = stretch::pairing_entropy(entropy.to_vec()).await?;
            (entropy, stretched)
        };

        let (recv_sid, send_sid) =
            sid::sid_stream_ids(sid::derive_sid(&entropy, &local, remote.as_ref()));
        let client = Arc::new(
            ClientConn::connect(
                host.as_str(),
                ClientConnParams {
                    recv_sid,
                    send_sid,
                    gbn_opts: GoBackNOptions::default(),
                    retry_wait: WS_RETRY,
                    timeouts: WsTimeouts::new(Duration::from_secs(10), Duration::from_secs(1)),
                    resolved_address: None,
                    tls_config: Some(tls),
                },
            )
            .await
            .map_err(|error| match error {
                ClientConnError::Tls => Error::Tls,
                _ => Error::Connection("mailbox setup"),
            })?,
        );

        let remote_capture = Arc::new(Mutex::new(remote));
        let auth_capture = Arc::new(Mutex::new(None));
        let (pattern, min_handshake_version) = if remote.is_some() {
            (PatternRef::Kk, HANDSHAKE_VERSION2)
        } else {
            (PatternRef::Xx, HANDSHAKE_VERSION0)
        };
        let sink = remote_capture.clone();
        let auth_sink = auth_capture.clone();
        let config = BrontideMachineConfig {
            initiator: true,
            pattern,
            min_handshake_version,
            max_handshake_version: HANDSHAKE_VERSION2,
            local_static: local.clone(),
            remote_static: remote,
            passphrase_entropy: Arc::new(stretched),
            auth_payload: None,
            on_remote_static: Some(Box::new(move |key| {
                *sink.lock() = Some(*key);
                Ok(())
            })),
            on_auth_data: Some(Box::new(move |data| {
                let result = Auth::from_noise(data);
                let valid = result.is_ok();
                *auth_sink.lock() = Some(result);
                if valid {
                    Ok(())
                } else {
                    Err(NoiseError::InvalidState(
                        "invalid mailbox authorization".into(),
                    ))
                }
            })),
        };

        let handshaken = NoiseConn::connect(client.clone(), config).await;
        let auth = auth_capture.lock().take();
        let noise = match handshaken {
            Ok(noise) => noise,
            Err(_) => {
                client.close().await;
                return if matches!(auth, Some(Err(_))) {
                    Err(Error::Authentication)
                } else {
                    Err(Error::Connection("Noise handshake"))
                };
            }
        };
        let Some(Ok(auth)) = auth else {
            client.close().await;
            return Err(Error::Authentication);
        };
        let remote = *remote_capture.lock();
        let Some(remote) = remote else {
            client.close().await;
            return Err(Error::Connection("remote Noise identity"));
        };
        let (sender, connection) = hyper_http2::Builder::new(TokioExecutor::new())
            .handshake(TokioIo::new(noise))
            .await
            .map_err(|_| Error::Connection("HTTP/2 handshake"))?;
        let auth = Arc::new(Mutex::new(Some(auth)));
        let driver_auth = auth.clone();
        let driver = tokio::spawn(async move {
            let _ = connection.await;
            driver_auth.lock().take();
        });

        if credentials
            .local_static_key
            .as_ref()
            .is_none_or(String::is_empty)
        {
            credentials.local_static_key = Some(hex::encode(local.to_bytes()));
        }
        if credentials
            .remote_static_key
            .as_ref()
            .is_none_or(String::is_empty)
        {
            credentials.remote_static_key =
                Some(hex::encode(remote.to_encoded_point(true).as_bytes()));
        }

        Ok(Self {
            client,
            channel: Http2Channel::new(sender, host),
            auth,
            driver,
        })
    }

    pub(crate) fn is_live(&self) -> bool {
        !self.driver.is_finished()
    }

    pub(crate) async fn close(self) {
        self.auth.lock().take();
        self.client.close().await;
    }
}

impl Drop for Mailbox {
    fn drop(&mut self) {
        self.auth.lock().take();
        self.driver.abort();
        self.client.abort();
    }
}

fn authority(host: &str) -> Result<Authority, Error> {
    if host.len() > 320 || host.contains('@') {
        return Err(Error::InvalidHost);
    }
    let authority: Authority = host.parse().map_err(|_| Error::InvalidHost)?;
    if authority.host().is_empty() || authority.port().is_some_and(|port| port.as_u16() == 0) {
        return Err(Error::InvalidHost);
    }
    // Cross-check authority parsing against the same URL parsing used by the socket.
    let url = url::Url::parse(&format!("wss://{authority}/")).map_err(|_| Error::InvalidHost)?;
    if url.host().is_none() || !url.username().is_empty() || url.password().is_some() {
        return Err(Error::InvalidHost);
    }
    Ok(authority)
}

fn static_keys(credentials: &Credentials) -> Result<(Arc<SecretKey>, Option<PublicKey>), Error> {
    let local = credentials
        .local_static_key
        .as_deref()
        .filter(|key| !key.is_empty());
    let remote = credentials
        .remote_static_key
        .as_deref()
        .filter(|key| !key.is_empty());
    let local = match local {
        Some(key) if key.len() == 64 => {
            let mut bytes = Zeroizing::new([0u8; 32]);
            hex::decode_to_slice(key, bytes.as_mut()).map_err(|_| Error::InvalidCredentials)?;
            SecretKey::from_slice(bytes.as_ref()).map_err(|_| Error::InvalidCredentials)?
        }
        None if remote.is_none() => SecretKey::random(&mut OsRng),
        _ => return Err(Error::InvalidCredentials),
    };
    let remote = remote
        .map(|key| {
            if !matches!(key.len(), 66 | 130) {
                return Err(Error::InvalidCredentials);
            }
            let bytes = hex::decode(key).map_err(|_| Error::InvalidCredentials)?;
            PublicKey::from_sec1_bytes(&bytes).map_err(|_| Error::InvalidCredentials)
        })
        .transpose()?;
    Ok((Arc::new(local), remote))
}

fn tls_builder() -> Result<rustls::ConfigBuilder<ClientConfig, rustls::WantsVerifier>, Error> {
    ClientConfig::builder_with_provider(Arc::new(rustls::crypto::ring::default_provider()))
        .with_safe_default_protocol_versions()
        .map_err(|_| Error::Tls)
}

#[cfg(target_vendor = "apple")]
pub(crate) fn platform_tls() -> Result<Arc<ClientConfig>, Error> {
    use rustls_platform_verifier::BuilderVerifierExt;

    let config = tls_builder()?
        .with_platform_verifier()
        .map_err(|_| Error::Tls)?
        .with_no_client_auth();
    Ok(Arc::new(config))
}

#[cfg(not(target_vendor = "apple"))]
pub(crate) fn platform_tls() -> Result<Arc<ClientConfig>, Error> {
    let mut roots = rustls::RootCertStore::empty();
    roots.add_parsable_certificates(rustls_native_certs::load_native_certs().certs);
    if roots.is_empty() {
        return Err(Error::Tls);
    }
    Ok(Arc::new(
        tls_builder()?
            .with_root_certificates(roots)
            .with_no_client_auth(),
    ))
}

#[cfg(feature = "test-support")]
pub(crate) fn fixture_tls(certificate_der: Vec<u8>) -> Result<Arc<ClientConfig>, Error> {
    let mut roots = rustls::RootCertStore::empty();
    roots.add(certificate_der.into()).map_err(|_| Error::Tls)?;
    Ok(Arc::new(
        tls_builder()?
            .with_root_certificates(roots)
            .with_no_client_auth(),
    ))
}
