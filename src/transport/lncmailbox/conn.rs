//! Core mailbox connection metadata shared by the WS/GBN layers.

use std::{fmt, sync::Arc, time::Duration};

use bytes::{BufMut, Bytes};
use parking_lot::Mutex;
use tokio::{
    sync::{mpsc, oneshot, watch},
    task::JoinHandle,
    time,
};
use tracing::{debug, trace};

const SOCKET_CLOSE_TIMEOUT: Duration = Duration::from_millis(500);

use super::{
    gbn::{GoBackNConn, GoBackNConnError, GoBackNOptions},
    gbn_wire::{FIN, SYN},
    receive_budget::{ReceiveBudget, RECEIVE_CAPACITY, SOCKET_SCRATCH},
    ws::{mailbox_pair_with_tls_config, MailboxRecv, MailboxSend, WsError, WsTimeouts},
};

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum ClientStatus {
    #[default]
    NotConnected,
    SessionNotFound,
    SessionInUse,
    Connected,
}

impl fmt::Display for ClientStatus {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            ClientStatus::NotConnected => write!(f, "Not Connected"),
            ClientStatus::SessionNotFound => write!(f, "Session Not Found"),
            ClientStatus::SessionInUse => write!(f, "Session In Use"),
            ClientStatus::Connected => write!(f, "Connected"),
        }
    }
}

/// Control frames exchanged with the hashmail service.
///
/// Received payloads retain their connection's receive-memory reservation.
/// Clones and slices share that reservation until the last owner is dropped;
/// use an explicit copy only when independently owned data is required.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ControlMsg {
    pub version: u8,
    pub payload: Bytes,
}

impl ControlMsg {
    /// Length of the payload expressed as a `u32`.
    ///
    /// # Panics
    /// Panics if the payload length exceeds `u32::MAX`.
    #[must_use]
    pub fn len(&self) -> u32 {
        let len = u32::try_from(self.payload.len());
        assert!(len.is_ok(), "control payload too large");
        len.unwrap()
    }

    #[must_use]
    pub fn encode(&self) -> Vec<u8> {
        let mut buf = Vec::with_capacity(1 + 4 + self.payload.len());
        buf.put_u8(self.version);
        buf.put_u32(self.len());
        buf.extend_from_slice(&self.payload);
        buf
    }

    /// Decode a control message that was emitted by [`ControlMsg::encode`].
    ///
    /// # Errors
    /// Returns an error when the buffer is shorter than five bytes or the embedded length does not
    /// match the payload size.
    #[cfg(test)]
    pub fn decode(buf: &[u8]) -> Result<Self, String> {
        if buf.len() < 5 {
            return Err("control message too short".into());
        }
        let version = buf[0];
        let len = u32::from_be_bytes([buf[1], buf[2], buf[3], buf[4]]) as usize;
        if buf.len().saturating_sub(5) != len {
            return Err("control message length mismatch".into());
        }
        Ok(Self {
            version,
            payload: Bytes::copy_from_slice(&buf[5..]),
        })
    }
    fn decode_shared(buf: &Bytes) -> Result<Self, String> {
        if buf.len() < 5 {
            return Err("control message too short".into());
        }
        let len = u32::from_be_bytes([buf[1], buf[2], buf[3], buf[4]]) as usize;
        if buf.len() - 5 != len {
            return Err("control message length mismatch".into());
        }
        Ok(Self {
            version: buf[0],
            payload: buf.slice(5..),
        })
    }
}

/// Map a mailbox error string to the transport status per the Go client.
#[must_use]
pub fn status_from_error(err: &str) -> ClientStatus {
    let normalized = err.to_ascii_lowercase();
    if normalized.contains("stream not found") {
        ClientStatus::SessionNotFound
    } else if normalized.contains("stream occupied") {
        ClientStatus::SessionInUse
    } else {
        ClientStatus::NotConnected
    }
}

#[derive(Debug, thiserror::Error)]
pub enum ClientConnError {
    #[error("gbn error: {0}")]
    Gbn(#[from] GoBackNConnError),
    #[error("protocol error: {0}")]
    Protocol(String),
    #[error("TLS verification failed")]
    Tls,
    #[error("connection closed")]
    Closed,
}

/// Configuration used to build a [`ClientConn`].
pub struct ClientConnParams {
    /// Mailbox stream id used for inbound frames.
    pub recv_sid: [u8; 64],
    /// Mailbox stream id used for outbound frames.
    pub send_sid: [u8; 64],
    /// Go-Back-N tuning configured for the connection.
    pub gbn_opts: GoBackNOptions,
    /// Delay applied between websocket reconnect attempts.
    pub retry_wait: Duration,
    /// Websocket timeouts enforced on connect/send operations.
    pub timeouts: WsTimeouts,
    /// Optional caller-resolved address shared by both streams and reconnects.
    pub resolved_address: Option<std::net::SocketAddr>,
    /// Caller-owned TLS policy. Production always supplies a verifier.
    pub tls_config: Option<Arc<rustls::ClientConfig>>,
}

pub struct ClientConn {
    gbn: Arc<GoBackNConn>,
    shutdown: watch::Sender<bool>,
    fin_written: watch::Receiver<bool>,
    send_done: watch::Receiver<bool>,
    close_lock: tokio::sync::Mutex<()>,
    send_task: ConnectionTask,
    recv_task: ConnectionTask,
}

/// Keeps partially established websocket tasks owned during cancellation.
struct ConnectionTask(JoinHandle<()>);

impl ConnectionTask {
    fn abort(&self) {
        self.0.abort();
    }
}

impl Drop for ConnectionTask {
    fn drop(&mut self) {
        self.abort();
    }
}

impl ClientConn {
    /// Establish a mailbox transport using the provided stream identifiers.
    ///
    /// # Errors
    /// Returns a [`ClientConnError`] when the websocket, Go-Back-N, or task initialization fails.
    pub async fn connect(
        server_host: &str,
        params: ClientConnParams,
    ) -> Result<Self, ClientConnError> {
        let ClientConnParams {
            recv_sid,
            send_sid,
            gbn_opts,
            retry_wait,
            timeouts,
            resolved_address,
            tls_config,
        } = params;
        debug!(
            target: "lnd_rs::mailbox::conn",
            "ClientConn::connect start"
        );
        let capacity = gbn_opts.window_size.max(1) as usize * 4;
        let (outbound_tx, outbound_rx) = mpsc::channel::<Vec<u8>>(capacity);
        let (inbound_tx, inbound_rx) = mpsc::channel::<Bytes>(capacity);

        let status = StatusHub::new();
        let (shutdown_tx, shutdown_rx) = watch::channel(false);
        let budget = ReceiveBudget::new(RECEIVE_CAPACITY, shutdown_tx.clone());
        let scratch = budget
            .reserve(SOCKET_SCRATCH)
            .map_err(|()| ClientConnError::Protocol("receive retention budget exceeded".into()))?;

        let (mut recv_ws, mut send_ws) = mailbox_pair_with_tls_config(
            server_host.to_string(),
            recv_sid.to_vec(),
            send_sid.to_vec(),
            timeouts,
            resolved_address,
            tls_config,
        );

        // Go initiates one GBN SYN before opening the receive stream. The peer
        // uses it to set up its send box on a fresh or rotated SID.
        if matches!(send_ws.ensure_connected().await, Err(WsError::Tls)) {
            return Err(ClientConnError::Tls);
        }

        let (first_syn_tx, first_syn_rx) = oneshot::channel();
        let (fin_written_tx, fin_written) = watch::channel(false);
        let (send_done_tx, send_done) = watch::channel(false);
        let (recv_done_tx, mut recv_done) = watch::channel(false);
        let send_shutdown = shutdown_rx.clone();
        let send_status = status.clone();
        let send_retry_wait = retry_wait;
        let send_budget = budget.clone();
        let send_task = ConnectionTask(tokio::spawn(async move {
            let mut send_ws = send_ws;
            let mut shutdown = send_shutdown;
            send_loop(
                &mut send_ws,
                outbound_rx,
                send_status,
                &mut shutdown,
                send_retry_wait,
                first_syn_tx,
                fin_written_tx,
            )
            .await;
            // Keep the send websocket up until the receive websocket has
            // completed its close. Both sides can still deliver queued FIN.
            let _ = shutdown.wait_for(|closing| *closing).await;
            let _ = recv_done.wait_for(|closed| *closed).await;
            if !send_budget.exhausted() {
                let _ = time::timeout(SOCKET_CLOSE_TIMEOUT, send_ws.close()).await;
            }
            send_done_tx.send_replace(true);
        }));

        let recv_shutdown = shutdown_rx.clone();
        let recv_status = status.clone();
        let recv_retry_wait = retry_wait;
        let recv_budget = budget.clone();
        let recv_task = ConnectionTask(tokio::spawn(async move {
            // Socket buffers can retain capacity between reads, so this lease
            // spans the entire socket lifetime, including reconnection.
            let _scratch = scratch;
            let mut shutdown = recv_shutdown;
            let first_syn = tokio::select! {
                result = first_syn_rx => result.is_ok(),
                _ = shutdown.changed() => false,
            };
            if first_syn {
                recv_loop(
                    &mut recv_ws,
                    inbound_tx,
                    recv_status,
                    shutdown,
                    recv_retry_wait,
                    &recv_budget,
                )
                .await;
            }
            if !recv_budget.exhausted() {
                let _ = time::timeout(SOCKET_CLOSE_TIMEOUT, recv_ws.close()).await;
            }
            recv_done_tx.send_replace(true);
        }));

        debug!(target: "lnd_rs::mailbox::conn", "WS tasks spawned; starting GBN handshake");

        // Now build the GBN connection which will send SYN immediately. The
        // send/recv loops are active to carry handshake frames.
        let gbn =
            match GoBackNConn::connect_budgeted(gbn_opts, outbound_tx, inbound_rx, budget).await {
                Ok(g) => g,
                Err(e) => {
                    let _ = shutdown_tx.send(true);
                    send_task.abort();
                    recv_task.abort();
                    return Err(ClientConnError::from(e));
                }
            };
        let gbn = Arc::new(gbn);

        debug!(target: "lnd_rs::mailbox::conn", "ClientConn::connect done (GBN ready)");
        Ok(Self {
            gbn,
            shutdown: shutdown_tx,
            fin_written,
            send_done,
            close_lock: tokio::sync::Mutex::new(()),
            send_task,
            recv_task,
        })
    }

    pub fn set_recv_timeout(&self, timeout: Option<Duration>) {
        self.gbn.set_recv_timeout(timeout);
    }

    /// Receive the next control message from the mailbox transport.
    ///
    /// The complete control is bounded to 64 MiB and 65,536 fragments. Queue,
    /// fragment and assembly-copy capacity share one admission budget; exhausted
    /// admission terminates the session without waiting or reconnecting.
    ///
    /// # Errors
    /// Returns a [`ClientConnError`] when the underlying connection closes or the message cannot be
    /// decoded.
    pub async fn receive_control_msg(&self) -> Result<ControlMsg, ClientConnError> {
        let payload = self.gbn.recv().await.map_err(ClientConnError::from)?;
        ControlMsg::decode_shared(&payload).map_err(ClientConnError::Protocol)
    }

    /// Send a control message to the remote mailbox peer.
    ///
    /// # Errors
    /// Returns a [`ClientConnError`] when the framed send fails.
    pub async fn send_control_msg(&self, msg: &ControlMsg) -> Result<(), ClientConnError> {
        self.gbn
            .send_frame(Bytes::from(msg.encode()))
            .await
            .map_err(ClientConnError::from)
    }

    pub async fn close(&self) {
        let _close = self.close_lock.lock().await;
        if !*self.shutdown.borrow() {
            // GBN close queues FIN. Keep the websocket sender alive until it
            // writes that specific frame so the peer can release its listener.
            let mut fin_written = self.fin_written.clone();
            let _ = time::timeout(Duration::from_secs(1), async {
                if self.gbn.close().await.is_ok() {
                    let _ = fin_written.wait_for(|written| *written).await;
                }
            })
            .await;
            debug!(target: "lnd_rs::mailbox::conn", fin_written = *fin_written.borrow(), "closing mailbox sockets");
            self.shutdown.send_replace(true);
            let mut send_done = self.send_done.clone();
            let _ = time::timeout(SOCKET_CLOSE_TIMEOUT * 2, send_done.wait_for(|done| *done)).await;
        }
        self.abort();
        self.gbn.discard_received().await;
    }

    pub(crate) fn abort(&self) {
        self.shutdown.send_replace(true);
        self.send_task.abort();
        self.recv_task.abort();
    }

    pub(super) async fn wait_for_shutdown(&self) {
        let mut shutdown = self.shutdown.subscribe();
        if !*shutdown.borrow() {
            let _ = shutdown.changed().await;
        }
    }
}

impl Drop for ClientConn {
    fn drop(&mut self) {
        self.abort();
    }
}

#[derive(Debug)]
struct StatusHub {
    state: Mutex<ClientStatus>,
}

impl StatusHub {
    fn new() -> Arc<Self> {
        Arc::new(Self {
            state: Mutex::new(ClientStatus::NotConnected),
        })
    }

    fn set(&self, status: ClientStatus) {
        let mut guard = self.state.lock();
        if status == ClientStatus::NotConnected
            && matches!(
                *guard,
                ClientStatus::SessionInUse | ClientStatus::SessionNotFound
            )
        {
            return;
        }
        if *guard != status {
            *guard = status;
            debug!(target: "lnd_rs::mailbox::conn", %status, "status updated");
        }
    }
}

async fn send_loop(
    socket: &mut MailboxSend,
    mut outbound_rx: mpsc::Receiver<Vec<u8>>,
    status: Arc<StatusHub>,
    shutdown: &mut watch::Receiver<bool>,
    retry_wait: Duration,
    first_syn: oneshot::Sender<()>,
    fin_written: watch::Sender<bool>,
) {
    let mut first_syn = Some(first_syn);
    trace!(target: "lnd_rs::mailbox::conn", "send_loop ready (awaiting outbound)");
    while let Some(mut frame) = recv_with_shutdown(&mut outbound_rx, shutdown).await {
        trace!(target: "lnd_rs::mailbox::conn", bytes = frame.len(), "send_loop got frame");
        loop {
            if *shutdown.borrow() {
                return;
            }
            let connected = tokio::select! {
                _ = shutdown.changed() => return,
                result = socket.ensure_connected() => result,
            };
            if let Err(err) = connected {
                debug!(target: "lnd_rs::mailbox::conn", "send ensure_connected error");
                status.set(status_from_ws_error(&err));
                if wait_retry(shutdown, retry_wait).await {
                    return;
                }
                continue;
            }

            match socket.send(&frame).await {
                Ok(()) => {
                    if frame.first() == Some(&SYN) {
                        if let Some(first_syn) = first_syn.take() {
                            let _ = first_syn.send(());
                        }
                    }
                    if frame.as_slice() == [FIN] {
                        fin_written.send_replace(true);
                        debug!(target: "lnd_rs::mailbox::conn", "mailbox FIN written");
                        return;
                    }
                    status.set(ClientStatus::Connected);
                    break;
                }
                Err(err) => {
                    debug!(target: "lnd_rs::mailbox::conn", "send error");
                    let mapped = status_from_ws_error(&err);
                    status.set(mapped);
                    // Retry on all errors to mirror Go client behavior.
                    if wait_retry(shutdown, retry_wait).await {
                        return;
                    }
                }
            }
        }
        frame.clear();
    }
}

async fn recv_loop(
    socket: &mut MailboxRecv,
    inbound_tx: mpsc::Sender<Bytes>,
    status: Arc<StatusHub>,
    mut shutdown: watch::Receiver<bool>,
    retry_wait: Duration,
    budget: &ReceiveBudget,
) {
    debug!(target: "lnd_rs::mailbox::conn", "recv_loop start");
    loop {
        if *shutdown.borrow() {
            return;
        }

        if !socket.is_connected() {
            trace!(target: "lnd_rs::mailbox::conn", "recv ensure_connected attempting");
            let connected = tokio::select! {
                _ = shutdown.changed() => return,
                result = socket.ensure_connected() => result,
            };
            if let Err(err) = connected {
                debug!(target: "lnd_rs::mailbox::conn", "recv ensure_connected error");
                status.set(status_from_ws_error(&err));
                if wait_retry(&mut shutdown, retry_wait).await {
                    return;
                }
                continue;
            }
            trace!(target: "lnd_rs::mailbox::conn", "recv ensure_connected ok");
        }

        let received = tokio::select! {
            biased;
            () = budget.closed() => return,
            result = socket.recv_budgeted(budget) => result,
        };
        match received {
            Ok(frame) => {
                status.set(ClientStatus::Connected);
                trace!(target: "lnd_rs::mailbox::conn", bytes = frame.len(), "recv_loop got frame");
                if send_with_shutdown(&inbound_tx, frame, &mut shutdown)
                    .await
                    .is_err()
                {
                    return;
                }
            }
            Err(WsError::ReceiveLimit | WsError::Decode(_) | WsError::Tls) => {
                status.set(ClientStatus::NotConnected);
                return;
            }
            Err(err) => {
                debug!(target: "lnd_rs::mailbox::conn", "recv error");
                let mapped = status_from_ws_error(&err);
                status.set(mapped);
                // Always retry creating/connecting the receive stream; even
                // "stream not found" can be transient while the server sets up.
                if wait_retry(&mut shutdown, retry_wait).await {
                    return;
                }
            }
        }
    }
}

fn status_from_ws_error(err: &WsError) -> ClientStatus {
    match err {
        WsError::Server(msg) => status_from_error(msg),
        _ => ClientStatus::NotConnected,
    }
}

// Note: We intentionally don't special-case fatal statuses here; the WS loops
// retry on all errors similar to the Go client.

async fn recv_with_shutdown<T>(
    rx: &mut mpsc::Receiver<T>,
    shutdown: &mut watch::Receiver<bool>,
) -> Option<T> {
    tokio::select! {
        res = rx.recv() => res,
        _ = shutdown.changed() => None,
    }
}

async fn send_with_shutdown<T>(
    tx: &mpsc::Sender<T>,
    data: T,
    shutdown: &mut watch::Receiver<bool>,
) -> Result<(), ()> {
    tokio::select! {
        res = tx.send(data) => res.map_err(|_| ()),
        _ = shutdown.changed() => Err(()),
    }
}

async fn wait_retry(shutdown: &mut watch::Receiver<bool>, delay: Duration) -> bool {
    tokio::select! {
        () = time::sleep(delay) => false,
        _ = shutdown.changed() => true,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn dropping_partial_connection_releases_background_tasks() {
        let (started_tx, started_rx) = tokio::sync::oneshot::channel();
        let (released_tx, released_rx) = tokio::sync::oneshot::channel::<()>();
        let task = ConnectionTask(tokio::spawn(async move {
            let _resource = released_tx;
            started_tx.send(()).unwrap();
            std::future::pending::<()>().await;
        }));
        started_rx.await.unwrap();
        drop(task);
        assert!(tokio::time::timeout(Duration::from_secs(1), released_rx)
            .await
            .expect("cancelled setup must release task")
            .is_err());
    }

    #[test]
    fn control_message_roundtrip() {
        let msg = ControlMsg {
            version: 2,
            payload: Bytes::from_static(b"hello"),
        };
        let enc = msg.encode();
        let dec = ControlMsg::decode(&enc).expect("decode");
        assert_eq!(dec, msg);
    }

    #[test]
    fn status_mapping() {
        assert_eq!(
            status_from_error("stream not found"),
            ClientStatus::SessionNotFound
        );
        assert_eq!(
            status_from_error("STREAM OCCUPIED"),
            ClientStatus::SessionInUse
        );
        assert_eq!(status_from_error("oops"), ClientStatus::NotConnected);
    }
}

#[cfg(test)]
#[path = "conn/receive_tests.rs"]
mod receive_tests;
