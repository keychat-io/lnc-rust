//! Minimal Go-Back-N connection manager built on top of wire primitives.
//! The wire-level opcodes and frame encoding/decoding live in `gbn_wire.rs`.

use std::{
    collections::VecDeque,
    sync::{
        atomic::{AtomicBool, AtomicU64, Ordering},
        Arc,
    },
    time::Duration,
};

use bytes::Bytes;
use tokio::{
    pin,
    sync::{mpsc, oneshot, watch, Mutex, Notify},
    task::JoinHandle,
    time::{self, Instant},
};
use tracing::{debug, trace};

pub use super::gbn_wire::Frame;
#[cfg(test)]
use super::gbn_wire::GbnError;

const NO_TIMEOUT: u64 = u64::MAX;

mod inbound;
mod receive;
use super::receive_budget::ReceiveBudget;
use inbound::Inbound;

#[cfg(test)]
mod privacy_tests;

// Re-export wire frame types so external paths remain stable.

fn encode_timeout(duration: Option<Duration>) -> u64 {
    match duration {
        Some(dur) => {
            let nanos = dur.as_nanos();
            if nanos >= u128::from(NO_TIMEOUT) {
                NO_TIMEOUT - 1
            } else {
                u64::try_from(nanos).expect("timeout less than NO_TIMEOUT")
            }
        }
        None => NO_TIMEOUT,
    }
}

fn decode_timeout(raw: u64) -> Option<Duration> {
    if raw == NO_TIMEOUT {
        None
    } else {
        Some(Duration::from_nanos(raw))
    }
}

/// Client-side tuning knobs for the Rust implementation. Matches the Go defaults.
#[derive(Clone, Debug)]
pub struct GoBackNOptions {
    pub resend_multiplier: u32,
    pub timeout_update_frequency: u32,
    pub handshake_timeout_ms: u64,
    pub keepalive_ping_ms: u64,
    pub pong_timeout_ms: u64,
    pub boost_percent: f32,
    pub window_size: u8,
    pub max_chunk_size: usize,
    pub send_timeout_ms: Option<u64>,
    pub recv_timeout_ms: Option<u64>,
}

impl Default for GoBackNOptions {
    fn default() -> Self {
        Self {
            resend_multiplier: 5,
            timeout_update_frequency: 200,
            handshake_timeout_ms: 2000,
            // Match the Go client defaults for GBN keepalive behavior.
            keepalive_ping_ms: 10_000,
            pong_timeout_ms: 5_000,
            boost_percent: 0.5,
            window_size: 20, // align with Go gbn.DefaultN (20)
            max_chunk_size: 32 * 1024,
            send_timeout_ms: None,
            recv_timeout_ms: None,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReceivedFrame {
    pub payload: Bytes,
    pub final_chunk: bool,
}

#[derive(Debug, thiserror::Error)]
pub enum GoBackNConnError {
    #[error("connection closed")]
    Closed,
    #[error("send timed out")]
    SendTimeout,
    #[error("receive timed out")]
    RecvTimeout,
    #[error("transport closed")]
    TransportClosed,
    #[error("protocol violation: {0}")]
    Protocol(&'static str),
}

struct InFlight {
    seq: u8,
    frame: Frame,
    sent_at: Instant,
    attempts: u32,
}

const MIN_RESEND_TIMEOUT: Duration = Duration::from_secs(1);
const PONG_MULTIPLIER: u32 = 3;

struct Timing {
    resend: Duration,
    smoothed_rtt: Option<Duration>,
    updated_resend: bool,
    responses: u32,
    boosts: u32,
    last_boost: Option<Instant>,
}

impl Timing {
    fn new() -> Self {
        Self {
            resend: MIN_RESEND_TIMEOUT,
            smoothed_rtt: None,
            updated_resend: false,
            responses: 0,
            boosts: 0,
            last_boost: None,
        }
    }

    fn observe(&mut self, sample: Duration, is_handshake: bool, options: &GoBackNOptions) {
        let smoothed = self
            .smoothed_rtt
            .map_or(sample, |previous| sample / 4 + previous / 4 * 3);
        self.smoothed_rtt = Some(smoothed);
        self.responses += 1;
        if is_handshake
            || !self.updated_resend
            || self.responses >= options.timeout_update_frequency
        {
            self.updated_resend = true;
            self.responses = 0;
            self.resend = sample
                .saturating_mul(options.resend_multiplier)
                .max(MIN_RESEND_TIMEOUT);
            self.boosts = 0;
            self.last_boost = Some(Instant::now());
        }
    }

    fn boost_resend(&mut self) {
        let now = Instant::now();
        if self
            .last_boost
            .is_none_or(|last| now.duration_since(last) >= self.resend)
        {
            self.boosts = self.boosts.saturating_add(1);
            self.last_boost = Some(now);
        }
    }

    fn resend_timeout(&self, options: &GoBackNOptions) -> Duration {
        boosted(self.resend, self.boosts, options.boost_percent)
    }

    fn pong_timeout(&self, options: &GoBackNOptions) -> Duration {
        let base = Duration::from_millis(options.pong_timeout_ms);
        let cap = Duration::from_millis(options.keepalive_ping_ms);
        self.smoothed_rtt.map_or(base, |rtt| {
            rtt.saturating_mul(PONG_MULTIPLIER).max(base).min(cap)
        })
    }
}

fn boosted(timeout: Duration, boosts: u32, boost_percent: f32) -> Duration {
    let multiplier = 1.0 + f64::from(boost_percent) * f64::from(boosts);
    Duration::try_from_secs_f64(timeout.as_secs_f64() * multiplier).unwrap_or(timeout)
}

struct SendState {
    next_seq: u8,
    inflight: VecDeque<InFlight>,
    fin_sent: bool,
}

struct RecvState {
    expected_seq: u8,
    remote_closed: bool,
}

struct Inner {
    receive_budget: Option<ReceiveBudget>,
    opts: GoBackNOptions,
    outbound: mpsc::Sender<Vec<u8>>,
    send_state: Mutex<SendState>,
    recv_state: Mutex<RecvState>,
    recv_tx: mpsc::Sender<RecvEvent>,
    window: Notify,
    closed: AtomicBool,
    last_remote: watch::Sender<Instant>,
    timing: Mutex<Timing>,
    handshake_complete: AtomicBool,
    send_timeout_ns: AtomicU64,
    recv_timeout_ns: AtomicU64,
}

impl Inner {
    fn new(
        opts: GoBackNOptions,
        outbound: mpsc::Sender<Vec<u8>>,
        recv_tx: mpsc::Sender<RecvEvent>,
    ) -> Self {
        let send_timeout = opts.send_timeout_ms.map(Duration::from_millis);
        let recv_timeout = opts.recv_timeout_ms.map(Duration::from_millis);
        Self {
            receive_budget: None,
            opts,
            outbound,
            send_state: Mutex::new(SendState {
                next_seq: 0,
                inflight: VecDeque::new(),
                fin_sent: false,
            }),
            recv_state: Mutex::new(RecvState {
                expected_seq: 0,
                remote_closed: false,
            }),
            recv_tx,
            window: Notify::new(),
            closed: AtomicBool::new(false),
            last_remote: watch::channel(Instant::now()).0,
            timing: Mutex::new(Timing::new()),
            handshake_complete: AtomicBool::new(false),
            send_timeout_ns: AtomicU64::new(encode_timeout(send_timeout)),
            recv_timeout_ns: AtomicU64::new(encode_timeout(recv_timeout)),
        }
    }

    fn receive_closed_error(&self) -> GoBackNConnError {
        if self
            .receive_budget
            .as_ref()
            .is_some_and(ReceiveBudget::exhausted)
        {
            GoBackNConnError::Protocol("receive retention budget exceeded")
        } else {
            GoBackNConnError::Closed
        }
    }

    async fn emit(&self, event: RecvEvent) -> Result<(), GoBackNConnError> {
        tokio::select! {
            biased;
            () = inbound::closed(self.receive_budget.as_ref()) => Err(self.receive_closed_error()),
            result = self.recv_tx.send(event) => result.map_err(|_| GoBackNConnError::Closed),
        }
    }

    async fn send_raw(&self, frame: Frame) -> Result<(), GoBackNConnError> {
        if self.closed.load(Ordering::SeqCst) {
            return Err(GoBackNConnError::Closed);
        }
        let encoded = frame.encode();
        match &frame {
            Frame::Data {
                is_ping, payload, ..
            } if !*is_ping => {
                // Log control-msg header preview if present: version + length.
                let pl = payload.as_ref();
                if pl.len() >= 5 {
                    let ver = pl[0];
                    let len = u32::from_be_bytes([pl[1], pl[2], pl[3], pl[4]]);
                    trace!(target: "lnd_rs::gbn::inner", ctl_ver = ver, ctl_len = len, payload_len = pl.len(), "send_raw DATA(non-ping)");
                } else {
                    trace!(target: "lnd_rs::gbn::inner", payload_len = pl.len(), "send_raw DATA(non-ping) short payload");
                }
            }
            _ => {
                trace!(target: "lnd_rs::gbn::inner", frame = ?frame, bytes = encoded.len(), "send_raw");
            }
        }
        tokio::select! {
            biased;
            () = inbound::closed(self.receive_budget.as_ref()) => Err(self.receive_closed_error()),
            result = self.outbound.send(encoded) => result.map_err(|_| GoBackNConnError::TransportClosed),
        }
    }

    async fn retransmit_candidates(&self) -> Vec<Frame> {
        let timeout = self.timing.lock().await.resend_timeout(&self.opts);
        let now = Instant::now();
        let mut frames = Vec::new();
        let mut send = self.send_state.lock().await;
        for entry in &mut send.inflight {
            if now.duration_since(entry.sent_at) >= timeout {
                entry.sent_at = now;
                entry.attempts += 1;
                frames.push(entry.frame.clone());
            }
        }
        drop(send);
        if !frames.is_empty() {
            self.timing.lock().await.boost_resend();
        }
        frames
    }

    async fn handle_ack(&self, ack: u8) {
        let mut send = self.send_state.lock().await;

        // If queue is empty, ignore the ACK (matches Go behavior)
        if send.inflight.is_empty() {
            trace!(target: "lnd_rs::gbn", ack, "ACK received but queue empty, ignoring");
            drop(send);
            return;
        }

        // The ACK cumulatively acknowledges all frames up to its exact
        // sequence, including across wraparound. A retransmission makes the
        // corresponding RTT ambiguous.
        let Some(index) = send.inflight.iter().position(|entry| entry.seq == ack) else {
            return;
        };
        let entry = &send.inflight[index];
        let sample = (entry.attempts == 1).then(|| entry.sent_at.elapsed());
        send.inflight.drain(..=index);
        self.window.notify_waiters();
        drop(send);
        if let Some(sample) = sample {
            self.timing.lock().await.observe(sample, false, &self.opts);
        }
    }

    /// Resend every in-flight frame from the sequence a NACK names onward.
    ///
    /// A NACK names the sequence the receiver expects; it drops every frame
    /// it received after that gap, so all later in-flight frames must be
    /// resent too (go-back-N). An unknown `seq` resends nothing.
    async fn handle_nack(&self, seq: u8) -> Vec<Frame> {
        let mut send = self.send_state.lock().await;
        let Some(start) = send.inflight.iter().position(|entry| entry.seq == seq) else {
            return Vec::new();
        };
        let now = Instant::now();
        let frames = send
            .inflight
            .iter_mut()
            .skip(start)
            .map(|entry| {
                entry.sent_at = now;
                entry.attempts += 1;
                entry.frame.clone()
            })
            .collect();
        drop(send);
        self.timing.lock().await.boost_resend();
        frames
    }

    async fn handle_data(
        &self,
        seq: u8,
        final_chunk: bool,
        is_ping: bool,
        payload: Bytes,
    ) -> Option<RecvEvent> {
        // Sequence space size: s = n + 1 (matches Go's cfg.s)
        let s = self.opts.window_size + 1;

        let mut recv = self.recv_state.lock().await;
        let expected = recv.expected_seq;

        if seq == expected {
            // Got the expected sequence - accept it and advance
            // Use modular arithmetic: (expected + 1) % s
            recv.expected_seq = (expected + 1) % s;
            drop(recv);
            let _ = self.send_raw(Frame::Ack { seq }).await;
            if is_ping {
                return None;
            }
            return Some(RecvEvent::Payload(ReceivedFrame {
                payload,
                final_chunk,
            }));
        }

        // Got unexpected sequence - send NACK with what we expect
        // This matches Go's simple logic: if seq != expected, send NACK
        // Go does NOT have duplicate detection logic here - it just NACKs
        drop(recv);
        trace!(target: "lnd_rs::gbn", seq, expected, "unexpected seq, sending NACK");
        let _ = self.send_raw(Frame::Nack { seq: expected }).await;
        None
    }

    async fn mark_remote_closed(&self) {
        {
            let mut recv = self.recv_state.lock().await;
            recv.remote_closed = true;
        }
        let _ = self.emit(RecvEvent::Fin).await;
    }

    fn is_closed(&self) -> bool {
        self.closed.load(Ordering::SeqCst)
    }

    fn set_closed(&self) {
        self.closed.store(true, Ordering::SeqCst);
        self.window.notify_waiters();
        self.last_remote.send_modify(|_| {});
    }

    fn update_remote_activity(&self) {
        self.last_remote.send_replace(Instant::now());
    }

    async fn send_fin(&self) -> Result<(), GoBackNConnError> {
        {
            let mut send = self.send_state.lock().await;
            if send.fin_sent {
                return Ok(());
            }
            send.fin_sent = true;
        }
        self.send_raw(Frame::Fin).await
    }
}

enum RecvEvent {
    Payload(ReceivedFrame),
    Fin,
}

pub struct GoBackNConn {
    inner: Arc<Inner>,
    data_rx: Arc<Mutex<mpsc::Receiver<RecvEvent>>>,
    reader: JoinHandle<()>,
    resend_task: JoinHandle<()>,
    keepalive_task: JoinHandle<()>,
}

impl GoBackNConn {
    pub fn set_recv_timeout(&self, timeout: Option<Duration>) {
        self.inner.set_recv_timeout(timeout);
    }

    /// Build a Go-Back-N connection around the provided outbound/inbound channels.
    ///
    /// Handshake is performed synchronously to mirror the Go client:
    /// send SYN, wait for SYN from server, send SYNACK. Only then are
    /// background tasks (reader/resend/keepalive) spawned.
    ///
    /// # Errors
    /// Returns a [`GoBackNConnError`] when the handshake fails or the transport closes.
    #[cfg(test)]
    pub async fn connect(
        opts: GoBackNOptions,
        outbound: mpsc::Sender<Vec<u8>>,
        inbound: mpsc::Receiver<Vec<u8>>,
    ) -> Result<Self, GoBackNConnError> {
        Self::connect_inner(opts, outbound, Inbound::Public(inbound), None).await
    }

    pub(super) async fn connect_budgeted(
        opts: GoBackNOptions,
        outbound: mpsc::Sender<Vec<u8>>,
        inbound: mpsc::Receiver<Bytes>,
        budget: ReceiveBudget,
    ) -> Result<Self, GoBackNConnError> {
        Self::connect_inner(opts, outbound, Inbound::Budgeted(inbound), Some(budget)).await
    }

    async fn connect_inner(
        opts: GoBackNOptions,
        outbound: mpsc::Sender<Vec<u8>>,
        mut inbound: Inbound,
        budget: Option<ReceiveBudget>,
    ) -> Result<Self, GoBackNConnError> {
        let (recv_tx, recv_rx) = mpsc::channel::<RecvEvent>(opts.window_size as usize * 4);
        let mut inner = Inner::new(opts.clone(), outbound.clone(), recv_tx);
        inner.receive_budget = budget;
        let inner = Arc::new(inner);
        let data_rx = Arc::new(Mutex::new(recv_rx));

        // Synchronous client handshake: SYN -> wait SYN <- then -> SYNACK.
        debug!(target: "lnd_rs::gbn", window = opts.window_size, "-> SYN");
        inner
            .send_raw(Frame::Syn {
                window: opts.window_size,
            })
            .await?;

        let mut sent_at = Some(Instant::now());
        let base_deadline = Duration::from_millis(opts.handshake_timeout_ms);
        let mut boosts = 0u32;
        loop {
            // Wait for the server's SYN within the deadline. If timeout, resend SYN.
            match time::timeout(
                boosted(base_deadline, boosts, opts.boost_percent),
                inbound.recv(inner.receive_budget.as_ref()),
            )
            .await
            {
                Ok(Some(raw)) => {
                    match Frame::decode_shared(&raw) {
                        Ok(Frame::Syn { window }) => {
                            inner.update_remote_activity();
                            if let Some(sent) = sent_at.take() {
                                inner
                                    .timing
                                    .lock()
                                    .await
                                    .observe(sent.elapsed(), true, &opts);
                            }
                            debug!(target: "lnd_rs::gbn", window, "<- SYN");
                            if window != opts.window_size {
                                return Err(GoBackNConnError::Protocol("window mismatch"));
                            }
                            // Respond with SYNACK, mark handshake complete.
                            inner.send_raw(Frame::SynAck).await?;
                            debug!(target: "lnd_rs::gbn", "-> SYNACK");
                            inner.handshake_complete.store(true, Ordering::SeqCst);
                            break;
                        }
                        Ok(Frame::SynAck) => {
                            // Some servers may send SYNACK to ack our SYN.
                            // Treat as liveness during handshake and continue waiting for SYN.
                            debug!(target: "lnd_rs::gbn", "<- SYNACK (waiting for SYN)");
                            inner.update_remote_activity();
                            if let Some(sent) = sent_at.take() {
                                inner
                                    .timing
                                    .lock()
                                    .await
                                    .observe(sent.elapsed(), true, &opts);
                            }
                        }
                        Ok(_) => {
                            // Ignore non-handshake frames until handshake completes.
                            trace!(target: "lnd_rs::gbn", "(handshake) ignoring non-handshake frame");
                        }
                        Err(_) => {
                            // Ignore undecodable frames.
                        }
                    }
                }
                Ok(None) => return Err(GoBackNConnError::TransportClosed),
                Err(_) => {
                    if inner.is_closed() {
                        return Err(GoBackNConnError::Closed);
                    }
                    sent_at = None;
                    boosts = boosts.saturating_add(1);
                    debug!(target: "lnd_rs::gbn", window = opts.window_size, "handshake timeout, resending SYN");
                    inner
                        .send_raw(Frame::Syn {
                            window: opts.window_size,
                        })
                        .await?;
                }
            }
        }

        // Only spawn runtime tasks after handshake is complete.
        let reader_inner = inner.clone();
        let reader_receiver = data_rx.clone();
        let reader = tokio::spawn(async move {
            GoBackNConn::reader_loop(reader_inner.clone(), inbound, None).await;
            if reader_inner
                .receive_budget
                .as_ref()
                .is_some_and(ReceiveBudget::is_closed)
            {
                discard_received(&reader_receiver).await;
            }
        });

        let resend_inner = inner.clone();
        let resend_task = tokio::spawn(async move { GoBackNConn::resend_loop(resend_inner).await });

        let keepalive_inner = inner.clone();
        let keepalive_task = tokio::spawn(async move {
            GoBackNConn::keepalive_loop(keepalive_inner).await;
        });

        Ok(Self {
            inner,
            data_rx,
            reader,
            resend_task,
            keepalive_task,
        })
    }

    async fn reader_loop(
        inner: Arc<Inner>,
        mut inbound: Inbound,
        mut handshake: Option<oneshot::Sender<Result<(), GoBackNConnError>>>,
    ) {
        while let Some(raw) = inbound.recv(inner.receive_budget.as_ref()).await {
            match Frame::decode_shared(&raw) {
                Ok(Frame::Syn { window }) => {
                    debug!(target: "lnd_rs::gbn", window, "<- SYN");
                    inner.update_remote_activity();
                    let handshake_done = inner.handshake_complete.load(Ordering::SeqCst);
                    if handshake_done {
                        // Ignore stray SYN received after handshake completion.
                        // Some peers may re-initiate due to races; we only treat as activity.
                        continue;
                    }

                    if window != inner.opts.window_size {
                        if let Some(tx) = handshake.take() {
                            let _ = tx.send(Err(GoBackNConnError::Protocol("window mismatch")));
                        }
                        continue;
                    }

                    // When we receive a SYN during handshake, send SYNACK
                    if let Err(err) = inner.send_raw(Frame::SynAck).await {
                        if let Some(tx) = handshake.take() {
                            let _ = tx.send(Err(err));
                        }
                        break;
                    }
                    debug!(target: "lnd_rs::gbn", "-> SYNACK");

                    if !inner.handshake_complete.swap(true, Ordering::SeqCst) {
                        if let Some(tx) = handshake.take() {
                            let _ = tx.send(Ok(()));
                        }
                    }
                }
                Ok(Frame::SynAck) => {
                    // Some servers send SYNACK redundantly; treat as activity.
                    debug!(target: "lnd_rs::gbn", "<- SYNACK");
                    inner.update_remote_activity();
                }
                Ok(Frame::Ack { seq }) => {
                    trace!(target: "lnd_rs::gbn", seq, "<- ACK");
                    inner.update_remote_activity();
                    inner.handle_ack(seq).await;
                }
                Ok(Frame::Nack { seq }) => {
                    trace!(target: "lnd_rs::gbn", seq, "<- NACK");
                    inner.update_remote_activity();
                    let frames = inner.handle_nack(seq).await;
                    for frame in frames {
                        let _ = inner.send_raw(frame).await;
                    }
                }
                Ok(Frame::Data {
                    seq,
                    final_chunk,
                    is_ping,
                    payload,
                }) => {
                    trace!(target: "lnd_rs::gbn", seq, final = final_chunk, ping = is_ping, len = payload.len(), "<- DATA");
                    inner.update_remote_activity();
                    if let Some(ev) = inner.handle_data(seq, final_chunk, is_ping, payload).await {
                        if inner.emit(ev).await.is_err() {
                            break;
                        }
                    }
                }
                Ok(Frame::Fin) => {
                    debug!(target: "lnd_rs::gbn", "<- FIN");
                    inner.update_remote_activity();
                    inner.mark_remote_closed().await;
                    break;
                }
                Err(_) => break,
            }
        }
        if let Some(tx) = handshake {
            let _ = tx.send(Err(GoBackNConnError::TransportClosed));
        }
        let remote_closed = inner.recv_state.lock().await.remote_closed;
        inner.set_closed();
        if !remote_closed {
            // Inner still owns a sender. Wake the reader if the relay
            // terminates without a peer FIN.
            let _ = inner.emit(RecvEvent::Fin).await;
        }
    }

    async fn resend_loop(inner: Arc<Inner>) {
        let mut interval = time::interval(Duration::from_millis(u64::from(
            inner.opts.timeout_update_frequency,
        )));
        while !inner.is_closed() {
            interval.tick().await;
            let frames = inner.retransmit_candidates().await;
            for frame in frames {
                let _ = inner.send_raw(frame).await;
            }
        }
    }

    async fn keepalive_loop(inner: Arc<Inner>) {
        let ping_time = Duration::from_millis(inner.opts.keepalive_ping_ms);
        if ping_time.is_zero() {
            return;
        }
        let mut activity = inner.last_remote.subscribe();
        while !inner.is_closed() {
            let last_packet = *activity.borrow_and_update();
            tokio::select! {
                biased;
                _ = activity.changed() => continue,
                () = time::sleep_until(last_packet + ping_time) => {}
            }

            let pong_time = inner.timing.lock().await.pong_timeout(&inner.opts);
            let until = Instant::now() + pong_time;
            let ping = inner.send_data(Bytes::new(), false, true);
            if matches!(time::timeout_at(until, ping).await, Ok(Ok(_))) {
                // Go pauses the pong timer as soon as any packet arrives and
                // moves the next ping relative to that activity.
                if time::timeout_at(until, activity.changed()).await.is_ok() {
                    continue;
                }
            }

            debug!(target: "lnd_rs::gbn", "keepalive expired; closing connection");
            let _ = time::timeout(Duration::from_secs(1), inner.send_fin()).await;
            let _ = inner.emit(RecvEvent::Fin).await;
            inner.set_closed();
        }
    }

    /// Send a logical frame, chunking it according to the negotiated window.
    ///
    /// # Errors
    /// Returns a [`GoBackNConnError`] when the connection is closed before the send completes.
    pub async fn send_frame(&self, payload: Bytes) -> Result<(), GoBackNConnError> {
        let chunk_size = self.inner.opts.max_chunk_size;
        if chunk_size == 0 || payload.len() <= chunk_size {
            self.inner.send_data(payload, true, false).await?;
            return Ok(());
        }

        let mut offset = 0;
        while offset < payload.len() {
            let end = (offset + chunk_size).min(payload.len());
            let chunk = payload.slice(offset..end);
            let final_chunk = end == payload.len();
            self.inner.send_data(chunk, final_chunk, false).await?;
            offset = end;
        }
        Ok(())
    }

    /// Receive the next framed payload from the transport.
    ///
    /// # Errors
    /// Returns a [`GoBackNConnError`] when the peer closes the connection or the receive times out.
    pub async fn recv_frame(&self) -> Result<ReceivedFrame, GoBackNConnError> {
        let timeout = self.inner.current_recv_timeout();
        let mut rx = self.data_rx.lock().await;
        let recv_fut = async {
            tokio::select! {
                biased;
                () = inbound::closed(self.inner.receive_budget.as_ref()) => Err(self.inner.receive_closed_error()),
                item = rx.recv() => Ok(item),
            }
        };
        pin!(recv_fut);
        let item = if let Some(duration) = timeout {
            match time::timeout(duration, recv_fut).await {
                Ok(v) => v?,
                Err(_) => return Err(GoBackNConnError::RecvTimeout),
            }
        } else {
            recv_fut.await?
        };

        match item {
            Some(RecvEvent::Payload(data)) => Ok(data),
            Some(RecvEvent::Fin) | None => Err(GoBackNConnError::Closed),
        }
    }

    /// Receive and assemble a complete message that may span multiple frames.
    ///
    /// # Errors
    /// Returns a [`GoBackNConnError`] when the connection closes mid-transfer,
    /// exceeds 64 MiB, or exceeds 65,536 fragments (including empty fragments).
    /// Consumed partial data is discarded on failure; callers must discard the
    /// connection rather than treating the remaining fragments as a new message.
    pub async fn recv(&self) -> Result<Bytes, GoBackNConnError> {
        self.recv_with_limits(receive::MAX_MESSAGE_BYTES, receive::MAX_MESSAGE_FRAGMENTS)
            .await
    }

    #[cfg(test)]
    pub(super) fn receive_reservation(&self) -> Option<ReceiveBudget> {
        self.inner.receive_budget.clone()
    }

    pub(super) async fn discard_received(&self) {
        self.reader.abort();
        self.resend_task.abort();
        self.keepalive_task.abort();
        discard_received(&self.data_rx).await;
    }

    /// Gracefully close the connection by sending `FIN` once.
    ///
    /// # Errors
    /// Returns a [`GoBackNConnError`] when the underlying send fails.
    pub async fn close(&self) -> Result<(), GoBackNConnError> {
        self.inner.send_fin().await
    }
}

async fn discard_received(receiver: &Mutex<mpsc::Receiver<RecvEvent>>) {
    let mut receiver = receiver.lock().await;
    receiver.close();
    while receiver.try_recv().is_ok() {}
}

impl Inner {
    async fn next_seq(&self) -> u8 {
        // Sequence space size: s = n + 1 (matches Go's cfg.s)
        let s = self.opts.window_size + 1;
        let mut send = self.send_state.lock().await;
        let seq = send.next_seq;
        send.next_seq = (send.next_seq + 1) % s;
        seq
    }

    async fn send_data(
        &self,
        payload: Bytes,
        final_chunk: bool,
        is_ping: bool,
    ) -> Result<u8, GoBackNConnError> {
        let seq = self.next_seq().await;
        let frame = Frame::Data {
            seq,
            final_chunk,
            is_ping,
            payload,
        };
        self.queue_frame(frame).await?;
        Ok(seq)
    }

    async fn queue_frame(&self, frame: Frame) -> Result<(), GoBackNConnError> {
        loop {
            if self.is_closed() {
                return Err(GoBackNConnError::Closed);
            }
            {
                let mut send = self.send_state.lock().await;
                if send.inflight.len() < self.opts.window_size as usize {
                    let seq = match &frame {
                        Frame::Data { seq, .. } => *seq,
                        _ => 0,
                    };
                    send.inflight.push_back(InFlight {
                        seq,
                        frame: frame.clone(),
                        sent_at: Instant::now(),
                        attempts: 1,
                    });
                    drop(send);
                    self.send_raw(frame).await?;
                    return Ok(());
                }
            }
            self.wait_for_window().await?;
        }
    }

    fn current_send_timeout(&self) -> Option<Duration> {
        decode_timeout(self.send_timeout_ns.load(Ordering::SeqCst))
    }

    fn current_recv_timeout(&self) -> Option<Duration> {
        decode_timeout(self.recv_timeout_ns.load(Ordering::SeqCst))
    }

    fn set_recv_timeout(&self, timeout: Option<Duration>) {
        self.recv_timeout_ns
            .store(encode_timeout(timeout), Ordering::SeqCst);
    }

    async fn wait_for_window(&self) -> Result<(), GoBackNConnError> {
        if let Some(timeout) = self.current_send_timeout() {
            let notified = self.window.notified();
            pin!(notified);
            time::timeout(timeout, notified)
                .await
                .map_err(|_| GoBackNConnError::SendTimeout)?;
            Ok(())
        } else {
            self.window.notified().await;
            Ok(())
        }
    }
}

impl Drop for GoBackNConn {
    fn drop(&mut self) {
        self.reader.abort();
        self.resend_task.abort();
        self.keepalive_task.abort();
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use proptest::prelude::*;
    use tokio::{sync::mpsc, time};

    #[test]
    fn frame_roundtrip_syn() {
        let frame = Frame::Syn { window: 42 };
        let enc = frame.encode();
        assert_eq!(Frame::decode(&enc).unwrap(), frame);
    }

    #[test]
    fn frame_roundtrip_data() {
        let frame = Frame::Data {
            seq: 9,
            final_chunk: true,
            is_ping: false,
            payload: Bytes::from_static(b"hello"),
        };
        let enc = frame.encode();
        assert_eq!(Frame::decode(&enc).unwrap(), frame);
    }

    #[test]
    fn decode_rejects_unknown_opcode() {
        let err = Frame::decode(&[0xff]).unwrap_err();
        assert!(matches!(err, GbnError::UnknownOpcode(0xff)));
    }

    proptest! {
        #[test]
        fn data_frame_roundtrip_prop(seq in any::<u8>(), final_chunk in any::<bool>(), is_ping in any::<bool>(), payload in proptest::collection::vec(any::<u8>(), 0..256)) {
            let frame = Frame::Data {
                seq,
                final_chunk,
                is_ping,
                payload: Bytes::from(payload.clone()),
            };
            let enc = frame.encode();
            let decoded = Frame::decode(&enc).expect("decode");
            if let Frame::Data { seq: d_seq, final_chunk: d_final, is_ping: d_ping, payload: d_payload } = decoded {
                assert_eq!(d_seq, seq);
                assert_eq!(d_final, final_chunk);
                assert_eq!(d_ping, is_ping);
                assert_eq!(d_payload.as_ref(), payload.as_slice());
                assert_eq!(enc.len(), 4 + payload.len());
            } else {
                panic!("decoded non-data frame");
            }
        }
    }

    #[tokio::test(flavor = "current_thread")]
    async fn gbn_data_roundtrip() {
        let (client_to_server_tx, mut client_to_server_rx) = mpsc::channel::<Vec<u8>>(32);
        let (server_to_client_tx, server_to_client_rx) = mpsc::channel::<Vec<u8>>(32);

        tokio::spawn(async move {
            let mut server_seq = 0u8;
            while let Some(raw) = client_to_server_rx.recv().await {
                let frame = Frame::decode(&raw).expect("decode frame");
                match frame {
                    Frame::Syn { window } => {
                        // Mirror server behavior: after receiving client's SYN, send our SYN.
                        let _ = server_to_client_tx
                            .send(Frame::Syn { window }.encode())
                            .await;
                    }
                    Frame::Data {
                        seq,
                        final_chunk,
                        payload,
                        ..
                    } => {
                        let _ = server_to_client_tx.send(Frame::Ack { seq }.encode()).await;
                        let echo = Frame::Data {
                            seq: server_seq,
                            final_chunk,
                            is_ping: false,
                            payload,
                        };
                        server_seq = server_seq.wrapping_add(1);
                        let _ = server_to_client_tx.send(echo.encode()).await;
                    }
                    Frame::Fin => {
                        let _ = server_to_client_tx.send(Frame::Fin.encode()).await;
                        break;
                    }
                    _ => {}
                }
            }
        });

        let conn = GoBackNConn::connect(
            GoBackNOptions::default(),
            client_to_server_tx,
            server_to_client_rx,
        )
        .await
        .expect("connect");

        conn.send_frame(Bytes::from_static(b"hello"))
            .await
            .expect("send");
        let recv = conn.recv().await.expect("recv");
        assert_eq!(recv, Bytes::from_static(b"hello"));
        conn.close().await.expect("close");
    }

    #[tokio::test(flavor = "current_thread")]
    async fn gbn_drops_ping_from_remote() {
        let (client_to_server_tx, mut client_to_server_rx) = mpsc::channel::<Vec<u8>>(32);
        let (server_to_client_tx, server_to_client_rx) = mpsc::channel::<Vec<u8>>(32);

        tokio::spawn(async move {
            let mut sent_data = false;
            while let Some(raw) = client_to_server_rx.recv().await {
                let frame = Frame::decode(&raw).expect("decode");
                match frame {
                    Frame::Syn { window } => {
                        // Server sends its own SYN back to client.
                        let _ = server_to_client_tx
                            .send(Frame::Syn { window }.encode())
                            .await;
                    }
                    Frame::SynAck => {
                        // After seeing client's SYNACK, send a ping frame first.
                        let ping = Frame::Data {
                            seq: 0,
                            final_chunk: true,
                            is_ping: true,
                            payload: Bytes::new(),
                        };
                        let _ = server_to_client_tx.send(ping.encode()).await;
                    }
                    Frame::Ack { seq } if seq == 0 && !sent_data => {
                        let data = Frame::Data {
                            seq: 1,
                            final_chunk: true,
                            is_ping: false,
                            payload: Bytes::from_static(b"pong"),
                        };
                        let _ = server_to_client_tx.send(data.encode()).await;
                        sent_data = true;
                    }
                    Frame::Fin => {
                        let _ = server_to_client_tx.send(Frame::Fin.encode()).await;
                        break;
                    }
                    _ => {}
                }
            }
        });

        let conn = GoBackNConn::connect(
            GoBackNOptions::default(),
            client_to_server_tx,
            server_to_client_rx,
        )
        .await
        .expect("connect");
        // First recv skips ping and returns actual payload.
        let recv = conn.recv().await.expect("recv");
        assert_eq!(recv, Bytes::from_static(b"pong"));
        conn.close().await.expect("close");
    }

    #[test]
    fn resend_starts_at_go_floor_and_updates_on_go_response_cadence() {
        let options = GoBackNOptions::default();
        let mut timing = Timing::new();
        assert_eq!(timing.resend_timeout(&options), Duration::from_secs(1));
        timing.observe(Duration::from_millis(100), true, &options);
        assert_eq!(timing.resend_timeout(&options), Duration::from_secs(1));
        for _ in 1..options.timeout_update_frequency {
            timing.observe(Duration::from_millis(400), false, &options);
        }
        assert_eq!(timing.resend_timeout(&options), Duration::from_secs(1));
        timing.observe(Duration::from_millis(400), false, &options);
        assert_eq!(timing.resend_timeout(&options), Duration::from_secs(2));
    }

    #[test]
    fn pong_timeout_uses_smoothed_rtt_floor_and_cap() {
        let options = GoBackNOptions::default();
        let mut timing = Timing::new();
        assert_eq!(timing.pong_timeout(&options), Duration::from_secs(5));
        timing.observe(Duration::from_secs(2), true, &options);
        assert_eq!(timing.pong_timeout(&options), Duration::from_secs(6));
        timing.observe(Duration::from_secs(4), false, &options);
        assert_eq!(timing.pong_timeout(&options), Duration::from_millis(7_500));
        timing.observe(Duration::from_secs(8), false, &options);
        assert_eq!(timing.pong_timeout(&options), Duration::from_secs(10));
    }

    #[tokio::test(flavor = "current_thread")]
    async fn nack_resends_every_frame_from_the_missing_one() {
        let (outbound, _outbound_rx) = mpsc::channel::<Vec<u8>>(1);
        let (recv_tx, _recv_rx) = mpsc::channel::<RecvEvent>(1);
        let inner = Inner::new(GoBackNOptions::default(), outbound, recv_tx);
        {
            let mut send = inner.send_state.lock().await;
            for seq in 4..8 {
                send.inflight.push_back(InFlight {
                    seq,
                    frame: Frame::Data {
                        seq,
                        final_chunk: true,
                        is_ping: false,
                        payload: Bytes::from_static(b"x"),
                    },
                    sent_at: Instant::now(),
                    attempts: 1,
                });
            }
        }

        // The receiver drops everything after a missing frame, so a NACK
        // for 5 must resend 5, 6 and 7, but not the already-delivered 4.
        let resent: Vec<u8> = inner
            .handle_nack(5)
            .await
            .iter()
            .filter_map(|frame| match frame {
                Frame::Data { seq, .. } => Some(*seq),
                _ => None,
            })
            .collect();
        assert_eq!(resent, vec![5, 6, 7]);
        assert!(
            inner.handle_nack(9).await.is_empty(),
            "unknown seq resends nothing"
        );
    }

    #[tokio::test(flavor = "current_thread")]
    async fn keepalive_closes_when_window_full_and_remote_silent() {
        let (client_to_server_tx, mut client_to_server_rx) = mpsc::channel::<Vec<u8>>(32);
        let (server_to_client_tx, server_to_client_rx) = mpsc::channel::<Vec<u8>>(32);

        tokio::spawn(async move {
            let mut first_ack_sent = false;
            while let Some(raw) = client_to_server_rx.recv().await {
                let frame = Frame::decode(&raw).expect("decode frame");
                match frame {
                    Frame::Syn { window } => {
                        let _ = server_to_client_tx
                            .send(Frame::Syn { window }.encode())
                            .await;
                    }
                    Frame::Data { seq, .. } if !first_ack_sent => {
                        let _ = server_to_client_tx.send(Frame::Ack { seq }.encode()).await;
                        first_ack_sent = true;
                    }
                    Frame::Fin => break,
                    _ => {}
                }
            }
        });

        let opts = GoBackNOptions {
            window_size: 2,
            keepalive_ping_ms: 200,
            pong_timeout_ms: 200,
            ..GoBackNOptions::default()
        };

        let conn = GoBackNConn::connect(opts, client_to_server_tx, server_to_client_rx)
            .await
            .expect("connect");

        conn.send_frame(Bytes::from_static(b"one"))
            .await
            .expect("send one");
        time::sleep(Duration::from_millis(10)).await;
        conn.send_frame(Bytes::from_static(b"two"))
            .await
            .expect("send two");
        conn.send_frame(Bytes::from_static(b"three"))
            .await
            .expect("send three");

        let res = time::timeout(Duration::from_millis(800), conn.recv()).await;

        match res {
            Ok(Err(GoBackNConnError::Closed)) => {}
            Ok(other) => panic!("expected closed connection, got {other:?}"),
            Err(err) => panic!("keepalive did not close stalled connection: {err}"),
        }
    }
}
