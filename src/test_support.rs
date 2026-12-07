//! Scoped trace capture for dependency privacy regressions.
#[path = "../tests/mailbox_json_memory/relay.rs"]
pub(crate) mod mailbox_relay;

use std::{
    io,
    sync::{Arc, Mutex, OnceLock},
};

#[derive(Clone)]
struct Writer(Arc<Mutex<Vec<u8>>>);
impl io::Write for Writer {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        self.0.lock().unwrap().extend_from_slice(bytes);
        Ok(bytes.len())
    }
    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

pub(crate) fn trace_capture() -> (tracing::Dispatch, Arc<Mutex<Vec<u8>>>) {
    // Tracing's single-dispatch fast path can register a callsite from a
    // different test thread that has no scoped subscriber, caching it as
    // disabled. A permanent no-op dispatch keeps interest calculation across
    // registered subscribers while each capture and its output stay scoped.
    static NOOP_DISPATCH: OnceLock<tracing::Dispatch> = OnceLock::new();
    NOOP_DISPATCH
        .get_or_init(|| tracing::Dispatch::new(tracing::subscriber::NoSubscriber::default()));

    let bytes = Arc::new(Mutex::new(Vec::new()));
    let writer = Writer(bytes.clone());
    let subscriber = tracing_subscriber::fmt()
        .with_max_level(tracing::Level::TRACE)
        .without_time()
        .with_ansi(false)
        .with_writer(move || writer.clone())
        .finish();
    (tracing::Dispatch::new(subscriber), bytes)
}
