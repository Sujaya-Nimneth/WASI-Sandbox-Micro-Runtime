use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Instant;

use jiff::Timestamp;
use parking_lot::Mutex;
use serde_json::Value;
use tokio::sync::mpsc;

use crate::report::{Decision, StreamChunk, TraceCategory, TraceEvent};

/// Thread-safe, memory-bounded structured hostcall audit tracer.
#[derive(Debug)]
pub struct HostcallTracer {
    seq: AtomicU64,
    start: Instant,
    max_events: usize,
    events: Mutex<Vec<TraceEvent>>,
    dropped_events: AtomicU64,
    stream_tx: Option<mpsc::UnboundedSender<StreamChunk>>,
}

impl HostcallTracer {
    /// Creates a new tracer retaining up to `max_events` in memory and forwarding live chunks.
    #[must_use]
    pub fn new(max_events: usize, stream_tx: Option<mpsc::UnboundedSender<StreamChunk>>) -> Self {
        Self {
            seq: AtomicU64::new(0),
            start: Instant::now(),
            max_events,
            events: Mutex::new(Vec::with_capacity(max_events.min(256))),
            dropped_events: AtomicU64::new(0),
            stream_tx,
        }
    }

    /// Records an allowed or denied hostcall event, enforcing `max_events` backpressure.
    pub fn record(
        &self,
        category: TraceCategory,
        op: impl Into<String>,
        target: impl Into<String>,
        decision: Decision,
        matched_rule: Option<String>,
        detail: Value,
    ) {
        let seq = self.seq.fetch_add(1, Ordering::Relaxed) + 1;
        let offset_us = u64::try_from(self.start.elapsed().as_micros()).unwrap_or(u64::MAX);

        let mut guard = self.events.lock();
        if guard.len() >= self.max_events {
            drop(guard);
            self.dropped_events.fetch_add(1, Ordering::Relaxed);
            return;
        }

        let event = TraceEvent {
            seq,
            offset_us,
            timestamp: Timestamp::now(),
            category,
            op: op.into(),
            target: target.into(),
            decision,
            matched_rule,
            detail,
        };

        if let Some(tx) = &self.stream_tx {
            let _ = tx.send(StreamChunk::Trace(event.clone()));
        }
        guard.push(event);
    }

    /// Returns a snapshot of retained trace events and the count of dropped overflow events.
    #[must_use]
    pub fn snapshot(&self) -> (Vec<TraceEvent>, u64) {
        let guard = self.events.lock();
        (guard.clone(), self.dropped_events.load(Ordering::Relaxed))
    }
}
