//! Bookkeeping for backend calls that have no deadline of their own.
//!
//! Saving and restoring Apple VZ machine state wait for the framework's
//! completion handler. A late completion is not a failure, so those calls are
//! never timed out. A handler that never arrives would then hold the VM's name
//! lock, and with it every stop and destroy of that VM, for as long as the
//! daemon runs. [`LongOps`] lets an operator's stop or destroy take such a call
//! over once it has run past a threshold: the waiting future is dropped, the
//! name lock is released and the caller tears the VM down itself.
//!
//! [`WorkGate`] is the other half of the shutdown story: it stops new work
//! from starting and lets the daemon wait for what is in flight.

use std::collections::HashMap;
use std::future::Future;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::time::{Duration, Instant};

use futures_util::future::{AbortHandle, Abortable};
use uuid::Uuid;

/// How long an operation without a deadline runs before it counts as stuck.
pub(crate) const STUCK_OPERATION_THRESHOLD: Duration = Duration::from_secs(300);

/// Which backend call a VM is waiting on.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum OperationKind {
    Save,
    Restore,
}

/// The operation was taken over while it was waiting.
#[derive(Debug)]
pub(crate) struct Abandoned;

struct Running {
    kind: OperationKind,
    since: Instant,
    abort: AbortHandle,
    token: u64,
}

pub(crate) struct LongOps {
    threshold_ms: AtomicU64,
    next_token: AtomicU64,
    running: parking_lot::Mutex<HashMap<Uuid, Running>>,
}

impl LongOps {
    pub(crate) fn new() -> Self {
        Self {
            threshold_ms: AtomicU64::new(STUCK_OPERATION_THRESHOLD.as_millis() as u64),
            next_token: AtomicU64::new(0),
            running: parking_lot::Mutex::new(HashMap::new()),
        }
    }

    pub(crate) fn threshold(&self) -> Duration {
        Duration::from_millis(self.threshold_ms.load(Ordering::Relaxed))
    }

    pub(crate) fn set_threshold(&self, threshold: Duration) {
        self.threshold_ms
            .store(threshold.as_millis() as u64, Ordering::Relaxed);
    }

    /// Await `work` for `id` so that [`Self::take_over`] can interrupt it.
    pub(crate) async fn run<T>(
        &self,
        id: Uuid,
        kind: OperationKind,
        work: impl Future<Output = T>,
    ) -> Result<T, Abandoned> {
        let (abort, registration) = AbortHandle::new_pair();
        let token = self.next_token.fetch_add(1, Ordering::Relaxed);
        self.running.lock().insert(
            id,
            Running {
                kind,
                since: Instant::now(),
                abort,
                token,
            },
        );
        let _entry = Entry {
            owner: self,
            id,
            token,
        };
        Abortable::new(work, registration)
            .await
            .map_err(|_| Abandoned)
    }

    /// Interrupt `id`'s operation if it has run past the threshold. Returns
    /// the kind of operation that was interrupted.
    pub(crate) fn take_over(&self, id: Uuid) -> Option<OperationKind> {
        let running = self.running.lock();
        let entry = running.get(&id)?;
        if entry.since.elapsed() < self.threshold() {
            return None;
        }
        entry.abort.abort();
        Some(entry.kind)
    }

    #[cfg(test)]
    pub(crate) fn is_running(&self, id: Uuid) -> bool {
        self.running.lock().contains_key(&id)
    }
}

struct Entry<'a> {
    owner: &'a LongOps,
    id: Uuid,
    token: u64,
}

impl Drop for Entry<'_> {
    fn drop(&mut self) {
        let mut running = self.owner.running.lock();
        if running.get(&self.id).is_some_and(|r| r.token == self.token) {
            running.remove(&self.id);
        }
    }
}

/// Tracks work the daemon waits for at shutdown, and stops admitting it.
pub(crate) struct WorkGate {
    closed: AtomicBool,
    active: AtomicUsize,
    drained: tokio::sync::Notify,
}

impl WorkGate {
    pub(crate) fn new() -> Self {
        Self {
            closed: AtomicBool::new(false),
            active: AtomicUsize::new(0),
            drained: tokio::sync::Notify::new(),
        }
    }

    pub(crate) fn is_closed(&self) -> bool {
        self.closed.load(Ordering::SeqCst)
    }

    /// Start work, or `None` once the gate is closed. The count is raised
    /// before the flag is read, so work either is seen by
    /// [`Self::wait_idle`] or sees the closed flag.
    pub(crate) fn enter(self: &Arc<Self>) -> Option<WorkPass> {
        let pass = self.track();
        (!self.is_closed()).then_some(pass)
    }

    /// Count work that has to run even once the gate is closed.
    pub(crate) fn track(self: &Arc<Self>) -> WorkPass {
        self.active.fetch_add(1, Ordering::SeqCst);
        WorkPass {
            gate: Arc::clone(self),
        }
    }

    pub(crate) fn close(&self) {
        self.closed.store(true, Ordering::SeqCst);
    }

    /// Wait until nothing is in flight, at most `grace`. Returns how much is
    /// still running.
    pub(crate) async fn wait_idle(&self, grace: Duration) -> usize {
        let deadline = tokio::time::Instant::now() + grace;
        loop {
            let notified = self.drained.notified();
            tokio::pin!(notified);
            notified.as_mut().enable();
            let active = self.active.load(Ordering::SeqCst);
            if active == 0 {
                return 0;
            }
            if tokio::time::timeout_at(deadline, notified).await.is_err() {
                return self.active.load(Ordering::SeqCst);
            }
        }
    }
}

/// Proof that work is registered with the gate; dropping it ends the work.
pub(crate) struct WorkPass {
    gate: Arc<WorkGate>,
}

impl Drop for WorkPass {
    fn drop(&mut self) {
        self.gate.active.fetch_sub(1, Ordering::SeqCst);
        self.gate.drained.notify_waiters();
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn an_operation_is_taken_over_only_past_the_threshold() {
        let ops = Arc::new(LongOps::new());
        ops.set_threshold(Duration::from_millis(150));
        let id = Uuid::new_v4();
        let waiting = tokio::spawn({
            let ops = Arc::clone(&ops);
            async move {
                ops.run(id, OperationKind::Save, std::future::pending::<()>())
                    .await
            }
        });
        while !ops.is_running(id) {
            tokio::task::yield_now().await;
        }
        assert!(
            ops.take_over(id).is_none(),
            "taken over before the threshold"
        );
        tokio::time::sleep(Duration::from_millis(200)).await;
        assert_eq!(ops.take_over(id), Some(OperationKind::Save));
        assert!(waiting.await.unwrap().is_err());
        assert!(!ops.is_running(id), "the entry outlived its operation");
        assert!(ops.take_over(id).is_none());
    }

    #[tokio::test]
    async fn a_finished_operation_leaves_nothing_to_take_over() {
        let ops = LongOps::new();
        ops.set_threshold(Duration::ZERO);
        let id = Uuid::new_v4();
        assert_eq!(
            ops.run(id, OperationKind::Restore, async { 7 }).await.ok(),
            Some(7)
        );
        assert!(ops.take_over(id).is_none());
    }

    #[tokio::test]
    async fn a_closed_gate_admits_no_save_and_waits_for_the_running_one() {
        let gate = Arc::new(WorkGate::new());
        let pass = gate.enter().expect("open gate admits");
        gate.close();
        assert!(gate.enter().is_none(), "closed gate admitted a save");
        assert_eq!(gate.wait_idle(Duration::from_millis(50)).await, 1);
        let waiter = tokio::spawn({
            let gate = Arc::clone(&gate);
            async move { gate.wait_idle(Duration::from_secs(5)).await }
        });
        tokio::time::sleep(Duration::from_millis(50)).await;
        drop(pass);
        assert_eq!(waiter.await.unwrap(), 0);
    }
}
