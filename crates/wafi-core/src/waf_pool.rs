//! A small pool of threads for WAF inspections too long to run on a
//! connection's own thread.
//!
//! The gateway serves each core from one single-threaded runtime
//! (`edge.per_core_runtime`), so work done inline holds up every other
//! connection of that core until it ends. Most inspections take a fraction of
//! a millisecond and stay inline; a large body (a 64 KiB form, ~30 ms of CRS;
//! a 1 MiB body, ~65 ms) goes here instead, and the connection's task waits
//! for the result without blocking its core.
//!
//! The queue is bounded: when it is full the caller is told so (`Busy`) and
//! sheds the request, as the gateway's other overload limits do, rather than
//! queueing without end.

use std::sync::mpsc::{Receiver, SyncSender, TrySendError, sync_channel};
use std::sync::{Arc, Mutex, OnceLock};

type Job = Box<dyn FnOnce() + Send>;

/// The pool's queue was full: the inspection did not run.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Busy;

/// Jobs waiting for a thread, per thread, before the pool reports `Busy`.
const QUEUE_PER_THREAD: usize = 64;

struct Pool {
    jobs: SyncSender<Job>,
    threads: usize,
}

fn pool() -> &'static Pool {
    static POOL: OnceLock<Pool> = OnceLock::new();
    POOL.get_or_init(|| {
        // Half the cores (at least one): a burst of large bodies uses that
        // much CPU at most, and the cores' runtimes keep the rest.
        let cores = std::thread::available_parallelism().map_or(1, |n| n.get());
        let threads = (cores / 2).max(1);
        let (jobs, queue) = sync_channel::<Job>(threads * QUEUE_PER_THREAD);
        let queue = Arc::new(Mutex::new(queue));
        for i in 0..threads {
            let queue = Arc::clone(&queue);
            std::thread::Builder::new()
                .name(format!("wafi-waf-{i}"))
                .spawn(move || work(&queue))
                .expect("starting a WAF pool thread");
        }
        Pool { jobs, threads }
    })
}

fn work(queue: &Mutex<Receiver<Job>>) {
    loop {
        // The lock is held only while taking a job, not while running it.
        let job = match queue.lock() {
            Ok(queue) => queue.recv(),
            Err(poisoned) => poisoned.into_inner().recv(),
        };
        match job {
            // A job that panics drops its result sender (the caller sees
            // `Busy`); the thread goes on with the next job.
            Ok(job) => {
                let _ = std::panic::catch_unwind(std::panic::AssertUnwindSafe(job));
            }
            Err(_) => return,
        }
    }
}

/// How many threads the pool runs.
pub fn threads() -> usize {
    pool().threads
}

/// Run `job` on the pool and wait for its result without blocking the
/// calling thread. `Busy` when the queue is full. A job that panics yields
/// `Busy` too: the caller treats it as an inspection that did not happen.
pub async fn run<R, F>(job: F) -> Result<R, Busy>
where
    R: Send + 'static,
    F: FnOnce() -> R + Send + 'static,
{
    let (done, result) = tokio::sync::oneshot::channel();
    let job: Job = Box::new(move || {
        let _ = done.send(job());
    });
    match pool().jobs.try_send(job) {
        Ok(()) => result.await.map_err(|_| Busy),
        Err(TrySendError::Full(_) | TrySendError::Disconnected(_)) => Err(Busy),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test(flavor = "current_thread")]
    async fn jobs_run_off_the_calling_thread() {
        let caller = std::thread::current().id();
        let ran_on = run(|| std::thread::current().id()).await.unwrap();
        assert_ne!(ran_on, caller);
        assert!(threads() >= 1);
    }

    #[tokio::test(flavor = "current_thread")]
    async fn the_caller_keeps_serving_while_a_job_runs() {
        // A long job on the pool does not stop the caller's runtime from
        // running other tasks meanwhile.
        let (tx, rx) = tokio::sync::oneshot::channel::<()>();
        let job = tokio::spawn(run(move || {
            std::thread::sleep(std::time::Duration::from_millis(200));
        }));
        let other = tokio::spawn(async move {
            let _ = tx.send(());
        });
        tokio::time::timeout(std::time::Duration::from_millis(100), rx)
            .await
            .expect("the runtime ran another task while the job ran")
            .unwrap();
        other.await.unwrap();
        job.await.unwrap().unwrap();
    }

    #[tokio::test(flavor = "current_thread")]
    async fn a_job_that_panics_reports_busy() {
        assert_eq!(run(|| -> u8 { panic!("job panics") }).await, Err(Busy));
        // The pool still runs jobs afterwards.
        assert_eq!(run(|| 7).await, Ok(7));
    }
}
