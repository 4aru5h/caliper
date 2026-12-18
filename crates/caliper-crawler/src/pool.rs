//! Bounded, polite concurrency for the crawler's requests.
//!
//! At most `concurrency` requests are in flight at once, every one still
//! waits for its turn from the shared [`RateLimiter`], and the request budget
//! is taken in a fixed order by the caller before work starts, so the set of
//! addresses asked doesn't depend on timing. Once a site answers 429, the
//! stop flag keeps queued work from sending anything more.

use std::future::Future;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

use tokio::sync::Semaphore;
use tokio::task::JoinHandle;

use crate::auth::Requester;
use crate::rate_limit::RateLimiter;

/// Requests in flight at once unless the caller asks otherwise.
pub const DEFAULT_CONCURRENCY: usize = 6;
/// The most requests ever in flight at once.
pub const MAX_CONCURRENCY: usize = 16;

/// `requested`, kept between 1 and [`MAX_CONCURRENCY`].
pub fn clamp(requested: usize) -> usize {
    requested.clamp(1, MAX_CONCURRENCY)
}

/// The number of requests a crawl may still send.
#[derive(Debug)]
pub struct Budget {
    used: AtomicUsize,
    max: usize,
}

impl Budget {
    pub fn new(max: usize) -> Self {
        Self {
            used: AtomicUsize::new(0),
            max,
        }
    }

    /// Takes one request from the budget. `false` once it is spent.
    pub fn take(&self) -> bool {
        self.used
            .try_update(Ordering::SeqCst, Ordering::SeqCst, |used| {
                (used < self.max).then_some(used + 1)
            })
            .is_ok()
    }

    /// Requests taken so far.
    #[cfg(test)]
    pub fn used(&self) -> usize {
        self.used.load(Ordering::SeqCst)
    }
}

/// What every request of one crawl shares.
#[derive(Clone)]
pub struct Shared {
    pub client: Requester,
    pub limiter: Arc<RateLimiter>,
    pub budget: Arc<Budget>,
    /// 429 answers seen during the page crawl.
    pub slow_downs: Arc<AtomicUsize>,
    stop: Arc<AtomicBool>,
    permits: Arc<Semaphore>,
}

impl Shared {
    pub fn new(
        client: Requester,
        limiter: RateLimiter,
        max_requests: usize,
        concurrency: usize,
    ) -> Self {
        Self {
            client,
            limiter: Arc::new(limiter),
            budget: Arc::new(Budget::new(max_requests)),
            slow_downs: Arc::new(AtomicUsize::new(0)),
            stop: Arc::new(AtomicBool::new(false)),
            permits: Arc::new(Semaphore::new(clamp(concurrency))),
        }
    }

    /// Whether the site asked the crawl to stop.
    pub fn stopped(&self) -> bool {
        self.stop.load(Ordering::SeqCst)
    }

    /// Stops all work that hasn't sent its request yet.
    pub fn stop(&self) {
        self.stop.store(true, Ordering::SeqCst);
    }

    /// Starts `work` once a slot is free and the rate limiter allows it.
    /// `None` if the crawl was stopped first, so nothing was sent.
    pub fn spawn<T, Fut>(&self, work: Fut) -> JoinHandle<Option<T>>
    where
        T: Send + 'static,
        Fut: Future<Output = T> + Send + 'static,
    {
        let shared = self.clone();
        tokio::spawn(async move {
            let _permit = shared.permits.clone().acquire_owned().await.ok()?;
            if shared.stopped() {
                return None;
            }
            shared.limiter.acquire().await;
            if shared.stopped() {
                return None;
            }
            Some(work.await)
        })
    }

    /// Runs `work` on every item, at most `concurrency` at a time. Results
    /// come back in the order of `items`, whatever order they finish in;
    /// `None` for work that was skipped because the crawl had stopped.
    ///
    /// All the work is started before this returns, and the future holds
    /// nothing borrowed, so it is `Send` wherever it is awaited.
    pub fn run_ordered<I, T, F, Fut>(
        &self,
        items: Vec<I>,
        work: F,
    ) -> impl Future<Output = Vec<Option<T>>> + Send + 'static
    where
        T: Send + 'static,
        F: Fn(Shared, I) -> Fut,
        Fut: Future<Output = T> + Send + 'static,
    {
        let handles: Vec<_> = items
            .into_iter()
            .map(|item| self.spawn(work(self.clone(), item)))
            .collect();
        async move {
            let mut out = Vec::with_capacity(handles.len());
            for handle in handles {
                out.push(join(handle).await.flatten());
            }
            out
        }
    }
}

/// Waits for a task. A panic in it is raised here; a task that was
/// cancelled gives `None`.
pub async fn join<T>(handle: JoinHandle<T>) -> Option<T> {
    match handle.await {
        Ok(value) => Some(value),
        Err(error) if error.is_panic() => std::panic::resume_unwind(error.into_panic()),
        Err(_) => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::Duration;

    fn requester() -> Requester {
        let auth = caliper_core::Authorization::now("Owner", None).unwrap();
        let target = caliper_core::ScanTarget::new("https://example.com".parse().unwrap(), auth);
        Requester::new(reqwest::Client::new(), &target.unwrap(), None)
    }

    #[test]
    fn the_budget_is_never_overspent() {
        let budget = Budget::new(2);
        assert!(budget.take() && budget.take());
        assert!(!budget.take());
        assert_eq!(budget.used(), 2);
    }

    #[test]
    fn concurrency_stays_between_one_and_sixteen() {
        assert_eq!(clamp(0), 1);
        assert_eq!(clamp(6), 6);
        assert_eq!(clamp(500), 16);
    }

    #[tokio::test]
    async fn work_runs_bounded_and_comes_back_in_order() {
        let shared = Shared::new(requester(), RateLimiter::new(1000.0), 100, 3);
        let running = Arc::new(AtomicUsize::new(0));
        let most = Arc::new(AtomicUsize::new(0));
        let items: Vec<u64> = (0..12).collect();
        let results = shared
            .run_ordered(items, |_, item| {
                let (running, most) = (running.clone(), most.clone());
                async move {
                    let now = running.fetch_add(1, Ordering::SeqCst) + 1;
                    most.fetch_max(now, Ordering::SeqCst);
                    // Later items finish first.
                    tokio::time::sleep(Duration::from_millis(40 - item * 3)).await;
                    running.fetch_sub(1, Ordering::SeqCst);
                    item
                }
            })
            .await;
        let order: Vec<u64> = results.into_iter().map(Option::unwrap).collect();
        assert_eq!(order, (0..12).collect::<Vec<_>>());
        assert!(most.load(Ordering::SeqCst) <= 3, "at most 3 at once");
    }

    #[tokio::test]
    async fn nothing_starts_once_stopped() {
        let shared = Shared::new(requester(), RateLimiter::new(1000.0), 100, 1);
        shared.stop();
        let results = shared
            .run_ordered(vec![1, 2], |_, n| async move { n })
            .await;
        assert_eq!(results, [None, None]);
    }
}
