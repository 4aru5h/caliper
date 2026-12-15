//! Cooperative async rate limiter to avoid hammering authorized targets.

use std::time::Duration;
use tokio::sync::Mutex;
use tokio::time::{Instant, sleep_until};

/// Enforces a minimum interval between outgoing HTTP requests across tasks.
pub struct RateLimiter {
    interval: Duration,
    next_allowed: Mutex<Instant>,
}

impl RateLimiter {
    /// Creates a rate limiter targeting at most `requests_per_second` requests.
    /// Zero or negative values default to 5 req/s to remain polite.
    pub fn new(requests_per_second: f64) -> Self {
        let rps = if requests_per_second > 0.0 && requests_per_second.is_finite() {
            requests_per_second
        } else {
            5.0
        };
        let interval = Duration::from_secs_f64(1.0 / rps);
        Self {
            interval,
            next_allowed: Mutex::new(Instant::now()),
        }
    }

    /// Waits until the next request slot is available.
    pub async fn acquire(&self) {
        let target = {
            let mut next = self.next_allowed.lock().await;
            let now = Instant::now();
            let scheduled = if *next > now { *next } else { now };
            *next = scheduled + self.interval;
            scheduled
        };
        if target > Instant::now() {
            sleep_until(target).await;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn enforces_minimum_spacing() {
        let limiter = RateLimiter::new(50.0); // 20ms interval
        let start = Instant::now();
        limiter.acquire().await;
        limiter.acquire().await;
        limiter.acquire().await;
        assert!(start.elapsed() >= Duration::from_millis(35));
    }
}
