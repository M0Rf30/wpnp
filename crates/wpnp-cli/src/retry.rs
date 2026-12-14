//! Reconnecting after a lost session: exponential backoff with jitter.

use std::future::Future;
use std::time::Duration;

use anyhow::Error;
use rand::RngExt;

use crate::settings::Settings;
use crate::util::ts;

/// The shortest delay between two attempts: `--retry-min 0` must not spin.
const MIN_DELAY: Duration = Duration::from_millis(250);

/// Delays that double from `min` to `max`, each spread by up to ±20 %.
#[derive(Debug, Clone)]
pub struct Backoff {
    min: Duration,
    max: Duration,
    next: Duration,
}

impl Backoff {
    pub fn new(s: &Settings) -> Self {
        Self::with_bounds(s.retry_min, s.retry_max)
    }

    pub fn with_bounds(min: Duration, max: Duration) -> Self {
        let min = min.max(MIN_DELAY);
        let max = max.max(min);
        Self {
            min,
            max,
            next: min,
        }
    }

    /// The delay before the next attempt; the one after it is twice as long, up to the maximum.
    pub fn next_delay(&mut self) -> Duration {
        let base = self.next;
        self.next = base.saturating_mul(2).min(self.max);
        let jitter = rand::rng().random_range(0.8..1.2);
        Duration::try_from_secs_f64(base.as_secs_f64() * jitter).unwrap_or(base)
    }

    /// Start over from the minimum, after a successful login.
    pub fn reset(&mut self) {
        self.next = self.min;
    }
}

/// How [`reconnect`] ended.
pub enum Retry<T> {
    Connected(T),
    /// Ctrl-C while waiting or connecting.
    Interrupted,
    /// `give_up` called the failure hopeless.
    GaveUp(Error),
}

/// Call `attempt` until it succeeds, waiting a growing, jittered delay before each try and
/// printing a status line for each. `give_up` sees every failure and may end the attempts.
pub async fn reconnect<T, Fut>(
    s: &Settings,
    ctrl_c: &mut (impl Future<Output = ()> + Unpin),
    mut attempt: impl FnMut() -> Fut,
    mut give_up: impl FnMut(&Error) -> bool,
) -> Retry<T>
where
    Fut: Future<Output = anyhow::Result<T>>,
{
    let mut backoff = Backoff::new(s);
    loop {
        let delay = backoff.next_delay();
        println!("{} reconnecting in {}s", ts(), delay.as_secs().max(1));
        tokio::select! {
            () = &mut *ctrl_c => return Retry::Interrupted,
            () = tokio::time::sleep(delay) => {}
        }
        let result = tokio::select! {
            () = &mut *ctrl_c => return Retry::Interrupted,
            r = attempt() => r,
        };
        match result {
            Ok(v) => return Retry::Connected(v),
            Err(e) => {
                println!("{} reconnect failed: {e:#}", ts());
                if give_up(&e) {
                    return Retry::GaveUp(e);
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn delays_double_cap_and_reset() {
        let mut b = Backoff::with_bounds(Duration::from_secs(5), Duration::from_secs(300));
        let mut bases = Vec::new();
        for _ in 0..9 {
            let d = b.next_delay().as_secs_f64();
            bases.push(d);
        }
        let expect = [5.0, 10.0, 20.0, 40.0, 80.0, 160.0, 300.0, 300.0, 300.0];
        for (got, want) in bases.iter().zip(expect) {
            assert!(
                (want * 0.8..=want * 1.2).contains(got),
                "{got} is not within 20% of {want}"
            );
        }
        b.reset();
        assert!(b.next_delay() <= Duration::from_secs(6));
    }

    #[test]
    fn a_zero_minimum_still_waits_and_huge_values_do_not_overflow() {
        let mut b = Backoff::with_bounds(Duration::ZERO, Duration::ZERO);
        assert!(b.next_delay() >= MIN_DELAY.mul_f64(0.8));
        let big = Duration::MAX / 2;
        let mut b = Backoff::with_bounds(big, Duration::MAX);
        for _ in 0..4 {
            b.next_delay();
        }
    }

    #[test]
    fn a_maximum_below_the_minimum_is_raised() {
        let mut b = Backoff::with_bounds(Duration::from_secs(10), Duration::from_secs(1));
        b.next_delay();
        assert!(b.next_delay() >= Duration::from_secs(8));
    }
}
