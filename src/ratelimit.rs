//! Per-IP token buckets. State lives in memory only: no IP is ever written to disk or logs.

use crate::config::{Limit, RateConfig};
use std::collections::HashMap;
use std::sync::Mutex;
use std::time::Instant;

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Class {
    Crash,
    ShareWrite,
    Comment,
}

struct Bucket {
    tokens: f64,
    last: f64,
}

/// Fail closed beyond this many tracked (class, ip) pairs, so an attacker cannot exhaust memory.
const MAX_BUCKETS: usize = 200_000;

pub struct RateLimiter {
    cfg: RateConfig,
    start: Instant,
    buckets: Mutex<HashMap<(Class, String), Bucket>>,
}

impl RateLimiter {
    pub fn new(cfg: RateConfig) -> Self {
        Self {
            cfg,
            start: Instant::now(),
            buckets: Mutex::new(HashMap::new()),
        }
    }

    fn limit(&self, class: Class) -> Limit {
        match class {
            Class::Crash => self.cfg.crash,
            Class::ShareWrite => self.cfg.share_write,
            Class::Comment => self.cfg.comment,
        }
    }

    /// Take one token for `ip`. `Err(retry_after_secs)` when the bucket is empty.
    pub fn check(&self, class: Class, ip: &str) -> Result<(), u64> {
        self.check_at(class, ip, self.start.elapsed().as_secs_f64())
    }

    /// Same as [`check`](Self::check) with an explicit clock (seconds), for tests.
    pub fn check_at(&self, class: Class, ip: &str, now: f64) -> Result<(), u64> {
        let limit = self.limit(class);
        let capacity = f64::from(limit.burst);
        let rate = f64::from(limit.per_hour) / 3600.0;
        let mut map = self.buckets.lock().unwrap_or_else(|e| e.into_inner());
        if map.len() >= MAX_BUCKETS {
            Self::prune_locked(&mut map, &self.cfg, now);
            if map.len() >= MAX_BUCKETS {
                return Err(60);
            }
        }
        let bucket = map.entry((class, ip.to_string())).or_insert(Bucket {
            tokens: capacity,
            last: now,
        });
        let elapsed = (now - bucket.last).max(0.0);
        bucket.tokens = (bucket.tokens + elapsed * rate).min(capacity);
        bucket.last = now;
        if bucket.tokens >= 1.0 {
            bucket.tokens -= 1.0;
            Ok(())
        } else if rate <= 0.0 {
            Err(3600)
        } else {
            Err((((1.0 - bucket.tokens) / rate).ceil() as u64).max(1))
        }
    }

    /// Drop buckets that have refilled completely (they carry no information any more).
    pub fn prune(&self) -> usize {
        let now = self.start.elapsed().as_secs_f64();
        let mut map = self.buckets.lock().unwrap_or_else(|e| e.into_inner());
        let before = map.len();
        Self::prune_locked(&mut map, &self.cfg, now);
        before - map.len()
    }

    fn prune_locked(map: &mut HashMap<(Class, String), Bucket>, cfg: &RateConfig, now: f64) {
        map.retain(|(class, _), b| {
            let limit = match class {
                Class::Crash => cfg.crash,
                Class::ShareWrite => cfg.share_write,
                Class::Comment => cfg.comment,
            };
            let rate = f64::from(limit.per_hour) / 3600.0;
            let tokens = (b.tokens + (now - b.last).max(0.0) * rate).min(f64::from(limit.burst));
            tokens < f64::from(limit.burst)
        });
    }

    pub fn tracked(&self) -> usize {
        self.buckets.lock().unwrap_or_else(|e| e.into_inner()).len()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn limiter(burst: u32, per_hour: u32) -> RateLimiter {
        let l = Limit { burst, per_hour };
        RateLimiter::new(RateConfig {
            crash: l,
            share_write: l,
            comment: l,
        })
    }

    #[test]
    fn burst_then_block_then_refill() {
        let rl = limiter(3, 3600); // one token per second
        for _ in 0..3 {
            assert!(rl.check_at(Class::Crash, "1.2.3.4", 0.0).is_ok());
        }
        let retry = rl.check_at(Class::Crash, "1.2.3.4", 0.0).unwrap_err();
        assert_eq!(retry, 1);
        assert!(rl.check_at(Class::Crash, "1.2.3.4", 0.5).is_err());
        assert!(rl.check_at(Class::Crash, "1.2.3.4", 1.2).is_ok());
        assert!(rl.check_at(Class::Crash, "1.2.3.4", 1.3).is_err());
    }

    #[test]
    fn buckets_are_per_ip_and_per_class() {
        let rl = limiter(1, 1);
        assert!(rl.check_at(Class::Crash, "a", 0.0).is_ok());
        assert!(rl.check_at(Class::Crash, "a", 0.0).is_err());
        assert!(rl.check_at(Class::Crash, "b", 0.0).is_ok());
        assert!(rl.check_at(Class::Comment, "a", 0.0).is_ok());
    }

    #[test]
    fn full_buckets_are_pruned() {
        let rl = limiter(1, 3600);
        rl.check_at(Class::Crash, "a", 0.0).unwrap();
        assert_eq!(rl.tracked(), 1);
        {
            let mut map = rl.buckets.lock().unwrap();
            RateLimiter::prune_locked(&mut map, &rl.cfg, 0.5);
            assert_eq!(map.len(), 1, "still partially drained");
            RateLimiter::prune_locked(&mut map, &rl.cfg, 5.0);
            assert_eq!(map.len(), 0, "refilled, forgotten");
        }
    }

    #[test]
    fn zero_refill_reports_long_retry() {
        let rl = limiter(1, 0);
        assert!(rl.check_at(Class::Crash, "a", 0.0).is_ok());
        assert_eq!(rl.check_at(Class::Crash, "a", 1.0).unwrap_err(), 3600);
    }
}
