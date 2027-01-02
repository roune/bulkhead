//! Injectable monotonic time source for [`crate::TurnActivity`].

use std::sync::{Arc, Mutex, PoisonError};
use std::time::{Duration, Instant};

/// Monotonic time source reporting elapsed time since an arbitrary fixed origin.
///
/// Implementations should be non-decreasing. [`crate::TurnActivity`] still
/// clamps every reading to the latest one it has seen, so a misbehaving clock
/// stalls accounting instead of producing negative durations or panics.
pub trait Clock: Send + Sync {
    /// Returns the time elapsed since this clock's origin.
    fn now(&self) -> Duration;
}

/// Production [`Clock`] backed by [`std::time::Instant`].
#[derive(Debug, Clone, Copy)]
pub struct SystemClock {
    origin: Instant,
}

impl SystemClock {
    /// Creates a clock whose origin is the current instant.
    #[must_use]
    pub fn new() -> Self {
        Self {
            origin: Instant::now(),
        }
    }
}

impl Default for SystemClock {
    fn default() -> Self {
        Self::new()
    }
}

impl Clock for SystemClock {
    fn now(&self) -> Duration {
        self.origin.elapsed()
    }
}

/// Manually driven [`Clock`] for deterministic tests.
///
/// Clones share the same underlying time.
#[derive(Debug, Clone, Default)]
pub struct MockClock {
    now: Arc<Mutex<Duration>>,
}

impl MockClock {
    /// Creates a clock reading [`Duration::ZERO`].
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Advances the clock, saturating at [`Duration::MAX`].
    pub fn advance(&self, by: Duration) {
        let mut now = self.now.lock().unwrap_or_else(PoisonError::into_inner);
        *now = now.saturating_add(by);
    }

    /// Sets an absolute reading, including one in the past, to simulate skew.
    pub fn set(&self, to: Duration) {
        *self.now.lock().unwrap_or_else(PoisonError::into_inner) = to;
    }
}

impl Clock for MockClock {
    fn now(&self) -> Duration {
        *self.now.lock().unwrap_or_else(PoisonError::into_inner)
    }
}
