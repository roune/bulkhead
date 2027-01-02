//! Autonomous-minute accounting (RFC-006 §6, `OQ-11`).

pub mod activity;
pub mod clock;

pub use activity::{
    ActivitySpan, DEFAULT_IDLE_TURN_TIMEOUT, RequestActivity, TurnActivity, TurnActivityConfig,
    TurnActivityError, TurnActivitySnapshot, TurnActivityState, TurnMode,
};
pub use clock::{Clock, MockClock, SystemClock};
