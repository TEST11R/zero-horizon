//! AI work, NOT RELEASE, not independently reviewed by a human specialist.
//! Journal-only state for one observation publisher. Never affects invocation,
//! signing, publication, authorization, freshness or the inspection cadence.

use std::time::{Duration, Instant};

const REPEAT_DENIAL_INTERVAL: Duration = Duration::from_secs(300);

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum FailureClass {
    Denied,
    InspectionFailed,
    SigningFailed,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct Report {
    pub(crate) class: FailureClass,
    /// Suppressed duplicate denials since the previous report.
    pub(crate) suppressed: u64,
}

#[derive(Default)]
enum State {
    #[default]
    Idle,
    Denied {
        reported_at: Instant,
        suppressed: u64,
    },
    OtherFailure,
}

#[derive(Default)]
pub(crate) struct InspectionLog {
    state: State,
}

impl InspectionLog {
    pub(crate) fn failure(&mut self, class: FailureClass, now: Instant) -> Option<Report> {
        if class == FailureClass::Denied {
            if let State::Denied {
                reported_at,
                suppressed,
            } = &mut self.state
            {
                if now.saturating_duration_since(*reported_at) < REPEAT_DENIAL_INTERVAL {
                    *suppressed = suppressed.saturating_add(1);
                    return None;
                }
            }
        }
        let suppressed = match self.state {
            State::Denied { suppressed, .. } => suppressed,
            _ => 0,
        };
        // Only consecutive identical denials are suppressed. Other failures
        // are always visible; a transition starts a new denial series.
        self.state = if class == FailureClass::Denied {
            State::Denied {
                reported_at: now,
                suppressed: 0,
            }
        } else {
            State::OtherFailure
        };
        Some(Report { class, suppressed })
    }

    /// A valid signed sample ends the inspection failure series, independently
    /// of whether posting that sample later succeeds.
    pub(crate) fn signed_success(&mut self) -> Option<u64> {
        match std::mem::take(&mut self.state) {
            State::Idle => None,
            State::Denied { suppressed, .. } => Some(suppressed),
            State::OtherFailure => Some(0),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn first_scope_and_new_publisher_are_visible() {
        let now = Instant::now();
        let mut a = InspectionLog::default();
        let mut b = InspectionLog::default();
        let first = Some(Report {
            class: FailureClass::Denied,
            suppressed: 0,
        });
        assert_eq!(a.failure(FailureClass::Denied, now), first);
        assert_eq!(a.failure(FailureClass::Denied, now), None);
        assert_eq!(b.failure(FailureClass::Denied, now), first);
    }

    #[test]
    fn repeated_denials_have_exact_interval_summary() {
        let start = Instant::now();
        let mut log = InspectionLog::default();
        assert!(log.failure(FailureClass::Denied, start).is_some());
        for s in 1..300 {
            assert_eq!(
                log.failure(FailureClass::Denied, start + Duration::from_secs(s)),
                None
            );
        }
        assert_eq!(
            log.failure(FailureClass::Denied, start + Duration::from_secs(300)),
            Some(Report {
                class: FailureClass::Denied,
                suppressed: 299
            })
        );
        assert_eq!(
            log.failure(FailureClass::Denied, start + Duration::from_secs(301)),
            None
        );
    }

    #[test]
    fn changed_and_unrelated_failures_are_never_hidden() {
        let now = Instant::now();
        let mut log = InspectionLog::default();
        assert!(log.failure(FailureClass::Denied, now).is_some());
        assert!(log.failure(FailureClass::Denied, now).is_none());
        assert_eq!(
            log.failure(FailureClass::InspectionFailed, now),
            Some(Report {
                class: FailureClass::InspectionFailed,
                suppressed: 1
            })
        );
        assert!(log.failure(FailureClass::InspectionFailed, now).is_some());
        assert!(log.failure(FailureClass::SigningFailed, now).is_some());
        assert!(log.failure(FailureClass::SigningFailed, now).is_some());
        assert_eq!(
            log.failure(FailureClass::Denied, now),
            Some(Report {
                class: FailureClass::Denied,
                suppressed: 0
            })
        );
    }

    #[test]
    fn signed_recovery_resets_even_within_interval() {
        let now = Instant::now();
        let mut log = InspectionLog::default();
        assert_eq!(log.signed_success(), None);
        assert!(log.failure(FailureClass::Denied, now).is_some());
        assert!(log.failure(FailureClass::Denied, now).is_none());
        assert_eq!(log.signed_success(), Some(1));
        assert_eq!(log.signed_success(), None);
        assert!(log.failure(FailureClass::Denied, now).is_some());
        assert!(log.failure(FailureClass::SigningFailed, now).is_some());
        assert_eq!(log.signed_success(), Some(0));
    }

    #[test]
    fn bounded_counter_never_wraps_or_allocates_per_denial() {
        let now = Instant::now();
        let mut log = InspectionLog {
            state: State::Denied {
                reported_at: now,
                suppressed: u64::MAX,
            },
        };
        for _ in 0..10_000 {
            assert_eq!(log.failure(FailureClass::Denied, now), None);
        }
        assert_eq!(log.signed_success(), Some(u64::MAX));
        assert!(std::mem::size_of::<InspectionLog>() <= 64);
    }
}
