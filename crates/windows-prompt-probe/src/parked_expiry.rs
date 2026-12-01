// SPDX-License-Identifier: GPL-2.0-or-later
//! Bounded timing state for prompts parked on the taskbar; no native operations.
#![forbid(unsafe_code)]

use crate::supervision::MAX_PARKED_PROMPTS;
use std::time::{Duration, Instant};

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) struct ParkedWindow {
    pub hwnd: u64,
    pub pid: u32,
    pub created: u64,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) struct DueProcess {
    pub pid: u32,
    pub created: u64,
    pub windows: u8,
}

#[derive(Clone, Copy, Debug)]
struct SeenWindow {
    window: ParkedWindow,
    first_seen: Instant,
}

#[derive(Debug, Default)]
pub(crate) struct ParkedExpiry {
    windows: Vec<SeenWindow>,
    attempted: Vec<(u32, u64)>,
}

impl ParkedExpiry {
    pub(crate) fn new() -> Self {
        Self::default()
    }

    /// Applies one successful census. New windows start at `now`, and windows
    /// absent from this census are forgotten. Attempts are retained only while
    /// that process still owns at least one observed window.
    pub(crate) fn observe(&mut self, now: Instant, windows: &[ParkedWindow]) {
        let mut observed = Vec::with_capacity(usize::from(MAX_PARKED_PROMPTS));
        for &window in windows {
            if observed.len() == usize::from(MAX_PARKED_PROMPTS) {
                break;
            }
            if observed
                .iter()
                .any(|seen: &SeenWindow| seen.window == window)
            {
                continue;
            }
            let first_seen = self
                .windows
                .iter()
                .find(|seen| seen.window == window)
                .map_or(now, |seen| seen.first_seen);
            observed.push(SeenWindow { window, first_seen });
        }
        self.windows = observed;
        self.attempted.retain(|&(pid, created)| {
            self.windows
                .iter()
                .any(|seen| seen.window.pid == pid && seen.window.created == created)
        });
    }

    /// Returns unattempted processes whose every current window has reached the
    /// deadline. Each process appears once with its bounded current window count.
    pub(crate) fn due(&self, now: Instant, deadline: Duration) -> Vec<DueProcess> {
        let mut due = Vec::new();
        for seen in &self.windows {
            let process = (seen.window.pid, seen.window.created);
            if self.attempted.contains(&process)
                || due.iter().any(|candidate: &DueProcess| {
                    candidate.pid == process.0 && candidate.created == process.1
                })
            {
                continue;
            }
            let mut windows = 0u8;
            let all_due = self
                .windows
                .iter()
                .filter(|candidate| {
                    candidate.window.pid == process.0 && candidate.window.created == process.1
                })
                .all(|candidate| {
                    windows += 1;
                    now.saturating_duration_since(candidate.first_seen) >= deadline
                });
            if all_due {
                due.push(DueProcess {
                    pid: process.0,
                    created: process.1,
                    windows,
                });
            }
        }
        due
    }

    pub(crate) fn mark_attempted(&mut self, pid: u32, created: u64) {
        let process = (pid, created);
        if !self.attempted.contains(&process)
            && self.attempted.len() < usize::from(MAX_PARKED_PROMPTS)
        {
            self.attempted.push(process);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const DEADLINE: Duration = Duration::from_secs(120);

    fn window(hwnd: u64, pid: u32, created: u64) -> ParkedWindow {
        ParkedWindow { hwnd, pid, created }
    }

    #[test]
    fn process_becomes_due_at_the_deadline_not_before_it() {
        let start = Instant::now();
        let parked = window(1, 2, 3);
        let mut expiry = ParkedExpiry::new();
        expiry.observe(start, &[parked]);

        assert!(
            expiry
                .due(start + DEADLINE - Duration::from_nanos(1), DEADLINE)
                .is_empty()
        );
        assert_eq!(
            expiry.due(start + DEADLINE, DEADLINE),
            [DueProcess {
                pid: 2,
                created: 3,
                windows: 1,
            }]
        );
    }

    #[test]
    fn a_new_window_gets_its_own_first_seen_time() {
        let start = Instant::now();
        let old = window(1, 2, 3);
        let new = window(4, 2, 3);
        let mut expiry = ParkedExpiry::new();
        expiry.observe(start, &[old]);
        expiry.observe(start + Duration::from_secs(60), &[old, new]);

        assert!(expiry.due(start + DEADLINE, DEADLINE).is_empty());
        assert_eq!(
            expiry.due(start + DEADLINE + Duration::from_secs(60), DEADLINE),
            [DueProcess {
                pid: 2,
                created: 3,
                windows: 2,
            }]
        );
    }

    #[test]
    fn a_disappeared_window_and_its_process_attempt_are_forgotten() {
        let start = Instant::now();
        let parked = window(1, 2, 3);
        let mut expiry = ParkedExpiry::new();
        expiry.observe(start, &[parked]);
        expiry.mark_attempted(2, 3);
        expiry.observe(start + DEADLINE, &[]);
        expiry.observe(start + DEADLINE, &[parked]);

        assert!(
            expiry
                .due(start + DEADLINE * 2 - Duration::from_nanos(1), DEADLINE)
                .is_empty()
        );
        assert_eq!(
            expiry.due(start + DEADLINE * 2, DEADLINE),
            [DueProcess {
                pid: 2,
                created: 3,
                windows: 1,
            }]
        );
    }

    #[test]
    fn every_window_of_one_process_must_reach_the_deadline() {
        let start = Instant::now();
        let first = window(1, 2, 3);
        let second = window(4, 2, 3);
        let mut expiry = ParkedExpiry::new();
        expiry.observe(start, &[first]);
        expiry.observe(start + Duration::from_secs(1), &[first, second]);

        assert!(expiry.due(start + DEADLINE, DEADLINE).is_empty());
        assert_eq!(
            expiry.due(start + DEADLINE + Duration::from_secs(1), DEADLINE),
            [DueProcess {
                pid: 2,
                created: 3,
                windows: 2,
            }]
        );
    }

    #[test]
    fn an_attempted_process_is_not_due_again_while_any_window_remains() {
        let start = Instant::now();
        let parked = window(1, 2, 3);
        let replacement = window(4, 2, 3);
        let mut expiry = ParkedExpiry::new();
        expiry.observe(start, &[parked]);
        expiry.mark_attempted(2, 3);
        expiry.observe(start + DEADLINE, &[replacement]);

        assert!(expiry.due(start + DEADLINE * 3, DEADLINE).is_empty());
    }

    #[test]
    fn a_reused_hwnd_with_changed_process_identity_is_new() {
        let start = Instant::now();
        let original = window(1, 2, 3);
        let changed_pid = window(1, 4, 3);
        let changed_creation = window(1, 4, 5);
        let mut expiry = ParkedExpiry::new();
        expiry.observe(start, &[original]);
        expiry.observe(start + DEADLINE, &[changed_pid]);
        assert!(expiry.due(start + DEADLINE, DEADLINE).is_empty());
        expiry.observe(start + DEADLINE * 2, &[changed_creation]);
        assert!(expiry.due(start + DEADLINE * 2, DEADLINE).is_empty());
        assert_eq!(
            expiry.due(start + DEADLINE * 3, DEADLINE),
            [DueProcess {
                pid: 4,
                created: 5,
                windows: 1,
            }]
        );
    }

    #[test]
    fn observations_are_deduplicated_and_bounded() {
        let start = Instant::now();
        let mut windows = vec![window(1, 2, 3), window(1, 2, 3)];
        windows.extend((2..=20).map(|hwnd| window(hwnd, hwnd as u32, hwnd)));
        let mut expiry = ParkedExpiry::new();
        expiry.observe(start, &windows);

        let due = expiry.due(start + DEADLINE, DEADLINE);
        assert_eq!(
            due.iter().map(|process| process.windows).sum::<u8>(),
            MAX_PARKED_PROMPTS
        );
        assert_eq!(due.len(), usize::from(MAX_PARKED_PROMPTS));
    }
}
