// SPDX-License-Identifier: GPL-3.0-or-later
//! Pure Mazda Display MCU sync-pulse edge detector, recovery period tracker, and unanchored
//! exponential resync backoff state machine (keeps unanchored touch polling at 100 Hz with zero
//! `SCHED_FIFO` RT wakeup storms when a display stops emitting reverse-channel sync pulses).

use std::time::{Duration, Instant};

pub(in crate::lvds_uart) const DEFAULT_DISPLAY_PERIOD_US: u64 = 20_025;
pub(in crate::lvds_uart) const PULSE1_MIN_HIGH_US: u64 = 2_000;
const MIN_PULSE_LOW_US: u128 = 150;

/// Free-run 100 Hz idle touch-poll period when unanchored (`20,025 / 2 = 10,012 us`).
pub(in crate::lvds_uart) const UNANCHORED_IDLE_PERIOD_US: u64 = 10_012;
/// Faster 120 Hz touch-poll period during active finger contact while unanchored.
pub(in crate::lvds_uart) const UNANCHORED_ACTIVE_PERIOD_US: u64 = 8_333;
/// Escalating periodic sync-probe intervals (`1 s -> 2 s -> 5 s` cap) when unanchored.
pub(in crate::lvds_uart) const UNANCHORED_BACKOFF_SCHEDULE_MS: [u64; 3] = [1_000, 2_000, 5_000];

// Measure across roughly one resync interval (26 cycles). A short sample is dominated by GPIO
// sampling jitter. After a long touch the number of cycles is ambiguous, so preserve the current
// validated period rather than resetting a converged non-default display back to default.
pub(in crate::lvds_uart) fn recovery_period_us(elapsed_us: u64, period_us: u64) -> u64 {
    if period_us == 0 {
        return DEFAULT_DISPLAY_PERIOD_US;
    }
    let cycles = elapsed_us.saturating_add(period_us / 2) / period_us;
    if !(20..=40).contains(&cycles) {
        return period_us;
    }
    let measured_us = elapsed_us.saturating_add(cycles / 2) / cycles;
    if (19_800..=20_250).contains(&measured_us) {
        measured_us
    } else {
        period_us
    }
}

/// Pure edge-detection state machine for Mazda display sync pulses (`~262 us` LOW doublet spaced
/// `~1.4 ms` apart). Always requires a real HIGH->LOW falling edge, and promotes the quiet lead-in
/// to `PULSE1_MIN_HIGH_US` (`2 ms`) whenever entered mid-pulse or after discarding a jitter-clipped
/// `< 150 us` LOW so pulse 2 of a doublet can never alias pulse 1.
pub(in crate::lvds_uart) struct PulseEdgeDetector {
    required_high_us: u64,
    high_start: Option<Instant>,
    armed: bool,
    low_start: Option<Instant>,
}

impl PulseEdgeDetector {
    pub(in crate::lvds_uart) fn new(min_high_us: u64) -> Self {
        Self {
            required_high_us: min_high_us,
            high_start: None,
            armed: false,
            low_start: None,
        }
    }

    pub(in crate::lvds_uart) fn step(&mut self, high: bool, now: Instant) -> Option<Instant> {
        if high {
            if let Some(ls) = self.low_start.take() {
                if now.saturating_duration_since(ls).as_micros() >= MIN_PULSE_LOW_US {
                    return Some(ls);
                }
                // Rejecting a short/clipped LOW must re-require the quiet lead-in even during a
                // normal resync (min_high_us == 0) so pulse 2 of a doublet cannot alias pulse 1.
                self.armed = false;
                self.required_high_us = self.required_high_us.max(PULSE1_MIN_HIGH_US);
            }
            let hs = *self.high_start.get_or_insert(now);
            if !self.armed
                && now.saturating_duration_since(hs).as_micros() as u64 >= self.required_high_us
            {
                self.armed = true;
            }
        } else {
            self.high_start = None;
            if self.armed {
                self.low_start.get_or_insert(now);
            } else {
                // Entered mid-pulse (pin already LOW before arming): require quiet lead-in
                // so pulse 2 (~1.4 ms later) cannot alias pulse 1 on a late normal resync.
                self.required_high_us = self.required_high_us.max(PULSE1_MIN_HIGH_US);
            }
        }
        None
    }
}

/// Escalating periodic sync-probe backoff for unanchored LVDS operation.
///
/// When the Display MCU stops emitting reverse-channel sync pulses (e.g. after Stealth Pre-Wake
/// and starter crank) while still answering touch polls cleanly (`bus_busy == 0 && timeouts == 0`),
/// running a `24 ms` `30 us`-sleep `detect_display_pulse()` on every idle poll collapses touch
/// cadence to `27.6 Hz` and generates ~22,000 `SCHED_FIFO` RT wakeups/s.
///
/// Instead, unanchored polls free-run at clean `100 Hz` (`10_012 us` idle / `8_333 us` active
/// touch) and probe for display sync pulses periodically (`1 s -> 2 s -> 5 s` cap). Any
/// `bus_busy` or `timeouts` increment after clean replies (indicating returning display pulses)
/// or an explicit `send_cold_wake()` resets backoff immediately for an instant re-probe, while
/// a persistently silent/sleeping display stays bounded on the backoff schedule.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(in crate::lvds_uart) struct UnanchoredSyncBackoff {
    probe_due_at: Option<Instant>,
    backoff_step: usize,
    had_clean_reply: bool,
}

impl UnanchoredSyncBackoff {
    pub(in crate::lvds_uart) const fn new() -> Self {
        Self {
            probe_due_at: None,
            backoff_step: 0,
            had_clean_reply: false,
        }
    }

    /// Returns `true` when the next idle unanchored slot should execute a `24 ms` sync probe.
    #[inline]
    pub(in crate::lvds_uart) fn should_probe(&self, now: Instant) -> bool {
        self.probe_due_at.map_or(true, |due| now >= due)
    }

    /// Record a failed full-period sync probe: advance `1 s -> 2 s -> 5 s` (capped) and clear
    /// `had_clean_reply` so a dead/sleeping display cannot immediately cancel its own backoff.
    pub(in crate::lvds_uart) fn on_probe_failed(&mut self, now: Instant) {
        let idx = self
            .backoff_step
            .min(UNANCHORED_BACKOFF_SCHEDULE_MS.len() - 1);
        let delay_ms = UNANCHORED_BACKOFF_SCHEDULE_MS[idx];
        self.probe_due_at = Some(now + Duration::from_millis(delay_ms));
        self.backoff_step = (self.backoff_step + 1).min(UNANCHORED_BACKOFF_SCHEDULE_MS.len() - 1);
        self.had_clean_reply = false;
    }

    /// Record a clean unanchored touch reply (`valid` incremented, zero `bus_busy`/`timeouts`).
    #[inline]
    pub(in crate::lvds_uart) fn on_clean_reply(&mut self) {
        self.had_clean_reply = true;
    }

    /// Record a `bus_busy` or `timeouts` increment while unanchored. If we had clean replies
    /// since the last failed probe (e.g. display sync pulses resumed and collided with free-run
    /// polling), cancel backoff immediately so the next idle poll re-locks phase right away.
    #[inline]
    pub(in crate::lvds_uart) fn on_link_disturbance(&mut self) {
        if self.had_clean_reply {
            self.reset_immediate();
        }
    }

    /// Unconditionally arm an immediate re-probe and reset backoff to `1 s` (used on
    /// `send_cold_wake()` and on clean phase re-lock).
    #[inline]
    pub(in crate::lvds_uart) fn reset_immediate(&mut self) {
        self.probe_due_at = None;
        self.backoff_step = 0;
        self.had_clean_reply = false;
    }

    /// Clear backoff state once `detect_display_pulse()` locks onto a real display sync edge.
    #[inline]
    pub(in crate::lvds_uart) fn on_anchored(&mut self) {
        self.reset_immediate();
    }

    #[cfg(test)]
    pub(in crate::lvds_uart) fn next_delay_ms(&self) -> u64 {
        UNANCHORED_BACKOFF_SCHEDULE_MS[self
            .backoff_step
            .min(UNANCHORED_BACKOFF_SCHEDULE_MS.len() - 1)]
    }
}
