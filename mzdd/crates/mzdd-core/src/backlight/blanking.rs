// SPDX-License-Identifier: GPL-3.0-or-later
//! Owning screen-blanking, auto-screen-off timeout, and approach-gated nav-wake state.

use super::curves::NAV_WAKE_APPROACH_DIST_M;
use crate::prefs::HwPrefs;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct AutoScreenOffConfig {
    timeout_s: u16,
    wake_for_nav: bool,
}

/// Typed screen-blanking mode separating awake, manual screen-off, and auto-timeout screen-off
/// so `wake_for_nav` never wakes a manually blanked screen.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
enum ScreenBlankMode {
    #[default]
    Awake,
    ManualOff,
    AutoOff,
}

impl ScreenBlankMode {
    #[inline]
    const fn is_off(self) -> bool {
        !matches!(self, Self::Awake)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum SpecialNavEvent {
    Rerouting,
    Arrived,
}

/// Approach-gated nav-wake classifier with edge detection for arrival/reroute notifications.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
struct NavWakeTracker {
    last_special: Option<SpecialNavEvent>,
}

impl NavWakeTracker {
    fn clear(&mut self) {
        self.last_special = None;
    }

    fn edge_special(&mut self, ev: SpecialNavEvent) -> bool {
        let is_fresh = self.last_special != Some(ev);
        self.last_special = Some(ev);
        is_fresh
    }

    /// Return `true` when `maneuver` / `distance_m` represents an approaching turn
    /// (`1..=NAV_WAKE_APPROACH_DIST_M`) or a fresh rerouting/arrival edge (`0 m` arrival).
    fn evaluate(&mut self, maneuver: &str, distance_m: u32) -> bool {
        let trimmed = maneuver.trim();
        if trimmed.is_empty()
            || trimmed.eq_ignore_ascii_case("noturn")
            || trimmed.eq_ignore_ascii_case("none")
        {
            self.last_special = None;
            return false;
        }
        if trimmed.eq_ignore_ascii_case("rerouting")
            || trimmed.eq_ignore_ascii_case("offroute")
            || trimmed.eq_ignore_ascii_case("off_route")
        {
            return self.edge_special(SpecialNavEvent::Rerouting);
        }
        if trimmed.eq_ignore_ascii_case("arrived") {
            return self.edge_special(SpecialNavEvent::Arrived);
        }
        if trimmed.eq_ignore_ascii_case("arrive")
            || trimmed.eq_ignore_ascii_case("arriveleft")
            || trimmed.eq_ignore_ascii_case("arriveright")
            || trimmed.eq_ignore_ascii_case("arrive_left")
            || trimmed.eq_ignore_ascii_case("arrive_right")
        {
            if distance_m == 0 {
                return self.edge_special(SpecialNavEvent::Arrived);
            }
            self.last_special = None;
            return distance_m <= NAV_WAKE_APPROACH_DIST_M;
        }
        self.last_special = None;
        distance_m > 0 && distance_m <= NAV_WAKE_APPROACH_DIST_M
    }
}

/// Owns manual/auto screen-off mode, inactivity tracking, nav-wake classification, and wake reason.
#[derive(Debug, Clone)]
pub(super) struct ScreenBlanking {
    auto_off: AutoScreenOffConfig,
    mode: ScreenBlankMode,
    nav_wake: NavWakeTracker,
    last_activity_ms: u64,
    last_wake: Option<&'static str>,
}

impl Default for ScreenBlanking {
    fn default() -> Self {
        Self {
            auto_off: AutoScreenOffConfig {
                timeout_s: 0,
                wake_for_nav: true,
            },
            mode: ScreenBlankMode::Awake,
            nav_wake: NavWakeTracker::default(),
            last_activity_ms: 0,
            last_wake: None,
        }
    }
}

impl ScreenBlanking {
    #[inline]
    pub(super) fn is_off(&self) -> bool {
        self.mode.is_off()
    }

    #[inline]
    pub(super) fn auto_off_timeout_s(&self) -> u16 {
        self.auto_off.timeout_s
    }

    #[inline]
    pub(super) fn wake_for_nav(&self) -> bool {
        self.auto_off.wake_for_nav
    }

    #[inline]
    pub(super) fn last_wake(&self) -> Option<&'static str> {
        self.last_wake
    }

    pub(super) fn apply_prefs(&mut self, prefs: &HwPrefs) {
        self.auto_off.timeout_s = prefs.screen_off_timeout_s;
        self.auto_off.wake_for_nav = prefs.wake_for_nav;
    }

    pub(super) fn note_activity(&mut self, now_ms: u64) {
        self.last_activity_ms = now_ms;
    }

    pub(super) fn record_wake(&mut self, reason: &'static str, now_ms: u64) {
        self.mode = ScreenBlankMode::Awake;
        self.last_activity_ms = now_ms;
        self.last_wake = Some(reason);
    }

    pub(super) fn record_reverse_wake(&mut self) {
        self.last_wake = Some("reverse");
    }

    pub(super) fn set_manual_mode_for_reverse(&mut self, off: bool) {
        self.mode = if off {
            ScreenBlankMode::ManualOff
        } else {
            ScreenBlankMode::Awake
        };
    }

    /// Enter manual screen-off, returning `true` if transitioning freshly from `Awake`.
    pub(super) fn enter_manual_off(&mut self) -> bool {
        let was_off = self.mode.is_off();
        self.mode = ScreenBlankMode::ManualOff;
        !was_off
    }

    pub(super) fn set_auto_screen_off(
        &mut self,
        timeout_s: u16,
        wake_for_nav: Option<bool>,
        now_ms: u64,
    ) {
        self.auto_off.timeout_s = timeout_s;
        if let Some(w) = wake_for_nav {
            self.auto_off.wake_for_nav = w;
        }
        self.last_activity_ms = now_ms;
    }

    pub(super) fn clear_nav(&mut self) {
        self.nav_wake.clear();
    }

    /// Evaluate an incoming nav maneuver; returns `true` when `AutoOff` should wake now.
    pub(super) fn evaluate_nav_wake(
        &mut self,
        maneuver: &str,
        distance_m: u32,
        can_wake_display: bool,
        now_ms: u64,
    ) -> bool {
        let approaching = self.nav_wake.evaluate(maneuver, distance_m);
        if !approaching || !self.auto_off.wake_for_nav || !can_wake_display {
            return false;
        }
        match self.mode {
            ScreenBlankMode::AutoOff => true,
            ScreenBlankMode::Awake => {
                self.last_activity_ms = now_ms;
                false
            }
            ScreenBlankMode::ManualOff => false,
        }
    }

    /// Check auto-screen-off inactivity timeout; enters `AutoOff` and returns `true` on expiry.
    pub(super) fn check_auto_off_timeout(&mut self, night_mode: bool, now_ms: u64) -> bool {
        if !self.mode.is_off()
            && night_mode
            && self.auto_off.timeout_s > 0
            && now_ms.saturating_sub(self.last_activity_ms)
                >= u64::from(self.auto_off.timeout_s) * 1_000
        {
            self.mode = ScreenBlankMode::AutoOff;
            return true;
        }
        false
    }
}
