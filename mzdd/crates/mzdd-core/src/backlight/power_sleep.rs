// SPDX-License-Identifier: GPL-3.0-or-later
//! Perceptual gamma-2.0 backlight math and power-sleep LVDS fade-out state machine.

use super::curves::{LVDS_BRIGHTNESS_MAX, MIN_HW_DUTY};

/// Graceful perceptual gamma-2.0 LVDS fade-out duration (`180 ms`) on car stop (`AccOff` / `User`)
/// and dark post-drive `PowerHold` transitions.
///
/// Runs across ~18 LVDS UART1 100 Hz slots (~9 full 50 Hz display cycles), followed by
/// [`POWER_SLEEP_SETTLE_MS`] (`30 ms`, total `210 ms`) so `SleepMode(6)` completes cleanly inside
/// the `250 ms` `GUEST_QUIESCE_BUDGET_MS` ceiling.
pub const POWER_SLEEP_FADE_MS: u64 = 180;

/// Hardware LVDS Display MCU `SleepMode(6)` settle window (`30 ms`) after PWM reaches `0`.
///
/// Covers worst-case `10 ms` `mzd-lvds` poll-slot latency plus `16 ms` `send_sleep_mode()` UART1
/// execution (`PWM=0` + `8 ms` + mode 6 + `8 ms`) before VIP `PowerdownReady` / `PowerHold(0)`.
pub const POWER_SLEEP_SETTLE_MS: u64 = 30;

/// Fixed-point luminance scale (`2^12 = 4096`, `K^2 = 2^24`) for overflow-free integer gamma-2.0.
const GAMMA_SCALE_SQ: u64 = 1 << 24;

/// Exact integer floor square root (`floor(sqrt(n))`), portable across all Rust MSRVs.
const fn isqrt_u64(n: u64) -> u64 {
    if n < 2 {
        return n;
    }
    let mut x = 1u64 << ((64 - n.leading_zeros()).div_ceil(2));
    loop {
        let next = (x + n / x) / 2;
        if next >= x {
            return x;
        }
        x = next;
    }
}

/// Pure-integer perceptual gamma-2.0 (`L = sqrt(v)`, linear lerp in `L`, `v = L^2`) interpolation.
///
/// Matches Mazda's non-linear 7" LVDS PWM luminance response (`10..=9800`) in BOTH directions:
/// - Fade-in climbs gently off `MIN_HW_DUTY` with zero bright bottom-end pop.
/// - Fade-out descends uniformly in perceived brightness to black with zero mid-fade cliff.
/// - Symmetrical and mathematically guaranteed monotonic across mid-ramp reversals.
pub(super) fn perceptual_gamma_u32(
    start: u32,
    target: u32,
    elapsed_ms: u64,
    duration_ms: u64,
) -> u32 {
    if duration_ms == 0 || elapsed_ms >= duration_ms {
        return target;
    }
    if elapsed_ms == 0 || start == target {
        return start;
    }
    let l0 = isqrt_u64(u64::from(start).saturating_mul(GAMMA_SCALE_SQ));
    let l1 = isqrt_u64(u64::from(target).saturating_mul(GAMMA_SCALE_SQ));
    let e = u128::from(elapsed_ms);
    let d = u128::from(duration_ms);
    let l = if l1 >= l0 {
        l0 + ((u128::from(l1 - l0) * e + d / 2) / d) as u64
    } else {
        l0 - ((u128::from(l0 - l1) * e + d / 2) / d) as u64
    };
    let sq = u128::from(l) * u128::from(l);
    let val = ((sq + u128::from(GAMMA_SCALE_SQ / 2)) / u128::from(GAMMA_SCALE_SQ)) as u32;
    let lo = start.min(target);
    let hi = start.max(target);
    val.clamp(lo, hi)
}

/// Pure-integer linear interpolation for already-perceptual metrics (e.g. `0..=100` brightness pct).
pub(super) fn lerp_u32(start: u32, target: u32, elapsed_ms: u64, duration_ms: u64) -> u32 {
    if duration_ms == 0 || elapsed_ms >= duration_ms {
        return target;
    }
    if elapsed_ms == 0 || start == target {
        return start;
    }
    let e = u128::from(elapsed_ms);
    let d = u128::from(duration_ms);
    if target >= start {
        start + ((u128::from(target - start) * e + d / 2) / d) as u32
    } else {
        start - ((u128::from(start - target) * e + d / 2) / d) as u32
    }
}

/// Exhaustive power-sleep LVDS fade-out state machine owned by `BacklightController`.
///
/// Decouples graceful ACC-OFF / dark `PowerHold` hardware PWM fade-out from user `ScreenBlankMode`
/// so `HalEvent::Display` emits zero IPC chatter during shutdown, guest `CmdSetBacklightScale(100%)`
/// shutdown resets never flash brightness back up, and `SleepMode(6)` asserts strictly after PWM
/// reaches `0`.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub(super) enum PowerSleepState {
    /// Normal awake display power regime (hardware PWM governed by user settings / `ScreenRamp`).
    #[default]
    Awake,
    /// Graceful `180 ms` perceptual gamma-2.0 fade-out toward `0` before asserting `SleepMode(6)`.
    FadingOut { start_ms: u64, start_pwm: u16 },
    /// Hardware PWM is `0` and `SleepMode(6)` is armed; waiting `30 ms` for UART1 sleep completion.
    SettlingSleep { until_ms: u64 },
    /// Display power is fully asleep (`PWM=0`, `SleepMode(6)` settled).
    Asleep,
}

impl PowerSleepState {
    #[inline]
    pub(super) const fn is_awake(self) -> bool {
        matches!(self, Self::Awake)
    }

    #[inline]
    pub(super) const fn is_fading_out(self) -> bool {
        matches!(self, Self::FadingOut { .. })
    }

    #[inline]
    pub(super) const fn is_settling(self) -> bool {
        matches!(self, Self::SettlingSleep { .. })
    }

    #[inline]
    pub(super) const fn is_busy(self) -> bool {
        matches!(self, Self::FadingOut { .. } | Self::SettlingSleep { .. })
    }

    /// Arm or continue a graceful power-sleep fade-out from `current_pwm`, returning `true` while
    /// active fade or `SleepMode(6)` settle work remains pending.
    ///
    /// Already-dark panels (`current_pwm == 0`) transition directly to `Asleep` with `0 ms` delay
    /// (unless already inside `SettlingSleep`, which continues settling cleanly).
    pub(super) fn begin_fade(&mut self, current_pwm: u16, now_ms: u64) -> bool {
        match *self {
            Self::FadingOut { .. } | Self::SettlingSleep { .. } => true,
            Self::Asleep => false,
            Self::Awake => {
                if current_pwm == 0 {
                    *self = Self::Asleep;
                    false
                } else {
                    *self = Self::FadingOut {
                        start_ms: now_ms,
                        start_pwm: current_pwm.min(LVDS_BRIGHTNESS_MAX),
                    };
                    true
                }
            }
        }
    }

    /// Advance active `FadingOut` / `SettlingSleep` state; returns `Some(new_pwm)` when PWM updates.
    pub(super) fn advance(&mut self, now_ms: u64) -> Option<u16> {
        match *self {
            Self::Awake | Self::Asleep => None,
            Self::FadingOut {
                start_ms,
                start_pwm,
            } => {
                let elapsed = now_ms.saturating_sub(start_ms);
                if elapsed >= POWER_SLEEP_FADE_MS {
                    *self = Self::SettlingSleep {
                        until_ms: now_ms.saturating_add(POWER_SLEEP_SETTLE_MS),
                    };
                    Some(0)
                } else {
                    let floor_pwm = MIN_HW_DUTY.min(start_pwm);
                    let pwm = perceptual_gamma_u32(
                        u32::from(start_pwm),
                        u32::from(floor_pwm),
                        elapsed,
                        POWER_SLEEP_FADE_MS,
                    )
                    .min(u32::from(LVDS_BRIGHTNESS_MAX)) as u16;
                    Some(pwm)
                }
            }
            Self::SettlingSleep { until_ms } => {
                if now_ms >= until_ms {
                    *self = Self::Asleep;
                }
                None
            }
        }
    }
}
