// SPDX-License-Identifier: GPL-3.0-or-later
//! Unit tests for `LvdsSyncState`.

use super::*;

#[test]
fn lvds_sync_state_waits_for_post_drm_wake_gen_and_forces_cold_wake() {
    let mut sync = LvdsSyncState::default();

    // Pre-modeset (wake_gen == 0): stay silent even if target_pwm is non-zero.
    assert_eq!(sync.next_action(0, 0, false), LvdsSyncAction::None);
    assert_eq!(sync.next_action(5_000, 0, false), LvdsSyncAction::None);

    // Post-DRM modeset (CmdGuestReady or DRM_FAILOVER SETCRTC bumps wake_gen 0 -> 1):
    // must trigger ColdWakeAndSetBrightness(5000)!
    assert_eq!(
        sync.next_action(5_000, 1, false),
        LvdsSyncAction::ColdWakeAndSetBrightness(5_000)
    );
    sync.record_brightness_applied(5_000);

    // Steady state sends nothing; subsequent brightness change sends SetBrightness only.
    assert_eq!(sync.next_action(5_000, 1, false), LvdsSyncAction::None);
    assert_eq!(
        sync.next_action(7_500, 1, false),
        LvdsSyncAction::SetBrightness(7_500)
    );
    sync.record_brightness_applied(7_500);

    // Manual Screen Off (stealth_dark=false) MUST use SetBrightness(0) (NOT SleepDark) so
    // touch-to-wake stays active, then back on forces ColdWakeAndSetBrightness again.
    assert_eq!(
        sync.next_action(0, 1, false),
        LvdsSyncAction::SetBrightness(0)
    );
    sync.record_brightness_applied(0);
    assert_eq!(
        sync.next_action(5_000, 1, false),
        LvdsSyncAction::ColdWakeAndSetBrightness(5_000)
    );
    sync.record_brightness_applied(5_000);

    // Guest restart / DRM failover bumping wake_gen 1 -> 2 forces ColdWakeAndSetBrightness
    // even when target_pwm is unchanged (5000 == last_pwm)!
    assert_eq!(
        sync.next_action(5_000, 2, false),
        LvdsSyncAction::ColdWakeAndSetBrightness(5_000)
    );
    sync.record_brightness_applied(5_000);
    assert_eq!(sync.next_action(5_000, 2, false), LvdsSyncAction::None);

    // Door-Open Stealth Pre-Wake lifecycle:
    // 1. Pre-modeset (wake_gen == 0): stays silent (no UART1 traffic before pixel-clock lock).
    let mut stealth = LvdsSyncState::default();
    assert_eq!(stealth.next_action(0, 0, true), LvdsSyncAction::None);
    // 2. Post-modeset with stealth_dark=true, target_pwm=0 -> SleepDark (mode 6) once!
    assert_eq!(stealth.next_action(0, 1, true), LvdsSyncAction::SleepDark);
    stealth.record_sleep_applied();
    assert_eq!(stealth.next_action(0, 1, true), LvdsSyncAction::None);
    // 3. FMVSS 111 Reverse mid-Pre-Wake (stealth_dark=true, target_pwm>=2500) snaps bright!
    assert_eq!(
        stealth.next_action(5_000, 1, true),
        LvdsSyncAction::ColdWakeAndSetBrightness(5_000)
    );
    stealth.record_brightness_applied(5_000);
    // 4. Reverse exit while still stealth-dark returns cleanly to SleepDark (mode 6).
    assert_eq!(stealth.next_action(0, 1, true), LvdsSyncAction::SleepDark);
    stealth.record_sleep_applied();
    assert_eq!(stealth.next_action(0, 1, true), LvdsSyncAction::None);
    // 5. ACC OFF -> ON wakes with ColdWakeAndSetBrightness (mode 18) immediately!
    assert_eq!(
        stealth.next_action(5_000, 2, false),
        LvdsSyncAction::ColdWakeAndSetBrightness(5_000)
    );
    stealth.record_brightness_applied(5_000);
    assert_eq!(stealth.next_action(5_000, 2, false), LvdsSyncAction::None);
}

#[test]
fn lvds_sync_state_cold_boot_zero_flash_crest_veil_ramp() {
    // Cold-Boot Zero-Flash Crest Veil Ramp:
    // CmdGuestReady bumps wake_gen 0 -> 1 while target_pwm == 0 (deferred cold scale armed).
    // Panel stays LED-off (None) at t=0, then runs ColdWakeAndSetBrightness(108) on the first
    // non-zero 10 ms ramp step, followed by smooth SetBrightness steps up to 1400!
    let mut veil = LvdsSyncState::default();
    assert_eq!(veil.next_action(0, 1, false), LvdsSyncAction::None);
    assert_eq!(
        veil.next_action(108, 1, false),
        LvdsSyncAction::ColdWakeAndSetBrightness(108)
    );
    veil.record_brightness_applied(108);
    assert_eq!(
        veil.next_action(215, 1, false),
        LvdsSyncAction::SetBrightness(215)
    );
    veil.record_brightness_applied(215);
    assert_eq!(
        veil.next_action(1_400, 1, false),
        LvdsSyncAction::SetBrightness(1_400)
    );
    veil.record_brightness_applied(1_400);
}

#[test]
fn lvds_sync_state_graceful_start_stop_fade_orders_sleep_mode_strictly_after_pwm_zero() {
    use crate::lvds_sync::compute_lvds_sleep_dark;
    use mzd_protocol::DisplayPowerMode;

    let mut sync = LvdsSyncState::default();
    // 1. Start in SleepMode(6) after Stealth Pre-Wake.
    assert_eq!(sync.next_action(0, 1, true), LvdsSyncAction::SleepDark);
    sync.record_sleep_applied();

    // 2. ACC-ON bumps wake_gen 1 -> 2 at PWM=0 (zero flash), then perceptual wake steps climb!
    let awake_dark = compute_lvds_sleep_dark(DisplayPowerMode::Awake, false, false);
    assert!(!awake_dark);
    assert_eq!(sync.next_action(0, 2, awake_dark), LvdsSyncAction::None);
    assert_eq!(
        sync.next_action(27, 2, awake_dark),
        LvdsSyncAction::ColdWakeAndSetBrightness(27)
    );
    sync.record_brightness_applied(27);
    for pwm in [123u16, 1_364, 5_000] {
        assert_eq!(
            sync.next_action(pwm, 2, awake_dark),
            LvdsSyncAction::SetBrightness(pwm)
        );
        sync.record_brightness_applied(pwm);
    }

    // 3. Car stop Quiescing while power_sleep_fading_out == true: SleepMode(6) holds off while
    //    SetBrightness smoothly descends to MIN_HW_DUTY.
    let fading_dark = compute_lvds_sleep_dark(DisplayPowerMode::Quiescing, false, true);
    assert!(!fading_dark);
    for pwm in [3_534u16, 1_364, 118, 53] {
        assert_eq!(
            sync.next_action(pwm, 2, fading_dark),
            LvdsSyncAction::SetBrightness(pwm)
        );
        sync.record_brightness_applied(pwm);
    }

    // 4. Mid-fade-out ACC-ON reversal (wake_gen unchanged, PWM climbs back): SetBrightness ONLY,
    //    never ColdWakeAndSetBrightness (zero 40 ms blanking blink).
    assert_eq!(
        sync.next_action(600, 2, awake_dark),
        LvdsSyncAction::SetBrightness(600)
    );
    sync.record_brightness_applied(600);

    // 5. Complete stop: once PWM reaches 0 and power_sleep_fading_out flips false, SleepDark fires!
    let settled_dark = compute_lvds_sleep_dark(DisplayPowerMode::Quiescing, false, false);
    assert!(settled_dark);
    assert_eq!(
        sync.next_action(0, 2, settled_dark),
        LvdsSyncAction::SleepDark
    );
    sync.record_sleep_applied();
    assert_eq!(sync.next_action(0, 2, settled_dark), LvdsSyncAction::None);
}
