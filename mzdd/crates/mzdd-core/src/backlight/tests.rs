// SPDX-License-Identifier: GPL-3.0-or-later
//! Unit tests for `BacklightController` ramps, transient scale, and illumination transitions.

use super::*;

#[test]
fn smooth_380ms_dim_and_300ms_wake_curves() {
    assert_eq!(DIM_FADE_MS, 380);
    assert_eq!(WAKE_RAMP_MS, 300);

    let mut bl = BacklightController::new(false);
    assert_eq!(bl.hardware_pwm(), 5_000);
    assert_eq!(bl.scrim_alpha(), 0);

    // 1. Smooth 380 ms easeOutCubic dim-to-black + easeInQuad scrim (no double-darkening cliff).
    bl.set_screen_off(true, 1_000);
    assert!(bl.is_ramping());
    let mut prev_pwm = bl.hardware_pwm();
    let mut prev_scrim = bl.scrim_alpha();
    for dt in (10..380).step_by(10) {
        let _ = bl.tick(1_000 + dt);
        let pwm = bl.hardware_pwm();
        let scrim = bl.scrim_alpha();
        assert!(pwm <= prev_pwm && pwm >= MIN_HW_DUTY);
        assert!(scrim >= prev_scrim);
        prev_pwm = pwm;
        prev_scrim = scrim;
    }
    // At t = 190 ms (midpoint, t=0.5): easeOutCubic PWM = 5000 - (4990 * 0.875) = 634;
    // easeInQuad scrim = 255 * 0.25 = 64 (smooth perceptual pairing).
    let mut bl_mid = BacklightController::new(false);
    bl_mid.set_screen_off(true, 1_000);
    assert!(bl_mid.tick(1_190));
    assert_eq!((bl_mid.hardware_pwm(), bl_mid.scrim_alpha()), (634, 64));

    // Finishes cleanly at +380 ms with true LED-off (0) and full scrim (255).
    assert!(bl.tick(1_380));
    assert_eq!(
        (bl.hardware_pwm(), bl.backlight_pct(), bl.scrim_alpha()),
        (0, 0, 255)
    );
    assert!(!bl.is_ramping());

    // 2. First touch consumes wake and runs smooth 300 ms easeOutCubic ramp (monotonic, no flicker).
    assert!(bl.on_user_input("touch", 2_000));
    assert!(bl.is_ramping());
    let mut prev_w_pwm = bl.hardware_pwm();
    let mut prev_w_scrim = bl.scrim_alpha();
    let mut wake_changes = 0usize;
    for dt in (10..300).step_by(10) {
        if bl.tick(2_000 + dt) {
            wake_changes += 1;
        }
        let pwm = bl.hardware_pwm();
        let scrim = bl.scrim_alpha();
        assert!(pwm >= prev_w_pwm && pwm >= MIN_HW_DUTY);
        assert!(scrim <= prev_w_scrim);
        prev_w_pwm = pwm;
        prev_w_scrim = scrim;
    }
    assert!(wake_changes >= 20, "expected smooth multi-step wake ramp");
    let _ = bl.tick(2_300);
    assert_eq!(
        (bl.hardware_pwm(), bl.backlight_pct(), bl.scrim_alpha()),
        (5_000, 50, 0)
    );
    assert!(!bl.is_ramping());
}

#[test]
fn mid_wake_redim_and_0ms_reverse_override() {
    // Midpoint (t=150 ms): 0 -> 5000 eased by 0.875 = 4375 PWM, scrim 255 -> 32.
    let mut bl = BacklightController::new(false);
    bl.set_screen_off(true, 1_000);
    let _ = bl.tick(1_380);
    assert!(bl.on_user_input("touch", 2_000));
    assert!(bl.tick(2_150));
    assert_eq!((bl.hardware_pwm(), bl.scrim_alpha()), (4_375, 32));

    // Mid-wake re-dim preserves current scrim without snapping back to 0!
    bl.set_screen_off(true, 2_150);
    let _ = bl.tick(2_160);
    assert!(bl.scrim_alpha() >= 32);

    // FMVSS 111 Reverse: 0 ms unconditional instant-on bypass from screen-off AND stealth!
    let _ = bl.tick(2_530);
    assert_eq!(bl.hardware_pwm(), 0);
    assert!(bl.set_reverse(true, 2_900));
    assert_eq!((bl.hardware_pwm(), bl.scrim_alpha()), (5_000, 0));
    assert!(!bl.is_ramping());
    assert!(bl.set_reverse(false, 2_950));
    assert_eq!(bl.hardware_pwm(), 0);

    bl.set_stealth_dark(true);
    assert_eq!(bl.hardware_pwm(), 0);
    assert!(bl.set_reverse(true, 3_000));
    assert!(bl.hardware_pwm() >= PREWAKE_REVERSE_MIN_PWM);
    assert_eq!(bl.scrim_alpha(), 0);
    assert!(!bl.is_ramping());
    assert!(!bl.on_user_input("touch", 3_010));
}

#[test]
fn transient_scale_day_ease_out_cubic_and_monotonic_ramp_up() {
    // 1. Day 28% @ 380 ms (`5000 -> 1400`) with exact easeOutCubic midpoint (`t=0.5 -> 0.875`).
    let mut bl = BacklightController::new(false);
    assert_eq!(bl.hardware_pwm(), 5_000);
    assert!(!bl.has_active_ramp());
    bl.set_transient_scale(28, 380, 1_000, true);
    assert!(bl.has_active_ramp());
    assert_eq!(bl.hardware_pwm(), 5_000); // starts from current 100% at t=0
    let mid = bl.tick_detailed(1_190); // elapsed=190ms (t=0.5): 100% - (72% * 0.875) = 37.0% -> 1850
    assert!(mid.pwm_changed);
    assert!(
        !mid.display_event_changed,
        "100 Hz scale ramp must emit zero HalEvent::Display IPC chatter"
    );
    assert_eq!(bl.hardware_pwm(), 1_850);
    assert!(bl.has_active_ramp());

    // Ramp completes cleanly at 1380 ms -> exact 1400 PWM, user day_percent stays 50%.
    let done = bl.tick_detailed(1_380);
    assert!(done.pwm_changed);
    assert!(!done.display_event_changed);
    assert_eq!(bl.hardware_pwm(), 1_400);
    assert_eq!(bl.day_percent(), 50);
    assert!(!bl.has_active_ramp());

    // 2. Ramp back up 28% -> 100% over 320 ms (monotonically non-decreasing easeOutCubic).
    bl.set_transient_scale(100, 320, 2_000, true);
    assert!(bl.has_active_ramp());
    let mut prev_pwm = bl.hardware_pwm();
    for step_ms in (10..=320).step_by(10) {
        let _ = bl.tick_detailed(2_000 + step_ms);
        let cur = bl.hardware_pwm();
        assert!(cur >= prev_pwm, "ramp-up must be monotonic at +{step_ms}ms");
        prev_pwm = cur;
    }
    assert_eq!(bl.hardware_pwm(), 5_000);
    assert!(!bl.has_active_ramp());
}

#[test]
fn transient_scale_night_floor_led_off_reverse_and_screen_off_invariants() {
    let mut bl = BacklightController::new(false);

    // Night 65% @ 380 ms (`150 -> 98`) and dimmest Night step -5 (`10`) floored at MIN_HW_DUTY.
    bl.set_night_policy(NightModePolicy::Night, 3_000);
    assert_eq!(bl.hardware_pwm(), 150);
    bl.set_transient_scale(65, 380, 3_000, true);
    let _ = bl.tick_detailed(3_380);
    assert_eq!(bl.hardware_pwm(), 98);
    assert_eq!(bl.night_percent(), 50);
    assert_eq!(bl.night_trim_step(), Some(0));

    bl.set_night_trim_step(-5, 3_400); // base=10, scaled 65% -> 7 -> clamped to MIN_HW_DUTY=10
    assert_eq!(bl.hardware_pwm(), MIN_HW_DUTY);

    // scale=0 -> true LED-off 0 (even when base_pwm > 0!).
    bl.set_night_policy(NightModePolicy::Day, 3_500);
    bl.set_transient_scale(0, 0, 3_500, true);
    assert_eq!(bl.hardware_pwm(), 0);
    assert!(!bl.has_active_ramp());

    // FMVSS 111 Reverse 0 ms unconditional bypass while scaled to 0%!
    assert!(bl.set_reverse(true, 3_600));
    assert_eq!(bl.hardware_pwm(), 5_000);
    assert!(bl.set_reverse(false, 3_700));
    assert_eq!(bl.hardware_pwm(), 0);

    // Screen-off and stealth-dark always win (scale=100% NEVER lights a blanked screen).
    bl.set_screen_off(true, 3_800);
    let _ = bl.tick_detailed(4_600);
    assert_eq!(bl.hardware_pwm(), 0);
    bl.set_transient_scale(100, 0, 4_700, true);
    assert_eq!(bl.hardware_pwm(), 0);
    assert!(bl.is_screen_off());
}

#[test]
fn pre_guest_ready_zero_flash_ramp_and_mid_ramp_interruption() {
    let mut bl = BacklightController::new(false);
    // Pre-CmdGuestReady: CmdSetBacklightScale(28%, 380ms) holds PWM=0 without flashing 5000!
    bl.set_transient_scale(28, 380, 500, false);
    assert_eq!(bl.hardware_pwm(), 0);
    assert_eq!(bl.transient_scale_x1000(), 0);
    assert!(!bl.has_active_ramp());

    // CmdGuestReady unlocks modeset at t=1000ms: starts strictly at PWM=0, arms 0->28% ramp.
    bl.on_display_modeset_ready(1_000);
    assert_eq!(bl.hardware_pwm(), 0);
    assert!(bl.has_active_ramp());

    // First 10 ms tick climbs gently off 0 (never flashing full 5000 PWM!).
    let t1 = bl.tick_detailed(1_010);
    assert!(t1.pwm_changed);
    assert!(!t1.display_event_changed);
    let pwm_10ms = bl.hardware_pwm();
    assert!((MIN_HW_DUTY..200).contains(&pwm_10ms));

    // Mid-ramp interruption at t=1150ms -> ramp up to 100% over 320ms with zero backward snap!
    let _ = bl.tick_detailed(1_150);
    let pwm_before_interrupt = bl.hardware_pwm();
    bl.set_transient_scale(100, 320, 1_150, true);
    assert_eq!(bl.hardware_pwm(), pwm_before_interrupt);
    let _ = bl.tick_detailed(1_160);
    assert!(bl.hardware_pwm() >= pwm_before_interrupt);
    let _ = bl.tick_detailed(1_470);
    assert_eq!(bl.hardware_pwm(), 5_000);
    assert!(!bl.has_active_ramp());

    // reset_transient_scale immediately recovers 100% from 0%.
    bl.set_transient_scale(0, 0, 2_000, true);
    assert_eq!(bl.hardware_pwm(), 0);
    assert!(bl.reset_transient_scale());
    assert_eq!(bl.hardware_pwm(), 5_000);
    assert!(!bl.has_active_ramp());
}

#[test]
fn boot_veil_night_to_day_illumination_flip_ramps_smoothly_without_pwm_spike() {
    // Boot in Night (trim -2 => base=50), BootVeil at scale=65% => 33 PWM.
    // At t=2128ms CAN flips night=true -> false (Day base=5000):
    //   - MUST NOT snap instantaneously to 3250 PWM!
    //   - Stays at 33 PWM at t=2128ms and ramps smoothly over 250ms.
    // At t=2145ms (+17ms) Guest sends scale=28% ramp=250ms (target 1400 PWM):
    //   - Continues smoothly from mid-ramp to 1400 PWM with ZERO overshoot!
    let mut bl = BacklightController::new(false);
    assert!(bl.on_can_illumination(true, 0, 814));
    bl.set_night_trim_step(-2, 1_368);
    bl.set_transient_scale(65, 250, 1_374, true);
    let _ = bl.tick_detailed(1_641);
    assert_eq!(bl.hardware_pwm(), 33);
    assert!(!bl.has_active_ramp());

    // CAN flips Night -> Day at 2128 ms while BootVeil scale=65% is active.
    assert!(bl.on_can_illumination(false, 100, 2_128));
    assert!(!bl.effective_night_mode());
    assert_eq!(
        bl.hardware_pwm(),
        33,
        "Night->Day flip during BootVeil must keep 33 PWM at t=0 (no 3250 PWM flash!)"
    );
    assert!(bl.has_active_ramp());

    // +10 ms tick rises gently without ever approaching 3250 PWM.
    let t10 = bl.tick_detailed(2_138);
    assert!(t10.pwm_changed);
    assert!(!t10.display_event_changed);
    let pwm_2138 = bl.hardware_pwm();
    assert!(
        pwm_2138 > 33 && pwm_2138 < 1_000,
        "expected gentle rise at +10ms, got {pwm_2138}"
    );

    // +17 ms (2145 ms): Guest reacts to Day mode and requests scale=28% @ 250ms (target=1400).
    bl.set_transient_scale(28, 250, 2_145, true);
    let pwm_2145 = bl.hardware_pwm();
    assert!(
        pwm_2145 >= pwm_2138 && pwm_2145 < 1_400,
        "re-targeting to Day 28% must not spike to 3250 (got {pwm_2145})"
    );
    let mut prev = pwm_2145;
    for dt in (10..=250).step_by(10) {
        let _ = bl.tick_detailed(2_145 + dt);
        let cur = bl.hardware_pwm();
        assert!(
            cur >= prev && cur <= 1_400,
            "Day 28% veil transition must climb monotonically without overshoot at +{dt}ms (prev={prev}, cur={cur})"
        );
        prev = cur;
    }
    assert_eq!(bl.hardware_pwm(), 1_400);
    assert!(!bl.has_active_ramp());
}

#[test]
fn boot_veil_illumination_flip_completion_reverse_and_full_scale_snap() {
    // If Guest never updates scale after Night->Day, ramp still finishes cleanly at 65% (3250) in 250ms.
    let mut bl2 = BacklightController::new(false);
    assert!(bl2.on_can_illumination(true, 0, 100));
    bl2.set_night_trim_step(-2, 100);
    bl2.set_transient_scale(65, 0, 200, true);
    assert_eq!(bl2.hardware_pwm(), 33);
    assert!(bl2.on_can_illumination(false, 100, 1_000));
    assert_eq!(bl2.hardware_pwm(), 33);
    assert!(bl2.has_active_ramp());
    let _ = bl2.tick_detailed(1_000 + ILLUMINATION_VEIL_RAMP_MS);
    assert_eq!(bl2.hardware_pwm(), 3_250);
    assert!(!bl2.has_active_ramp());

    // FMVSS 111: Reverse ALWAYS snaps instantaneously (0 ms) even during active BootVeil scale!
    let mut bl_rev = BacklightController::new(false);
    assert!(bl_rev.on_can_illumination(true, 0, 100));
    bl_rev.set_transient_scale(65, 0, 200, true);
    assert!(bl_rev.set_reverse(true, 300));
    assert!(bl_rev.on_can_illumination(false, 100, 400));
    assert_eq!(bl_rev.hardware_pwm(), 5_000);
    assert!(!bl_rev.has_active_ramp());

    // Normal driving (scale == 100%): Night->Day snaps immediately with zero extra ramp.
    let mut bl_full = BacklightController::new(false);
    assert!(bl_full.on_can_illumination(true, 0, 100));
    assert_eq!(bl_full.hardware_pwm(), 150);
    assert!(bl_full.on_can_illumination(false, 100, 200));
    assert_eq!(bl_full.hardware_pwm(), 5_000);
    assert!(!bl_full.has_active_ramp());
}

#[test]
fn nav_wake_approach_gated_highway_cruise_and_mid_turn_keep_awake() {
    assert_eq!(NAV_WAKE_APPROACH_DIST_M, 500);
    let mut bl = BacklightController::new(false);
    assert!(bl.on_can_illumination(true, 0, 1_000));
    bl.set_auto_screen_off(10, Some(true), 1_000);

    // (a) Highway cruise (> 500 m) does NOT refresh activity; screen auto-dims at +10 s and
    //     STAYS off across repeated highway distance ticks (12.4 km -> 501 m).
    assert!(!bl.on_nav_maneuver("right", 12_400, 5_000));
    assert!(!bl.on_nav_maneuver("right", 9_000, 9_500));
    let _ = bl.tick(11_000);
    assert!(bl.is_screen_off());
    let _ = bl.tick(11_000 + DIM_FADE_MS);
    assert_eq!(bl.hardware_pwm(), 0);
    for (dist, ts) in [(8_000, 12_000), (2_000, 14_000), (501, 16_000)] {
        assert!(!bl.on_nav_maneuver("right", dist, ts));
        assert!(bl.is_screen_off());
    }

    // (b) Entering <= 500 m wakes an auto-dimmed screen smoothly ("nav").
    assert!(bl.on_nav_maneuver("right", 500, 17_000));
    assert!(!bl.is_screen_off());
    assert!(bl.is_ramping());
    let _ = bl.tick(17_000 + WAKE_RAMP_MS);
    assert_eq!(bl.hardware_pwm(), 150);

    // (c) Continuous updates inside <= 500 m keep the screen awake past the 10 s auto-off timeout.
    for (dist, ts) in [(350, 22_000), (200, 28_000), (80, 34_000)] {
        assert!(!bl.on_nav_maneuver("right", dist, ts));
        let _ = bl.tick(ts + 5_000);
        assert!(!bl.is_screen_off(), "must stay awake mid-turn at {dist}m");
    }

    // (d) Clearing the turn back onto a > 500 m highway cruise lets auto-off dim cleanly at +10 s.
    assert!(!bl.on_nav_maneuver("left", 8_500, 40_000));
    let _ = bl.tick(43_999);
    assert!(!bl.is_screen_off());
    let _ = bl.tick(44_000);
    assert!(bl.is_screen_off());
}

#[test]
fn nav_wake_never_wakes_manual_screen_off_or_noturn() {
    let mut bl = BacklightController::new(false);
    assert!(bl.on_can_illumination(true, 0, 1_000));
    bl.set_auto_screen_off(10, Some(true), 1_000);
    let _ = bl.tick(11_000);
    let _ = bl.tick(11_000 + DIM_FADE_MS);
    assert!(bl.is_screen_off());

    // "noturn" / "none" / empty / 0m never wake an auto-dimmed screen.
    for (maneuver, dist, ts) in [
        ("noturn", 200, 12_000),
        ("none", 100, 12_100),
        ("", 100, 12_200),
        ("right", 0, 12_300),
    ] {
        assert!(!bl.on_nav_maneuver(maneuver, dist, ts));
        assert!(bl.is_screen_off());
    }

    // Manual screen-off (both upgrading AutoOff -> ManualOff and direct ManualOff) is NEVER woken!
    bl.set_screen_off(true, 13_000);
    assert!(!bl.on_nav_maneuver("left", 150, 14_000));
    assert!(!bl.on_nav_maneuver("rerouting", 0, 15_000));
    assert!(!bl.on_nav_maneuver("arrived", 0, 16_000));
    assert!(bl.is_screen_off());

    bl.set_screen_off(false, 17_000);
    let _ = bl.tick(17_000 + WAKE_RAMP_MS);
    bl.set_screen_off(true, 18_000);
    let _ = bl.tick(18_000 + DIM_FADE_MS);
    assert!(!bl.on_nav_maneuver("left", 250, 19_000));
    assert!(bl.is_screen_off());
}

#[test]
fn nav_wake_rerouting_and_arrived_edge_trigger_without_spam_rewake() {
    let mut bl = BacklightController::new(false);
    assert!(bl.on_can_illumination(true, 0, 1_000));
    bl.set_auto_screen_off(10, Some(true), 1_000);
    let _ = bl.tick(11_000);
    let _ = bl.tick(11_000 + DIM_FADE_MS);
    assert!(bl.is_screen_off());

    // Fresh "OffRoute" (real CarPlay/Native wire token) wakes auto-dimmed screen cleanly.
    assert!(bl.on_nav_maneuver("OffRoute", 0, 12_000));
    assert!(!bl.is_screen_off());
    let _ = bl.tick(12_000 + WAKE_RAMP_MS);

    // Repeated rerouting ticks ("rerouting" / "OffRoute") do NOT hold awake or re-wake after dim.
    assert!(!bl.on_nav_maneuver("rerouting", 0, 18_000));
    let _ = bl.tick(22_000);
    assert!(bl.is_screen_off());
    let _ = bl.tick(22_000 + DIM_FADE_MS);
    assert!(!bl.on_nav_maneuver("OffRoute", 0, 23_000));
    assert!(bl.is_screen_off());

    // Distinct 0 m PascalCase "ArriveRight" edge wakes auto-dimmed screen, then stays quiet on spam.
    assert!(bl.on_nav_maneuver("ArriveRight", 0, 24_000));
    assert!(!bl.is_screen_off());
    let _ = bl.tick(24_000 + WAKE_RAMP_MS);
    assert!(!bl.on_nav_maneuver("ArriveLeft", 0, 30_000));
    let _ = bl.tick(34_000);
    assert!(bl.is_screen_off());
    assert!(!bl.on_nav_maneuver("arrived", 0, 35_000));
    assert!(bl.is_screen_off());

    // Clearing guidance resets the edge so a new trip's 0 m "ArriveLeft" wakes again.
    bl.on_nav_cleared();
    assert!(bl.on_nav_maneuver("ArriveLeft", 0, 36_000));
    assert!(!bl.is_screen_off());

    // wake_for_nav=false suppresses all nav wakes.
    bl.set_auto_screen_off(10, Some(false), 36_000);
    let _ = bl.tick(46_000);
    assert!(bl.is_screen_off());
    assert!(!bl.on_nav_maneuver("left", 100, 47_000));
    assert!(bl.is_screen_off());
}

#[test]
fn nav_wake_final_leg_arrive_with_nonzero_distance_is_distance_gated() {
    let mut bl = BacklightController::new(false);
    assert!(bl.on_can_illumination(true, 0, 1_000));
    bl.set_auto_screen_off(10, Some(true), 1_000);
    let _ = bl.tick(11_000);
    let _ = bl.tick(11_000 + DIM_FADE_MS);
    assert!(bl.is_screen_off());

    // Final leg 5 km out ("Arrive" / "ArriveLeft" with distance_m > 500): stays off and MUST NOT
    // prematurely latch SpecialNavEvent::Arrived!
    assert!(!bl.on_nav_maneuver("Arrive", 5_000, 12_000));
    assert!(!bl.on_nav_maneuver("ArriveLeft", 1_200, 15_000));
    assert!(bl.is_screen_off());

    // Entering <= 500 m wakes cleanly and keeps awake past timeout_s during final approach.
    assert!(bl.on_nav_maneuver("Arrive", 450, 20_000));
    assert!(!bl.is_screen_off());
    let _ = bl.tick(20_000 + WAKE_RAMP_MS);
    assert!(!bl.on_nav_maneuver("Arrive", 250, 26_000));
    assert!(!bl.on_nav_maneuver("ArriveRight", 100, 32_000));
    let _ = bl.tick(38_000);
    assert!(!bl.is_screen_off());

    // Reaching 0 m fires a fresh arrival edge; repeated 0 m spam does NOT re-wake after auto-dim.
    let _ = bl.tick(42_000);
    assert!(bl.is_screen_off());
    assert!(bl.on_nav_maneuver("Arrive", 0, 43_000));
    assert!(!bl.is_screen_off());
    let _ = bl.tick(53_000);
    assert!(bl.is_screen_off());
    assert!(!bl.on_nav_maneuver("Arrive", 0, 54_000));
    assert!(bl.is_screen_off());
}
