// SPDX-License-Identifier: GPL-3.0-or-later
//! Core [`MzdCoreEngine`] struct definition, constructor, and lightweight read-only accessors.

pub(super) use super::substate::{
    AudioAuxState, BluetoothState, BodySafetyState, BtAvailability, CameraRuntimeState,
    DrmRuntimeState, GuestSessionState, HudEngineState, RadioCoexState, VehicleTelemetryState,
    WarningDebounceBank, WarningState,
};
use super::types::{DrmFailoverMode, EngineConfig, FirstCommanderRx};
use crate::audio::AudioController;
use crate::backlight::BacklightController;
use crate::eco::EcoMaintenanceState;
use crate::flight::FlightRecorder;
use crate::hud::HudTxController;
use crate::power::{CameraPowerPolicy, EarlyBootBackTrigger, PowerSupervisor};
use crate::prefs::HwPrefs;
use crate::reverse::{DualSourceReverse, VipReverseDebouncer};
use crate::time::TimeSourceRegistry;
use crate::tuner::{OemControls, TunerController};
use mzd_protocol::{
    CameraSignalState, CapabilitySupport, GuestStorageBacking, HalEvent, HudStatusEvent,
    ParkingSensorsEvent, UsbBundleInfo, VehicleCapabilitiesEvent, VehicleClockEvent,
    VehicleDynamicsEvent, VehicleWarningsEvent,
};
use std::path::Path;
use std::sync::Arc;

/// Complete deterministic Layer-1 engine shared 1:1 between `mzdd` and `mzdd-sim`.
pub struct MzdCoreEngine {
    pub(super) cfg: EngineConfig,
    pub dual_rev: Arc<DualSourceReverse>,
    pub vip_debouncer: VipReverseDebouncer,
    pub backlight: BacklightController,
    pub audio: AudioController,
    pub tuner: TunerController,
    pub oem: OemControls,
    pub hud_tx: HudTxController,
    pub power: PowerSupervisor,
    pub cam_pwr: CameraPowerPolicy,
    pub early_boot_back: EarlyBootBackTrigger,
    pub flight: FlightRecorder,
    pub time_sources: TimeSourceRegistry,
    pub eco: EcoMaintenanceState,

    pub(super) telem: VehicleTelemetryState,
    pub(super) body_safety: BodySafetyState,
    pub(super) warnings: WarningState,
    pub(super) hud: HudEngineState,
    pub(super) cam: CameraRuntimeState,
    pub(super) bt: BluetoothState,
    pub(super) coex: RadioCoexState,
    pub(super) guest: GuestSessionState,
    pub(super) drm: DrmRuntimeState,
    pub(super) audio_aux: AudioAuxState,
}

impl MzdCoreEngine {
    pub fn new(cfg: EngineConfig, dual_rev: Arc<DualSourceReverse>) -> Self {
        let stealth_boot = cfg.power.prewake_enabled && !cfg.power.init_acc_on;
        let init_rev = dual_rev.is_effective_reverse();
        let mut backlight = BacklightController::new(stealth_boot);
        let mut audio = AudioController::new(cfg.bose_amp, stealth_boot);
        let mut flight = FlightRecorder::default();

        let (camera_ever_detected, hud_equipped, ieloop_equipped) =
            Self::hydrate_prefs(&cfg, &mut backlight, &mut audio, &mut flight);
        if init_rev {
            backlight.set_reverse(true, 0);
        }
        flight.record(
            0,
            "boot",
            &format!(
                "engine init board={} bose={} rev={} acc={} prewake={}",
                cfg.board_id,
                cfg.bose_amp,
                init_rev,
                cfg.power.init_acc_on,
                cfg.power.prewake_enabled
            ),
        );

        let oem = Self::init_oem(&cfg, hud_equipped, &mut flight);
        let mut eco = EcoMaintenanceState::new();
        if let Some(eq) = ieloop_equipped {
            eco.seed_ieloop_equipped(eq);
            flight.record(
                0,
                "eco",
                &format!("eco_hw hydrated persisted ieloop_equipped={eq}"),
            );
        }
        let power = PowerSupervisor::new(cfg.power);
        let tuner = TunerController::with_region(cfg.region);
        let early_boot_back = EarlyBootBackTrigger::new(cfg.boot.boot_menu_already_ran);
        let bt = BluetoothState::new(&cfg.bt_adapter_name, cfg.allow_sim_inject);
        let warnings = WarningState::new(power.acc_on(), ieloop_equipped);

        Self {
            cfg,
            dual_rev,
            vip_debouncer: VipReverseDebouncer::new(),
            backlight,
            audio,
            tuner,
            oem,
            hud_tx: HudTxController::default(),
            power,
            cam_pwr: CameraPowerPolicy::default(),
            early_boot_back,
            flight,
            time_sources: TimeSourceRegistry::default(),
            eco,
            telem: VehicleTelemetryState::new(ieloop_equipped),
            body_safety: BodySafetyState::default(),
            warnings,
            hud: HudEngineState::new(hud_equipped),
            cam: CameraRuntimeState::new(camera_ever_detected),
            bt,
            coex: RadioCoexState::default(),
            guest: GuestSessionState::new(init_rev),
            drm: DrmRuntimeState::default(),
            audio_aux: AudioAuxState::default(),
        }
    }

    fn hydrate_prefs(
        cfg: &EngineConfig,
        backlight: &mut BacklightController,
        audio: &mut AudioController,
        flight: &mut FlightRecorder,
    ) -> (bool, Option<bool>, Option<bool>) {
        if let Some(ref prefs_path) = cfg.hw_prefs_path {
            if let Ok(prefs) = HwPrefs::load_file(prefs_path, audio.max_volume()) {
                backlight.apply_prefs(&prefs);
                audio.apply_prefs(&prefs);
                flight.record(0, "prefs", "hydrated persisted hw-prefs");
                return (
                    prefs.camera_ever_detected,
                    prefs.hud_equipped,
                    prefs.ieloop_equipped,
                );
            }
        }
        (false, None, None)
    }

    fn init_oem(
        cfg: &EngineConfig,
        hud_equipped: Option<bool>,
        flight: &mut FlightRecorder,
    ) -> OemControls {
        let mut oem_policy = cfg.oem_policy;
        if hud_equipped == Some(true)
            && oem_policy.hud_support == CapabilitySupport::Unsupported
            && !oem_policy.hud_live_tx
        {
            oem_policy.hud_support = CapabilitySupport::Verified;
            oem_policy.hud_live_tx = true;
            flight.record(0, "hud", "hud_hw hydrated persisted hud_equipped=true");
        }
        let mut oem = OemControls::new(oem_policy);
        if hud_equipped == Some(true) || oem.policy.hud_support == CapabilitySupport::Verified {
            let _ = oem.sync_hud_settings(true, None, 0);
        }
        oem
    }

    /// True when guest storage is backed by durable storage (NOT Live-USB Try or volatile `Memory`).
    pub fn is_guest_storage_persistent(&self) -> bool {
        !self.cfg.boot.live_usb && self.cfg.guest_storage_backing != GuestStorageBacking::Memory
    }

    pub fn hw_prefs_path(&self) -> Option<&Path> {
        self.cfg.hw_prefs_path.as_deref()
    }

    /// Latest `0x0123 0xC000` (`GlobalRealTime`) observation `(deciseconds, observed_mono_ms)`.
    /// Strictly passive telemetry ("signals, not decisions" — never mutates `CLOCK_REALTIME`).
    pub const fn last_global_real_time_ds(&self) -> Option<(u32, u64)> {
        self.telem.last_global_real_time_ds
    }

    /// Latched `EvtVehicleClock` (`0x0025`) snapshot, if any valid `0xC000`/`0xBF00` field has arrived.
    pub const fn vehicle_clock(&self) -> VehicleClockEvent {
        self.telem.vehicle_clock
    }

    /// Latched `EvtVehicleCapabilities` (`0x0018`) snapshot accumulated from `0x0123`/`0x0134`/`0x0101`.
    pub const fn vehicle_capabilities(&self) -> VehicleCapabilitiesEvent {
        self.telem.vehicle_capabilities
    }

    /// Latched `EvtParkingSensors` (`0x001C`) snapshot accumulated from `0x0114`/`0x0102`.
    pub const fn parking_sensors(&self) -> ParkingSensorsEvent {
        self.telem.parking_sensors
    }

    /// Latched `EvtVehicleDynamics` (`0x001D`) snapshot accumulated from `0x0116`/`0x0169`.
    pub const fn vehicle_dynamics(&self) -> VehicleDynamicsEvent {
        self.telem.vehicle_dynamics
    }

    /// Latched `EvtHudStatus` (`0x0020`) snapshot accumulated from `0x0124`/`0x0134`/`0x014F` and
    /// Layer 1 HUD guidance ownership state.
    pub const fn hud_status(&self) -> HudStatusEvent {
        self.hud.status
    }

    /// Latched `EvtVehicleWarnings` (`0x0022`) snapshot accumulated from
    /// `0x0157`/`0x0106`/`0x0143`/`0x0102`/`0x0158`.
    pub const fn vehicle_warnings(&self) -> VehicleWarningsEvent {
        self.warnings.vehicle_warnings
    }

    /// True once a real OEM backup camera (`CameraSignalState::Locked`) has ever been observed
    /// on this vehicle (either hydrated from `hw-prefs.cfg` or latched in this boot).
    pub const fn camera_ever_detected(&self) -> bool {
        self.cam.ever_detected
    }

    #[inline]
    pub(super) fn is_camera_detected(&self) -> bool {
        self.cam.ever_detected || self.cam.signal == CameraSignalState::Locked
    }

    pub fn set_hal_ready(&mut self, ready: bool) {
        self.guest.hal_ready = ready;
        if ready && self.guest.boot_phase == 0 {
            self.guest.boot_phase = 1;
            self.flight.record(0, "boot", "hal_ready boot_phase=1");
        }
    }

    pub fn set_stock_backup_verified(&mut self, verified: bool) {
        self.cfg.stock_backup_verified = verified;
    }

    pub fn drm_failover_mode(&self) -> DrmFailoverMode {
        self.drm.mode
    }

    pub fn is_drm_failover_active(&self) -> bool {
        self.drm.mode != DrmFailoverMode::Off || self.drm.boot_menu_drm_active
    }

    /// True while Layer 1 is waiting for a connected Guest to yield DRM master (or expire the
    /// `150 ms` `Recovery` eviction deadline) before launching `/bin/mzd-boot menu`.
    pub fn is_boot_menu_yield_pending(&self) -> bool {
        self.drm.boot_menu_yield_deadline_ms.is_some()
    }

    pub fn is_guest_ready(&self) -> bool {
        self.guest.guest_ready
    }

    /// True while a Guest has opted out of `mzdd` automatic Reverse DRM takeover
    /// (`CAP_REVERSE_RENDER = 1`). Persists across Guest crash/disconnect until an explicit
    /// `CmdGuestReady` clears bit 0.
    pub fn is_reverse_render_opt_out(&self) -> bool {
        self.guest.opt_out.reverse_render
    }

    /// True while a Guest has opted out of `mzdd`'s hosted USB OS prompt (`GUEST_CAP_BOOT_UI = 1`).
    pub fn is_boot_ui_opt_out(&self) -> bool {
        self.guest.opt_out.boot_ui
    }

    /// Currently verified removable USB OS bundle, if any.
    pub fn current_usb_bundle(&self) -> Option<&UsbBundleInfo> {
        self.guest.usb_bundle.as_ref()
    }

    /// Mark the background Bluetooth D-Bus worker unavailable (e.g. thread spawn failure) so
    /// subsequent `CmdBt*` commands fail closed with `AckStatus::Unsupported` instead of `Ok`.
    pub fn mark_bt_worker_unavailable(&mut self, reason: &str) {
        self.bt.availability = BtAvailability::WorkerUnavailable;
        self.bt.fault = Some(reason.to_string());
    }

    pub fn effective_wifi_priority(&self) -> bool {
        self.coex.effective_wifi_priority
    }

    pub fn desired_backlight_pwm(&self) -> u16 {
        self.backlight.hardware_pwm()
    }

    /// True once DRM modeset is active (either Guest flipped Frame 0 via `CmdGuestReady`
    /// (`boot_phase >= 2`) or `mzdd` itself owns KMS via `DRM_FAILOVER`).
    ///
    /// Keeping LVDS PWM at `0` until DRM pixel clock lock prevents pre-Frame-0 garbage flashes
    /// and ensures the Mazda3 Display MCU never ignores premature UART1 wake/PWM frames.
    pub fn is_display_modeset_ready(&self) -> bool {
        self.guest.boot_phase >= 2 || self.is_drm_failover_active()
    }

    /// Effective hardware LVDS PWM gated strictly on post-DRM modeset (`0` until `CmdGuestReady`
    /// or `DRM_FAILOVER`, and `0` immediately once ACC-OFF / LowVoltage quiesce begins unless
    /// FMVSS 111 Reverse is engaged).
    pub fn effective_lvds_pwm(&self) -> u16 {
        if !self.is_display_modeset_ready() {
            return 0;
        }
        if self.power.is_quiescing() && !self.dual_rev.is_effective_reverse() {
            return 0;
        }
        self.backlight.hardware_pwm()
    }

    pub fn guest_connected_count(&self) -> usize {
        self.guest.connected_count
    }

    pub fn set_input_client_count(&mut self, count: usize) {
        self.guest.input_client_count = count;
    }

    pub fn input_client_count(&self) -> usize {
        self.guest.input_client_count
    }

    pub fn first_commander_rx(&self) -> Option<FirstCommanderRx> {
        self.guest.first_commander_rx
    }

    pub fn on_wdi_kick(&mut self, seq: u32, uptime_ms: u64) -> HalEvent {
        self.guest.wdi_seq = seq;
        HalEvent::WatchdogHeartbeat { seq, uptime_ms }
    }

    pub fn bt_adapter_name(&self) -> &str {
        &self.bt.adapter_name
    }

    pub fn bt_ready(&self) -> bool {
        self.bt.availability == BtAvailability::Ready && self.bt.fault.is_none()
    }
}
