// SPDX-License-Identifier: GPL-3.0-or-later
//! Crate/module specifications extracted by `xtask/src/rust_sdk_doc.rs` into `docs/RUST_SDK.md`.

pub(super) struct CrateSpec {
    pub(super) crate_name: &'static str,
    pub(super) src_root: &'static str,
    pub(super) modules: &'static [(&'static str, &'static str)],
}

pub(super) const PROTOCOL_SPEC: CrateSpec = CrateSpec {
    crate_name: "mzd_protocol",
    src_root: "sdk/crates/mzd-protocol/src",
    modules: &[
        ("mzd_protocol (crate root)", "lib.rs"),
        ("mzd_protocol::shm", "shm.rs"),
        ("mzd_protocol::input", "input.rs"),
        ("mzd_protocol::hal", "hal.rs"),
        ("mzd_protocol::layer1_ext", "layer1_ext.rs"),
        ("mzd_protocol::dmabuf", "dmabuf.rs"),
        ("mzd_protocol::display_shm", "display_shm.rs"),
        ("mzd_protocol::time_helper", "time_helper.rs"),
        ("mzd_protocol::tlv", "tlv.rs"),
        ("mzd_protocol::catalog", "catalog.rs"),
    ],
};

pub(super) const DISPLAY_SPEC: CrateSpec = CrateSpec {
    crate_name: "mzd_display",
    src_root: "sdk/crates/mzd-display/src",
    modules: &[
        ("mzd_display::display", "display.rs"),
        ("mzd_display::gl", "gl/mod.rs"),
        ("mzd_display::yield_ctrl", "yield_ctrl.rs"),
        ("mzd_display::drm_common", "drm_common.rs"),
        ("mzd_display::error", "error.rs"),
    ],
};

pub(super) const DMABUF_SPEC: CrateSpec = CrateSpec {
    crate_name: "mzd_dmabuf_egl",
    src_root: "sdk/crates/mzd-dmabuf-egl/src",
    modules: &[
        ("mzd_dmabuf_egl::stream", "stream.rs"),
        ("mzd_dmabuf_egl::egl", "egl.rs"),
        ("mzd_dmabuf_egl::ipc", "ipc.rs"),
        ("mzd_dmabuf_egl::ring", "ring.rs"),
        ("mzd_dmabuf_egl::attribs", "attribs.rs"),
        ("mzd_dmabuf_egl::shaders", "shaders.rs"),
    ],
};
