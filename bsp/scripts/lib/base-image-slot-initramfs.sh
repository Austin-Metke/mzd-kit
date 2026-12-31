#!/usr/bin/env bash
# SPDX-License-Identifier: GPL-3.0-or-later
# mzd-kit: Reproducible Stage 1 Minimal `slot-initramfs` Builder (`build_slot_initramfs_cpio`).

# Reproducible Stage 1 (#38) minimal `slot-initramfs.cpio.{lz4,zst,gz,}` builder:
# Delegates to pure-Rust `mzd-pack slot-initramfs`, supporting both static ARMv7 ELF
# `slot-init` (~8.5 KiB) and legacy POSIX shell `slot-init` modes with fail-closed
# static ELF, 1113-byte WL128x NVS, symlink jail, and early-probe firmware checks.
build_slot_initramfs_cpio() {
  local base_src="$1"
  local busybox_bin="$2"
  local fw_dir="$3"
  local slot_init="$4"
  local out_path="$5"

  [ -n "$slot_init" ] || slot_init="$REPO_DIR/bsp/mazda-gen1/init/slot-init"
  if [ -z "$out_path" ]; then
    echo "ERROR: build_slot_initramfs_cpio requires output path" >&2
    return 1
  fi
  if [ ! -f "$slot_init" ] || [ -L "$slot_init" ]; then
    echo "ERROR: non-symlink slot-init missing at ${slot_init}" >&2
    return 1
  fi
  if [ -n "$base_src" ] && { [ ! -f "$base_src" ] || [ -L "$base_src" ]; }; then
    echo "ERROR: non-symlink --base-initramfs missing at ${base_src}" >&2
    return 1
  fi
  if [ -n "$busybox_bin" ] && { [ ! -f "$busybox_bin" ] || [ -L "$busybox_bin" ]; }; then
    echo "ERROR: non-symlink --busybox-bin missing at ${busybox_bin}" >&2
    return 1
  fi
  if [ -n "$fw_dir" ] && { [ ! -d "$fw_dir" ] || [ -L "$fw_dir" ]; }; then
    echo "ERROR: non-symlink --firmware-dir missing at ${fw_dir}" >&2
    return 1
  fi

  mkdir -p "$(dirname "$out_path")"
  local mzd_pack
  mzd_pack="$(resolve_mzd_pack_bin "$REPO_DIR")"
  local args=()
  [ -n "$base_src" ] && args+=(--base-initramfs "$base_src")
  [ -n "$busybox_bin" ] && args+=(--busybox-bin "$busybox_bin")
  [ -n "$fw_dir" ] && args+=(--firmware-dir "$fw_dir")
  "$mzd_pack" slot-initramfs "${args[@]}" --slot-init "$slot_init" --out "$out_path"
}
