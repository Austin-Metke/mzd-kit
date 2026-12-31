#!/usr/bin/env bash
# SPDX-License-Identifier: GPL-3.0-or-later
# mzd-kit: Reproducible Pure-Stock-3.0.35 Stage 2 Overlay Builder (`build_stage2_overlay_cpio_gz`).

# Reproducible Pure-Stock-3.0.35 Stage 2 overlay builder (#37 + #38):
# Delegates to pure-Rust `mzd-pack stage2-overlay` to pack static ARMv7 musl
# `option-a2-ffx00` (/mzd-boot), static ARMv7 musl `mzd-carrier` (/bin/mzd-carrier),
# and `oc_kexec_jump.ko` (/lib/mzd-boot/oc_kexec_jump.ko) into a deterministic
# uid=0/gid=0/mtime=0 SVR4 newc CPIO compressed with gzip mtime=0 (<= 12 MiB).
build_stage2_overlay_cpio_gz() {
  local opt_a2="$1"
  local carrier="$2"
  local kexec_ko="$3"
  local out_path="$4"

  for req_f in "$opt_a2" "$carrier" "$kexec_ko"; do
    if [ -z "$req_f" ] || [ ! -f "$req_f" ] || [ -L "$req_f" ] || [ ! -s "$req_f" ]; then
      echo "ERROR: stage2-overlay input must be an existing non-empty regular non-symlink file: ${req_f:-<empty>}" >&2
      return 2
    fi
  done
  if [ -z "$out_path" ]; then
    echo "ERROR: stage2-overlay output path is required" >&2
    return 2
  fi
  mkdir -p "$(dirname "$out_path")"

  local mzd_pack
  mzd_pack="$(resolve_mzd_pack_bin "$REPO_DIR")"
  "$mzd_pack" stage2-overlay \
    --option-a2 "$opt_a2" \
    --carrier "$carrier" \
    --kexec-ko "$kexec_ko" \
    --out "$out_path"
}
