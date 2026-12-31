#!/usr/bin/env bash
# SPDX-License-Identifier: GPL-3.0-or-later
# mzd-kit — Base Tarball Packager, Mesa Overlay Gate & Post-Build Output Finalizer.

# Reproducible mzd-kit-base-<ver>.tar.zst (or .tar.gz / .tar) packager:
# Bundles kernel zImage + DTB + base initramfs + optional kexec .ko + optional Two-Stage Stage 1/2
# payloads + manifest.json + SHA256SUMS with deterministic uid/gid=0, mtime=0, sorted order.
pack_mzd_kit_base_tarball() {
  local kit_ver="$1"
  local profile="$2"
  local zimage="$3"
  local dtb="$4"
  local initramfs="$5"
  local kexec_ko="$6"
  local out_bundle="$7"
  local stage1_bin="${8:-}"
  local stage2_overlay="${9:-}"
  local slot_initramfs="${10:-}"

  case "$kit_ver" in
    ""|*[!A-Za-z0-9._+-]*)
      echo "ERROR: invalid --kit-version '$kit_ver'" >&2
      return 2
      ;;
  esac
  case "$profile" in
    sd-only|fastboot-emmc-boot1) ;;
    *)
      echo "ERROR: invalid --profile '$profile' (expected sd-only or fastboot-emmc-boot1)" >&2
      return 2
      ;;
  esac
  for req_f in "$zimage" "$dtb" "$initramfs"; do
    if [ -z "$req_f" ] || [ ! -f "$req_f" ] || [ -L "$req_f" ] || [ ! -s "$req_f" ]; then
      echo "ERROR: base bundle component must be an existing non-empty regular non-symlink file: ${req_f:-<empty>}" >&2
      return 2
    fi
  done
  if [ -n "$kexec_ko" ] && { [ ! -f "$kexec_ko" ] || [ -L "$kexec_ko" ] || [ ! -s "$kexec_ko" ]; }; then
    echo "ERROR: --kexec-ko must be an existing non-empty regular non-symlink file: $kexec_ko" >&2
    return 2
  fi
  if { [ -n "$stage1_bin" ] && [ -z "$stage2_overlay" ]; } || { [ -z "$stage1_bin" ] && [ -n "$stage2_overlay" ]; }; then
    echo "ERROR: --stage1-bin and --stage2-overlay must be supplied together" >&2
    return 2
  fi
  for opt_f in "$stage1_bin" "$stage2_overlay" "$slot_initramfs"; do
    if [ -n "$opt_f" ] && { [ ! -f "$opt_f" ] || [ -L "$opt_f" ] || [ ! -s "$opt_f" ]; }; then
      echo "ERROR: optional Two-Stage component must be an existing non-empty regular non-symlink file: $opt_f" >&2
      return 2
    fi
  done
  if [ -z "$out_bundle" ]; then
    echo "ERROR: --out-bundle path is required" >&2
    return 2
  fi
  mkdir -p "$(dirname "$out_bundle")"

  local mzd_pack
  mzd_pack="$(resolve_mzd_pack_bin "$REPO_DIR")"
  local args=(
    base-bundle
    --kit-version "$kit_ver"
    --profile "$profile"
    --zimage "$zimage"
    --dtb "$dtb"
    --initramfs "$initramfs"
    --out "$out_bundle"
  )
  [ -n "$kexec_ko" ] && args+=(--kexec-ko "$kexec_ko")
  [ -n "$stage1_bin" ] && args+=(--stage1-bin "$stage1_bin")
  [ -n "$stage2_overlay" ] && args+=(--stage2-overlay "$stage2_overlay")
  [ -n "$slot_initramfs" ] && args+=(--slot-initramfs "$slot_initramfs")
  [ "${MZD_ALLOW_NO_PROPRIETARY_FIRMWARE:-0}" = "1" ] && args+=(--no-proprietary-firmware)

  "$mzd_pack" "${args[@]}"
}

# Fail-loud Mesa shader-cache contract gate (`AGENTS.md §5`):
# Refuses stale Mesa overlays (e.g. legacy Mesa 22.3.6 built with `-Dshader-cache=disabled` or
# missing `mesa-profile.txt`) unless explicit debug escape hatch `ALLOW_STALE_MESA_NO_SHADER_CACHE=1`
# is set. Always rejects symlinked `mesa-profile.txt` files.
validate_mesa_overlay_dir() {
  local ov_dir="$1"
  local ctx="${2:-mesa-overlay}"
  local allow_stale="${ALLOW_STALE_MESA_NO_SHADER_CACHE:-0}"

  if [ -z "$ov_dir" ] || [ -L "$ov_dir" ] || [ ! -d "$ov_dir" ]; then
    echo "ERROR (${ctx}): Mesa overlay dir must be an existing non-symlink directory: ${ov_dir:-<empty>}" >&2
    return 1
  fi

  local profs=()
  local cand=""
  for cand in "$ov_dir/usr/share/mzd/mesa-profile.txt" "$ov_dir/usr/share/greenlight/mesa-profile.txt"; do
    if [ -L "$cand" ]; then
      echo "ERROR (${ctx}): refusing symlinked Mesa profile ${cand}" >&2
      return 1
    fi
    if [ -e "$cand" ] && [ ! -f "$cand" ]; then
      echo "ERROR (${ctx}): refusing non-regular Mesa profile ${cand}" >&2
      return 1
    fi
    if [ -f "$cand" ]; then
      profs+=("$cand")
    fi
  done

  if [ "${#profs[@]}" -eq 0 ]; then
    if [ "$allow_stale" = "1" ]; then
      echo "WARNING (${ctx}): ALLOW_STALE_MESA_NO_SHADER_CACHE=1 overriding missing usr/share/{mzd,greenlight}/mesa-profile.txt in ${ov_dir}!" >&2
      return 0
    fi
    echo "ERROR (${ctx}): Mesa overlay at ${ov_dir} is missing usr/share/{mzd,greenlight}/mesa-profile.txt (stale/unverified Mesa without verified shader_cache=enabled!). Rebuild via bsp/scripts/build-etnaviv-userspace.sh or set ALLOW_STALE_MESA_NO_SHADER_CACHE=1 only for debugging." >&2
    return 1
  fi

  local prof=""
  for prof in "${profs[@]}"; do
    local sc_val=""
    local ver_val=""
    local line=""
    local sc_count=0
    local ver_count=0
    local fail_reasons=()
    while IFS= read -r line || [ -n "$line" ]; do
      line="${line%$'\r'}"
      case "$line" in
        shader_cache=*)
          sc_val="${line#shader_cache=}"
          sc_count=$((sc_count + 1))
          ;;
        mesa_ver=*)
          ver_val="${line#mesa_ver=}"
          ver_count=$((ver_count + 1))
          case "$ver_val" in
            22.3|22.3.*)
              fail_reasons+=("stale mesa_ver='${ver_val}' (Mesa 22.3.x lacks verified etnaviv disk shader cache; require 24.0.9+)")
              ;;
          esac
          ;;
      esac
    done < "$prof"

    if [ "$sc_count" -ne 1 ] || [ "$sc_val" != "enabled" ]; then
      fail_reasons+=("shader_cache='${sc_val:-<missing>}' (must be exactly 'enabled')")
    fi
    if [ "$ver_count" -gt 1 ]; then
      fail_reasons+=("duplicate mesa_ver entries (${ver_count})")
    fi

    if [ "${#fail_reasons[@]}" -gt 0 ]; then
      local joined
      joined=$(IFS='; '; echo "${fail_reasons[*]}")
      if [ "$allow_stale" = "1" ]; then
        echo "WARNING (${ctx}): ALLOW_STALE_MESA_NO_SHADER_CACHE=1 overriding Mesa gate on ${prof}: ${joined}" >&2
        continue
      fi
      echo "ERROR (${ctx}): Mesa overlay ${prof} failed shader-cache gate: ${joined}. Point ETNAVIV_OVERLAY_DIR at a Mesa 24.0.9+ build (or set ALLOW_STALE_MESA_NO_SHADER_CACHE=1 only for debugging)." >&2
      return 1
    fi

    echo "MESA_OVERLAY_GATE_OK (${ctx}): profile=${prof} mesa_ver=${ver_val:-unknown} shader_cache=${sc_val}"
  done
  return 0
}

dispatch_base_image_standalone_modes() {
if [ "$CHECK_MESA_OVERLAY_ONLY" = "1" ]; then
  validate_mesa_overlay_dir "$CHECK_MESA_OVERLAY_DIR" "cli --check-mesa-overlay"
  exit $?
fi

if [ "$EMIT_STAGE2_OVERLAY_ONLY" = "1" ]; then
  build_stage2_overlay_cpio_gz \
    "$GREENLIGHT_OPTION_A2_BIN" \
    "$MZD_CARRIER_BIN" \
    "$PACK_BUNDLE_KEXEC_KO" \
    "$EMIT_STAGE2_OVERLAY_OUT"
  exit $?
fi

if [ "$EMIT_SLOT_INITRAMFS_ONLY" = "1" ]; then
  build_slot_initramfs_cpio \
    "${SLOT_INITRAMFS_BASE_SRC:-$PACK_BUNDLE_INITRAMFS}" \
    "$SLOT_INITRAMFS_BUSYBOX_BIN" \
    "$SLOT_INITRAMFS_FW_DIR" \
    "$SLOT_INITRAMFS_INIT_SCRIPT" \
    "$EMIT_SLOT_INITRAMFS_OUT"
  exit $?
fi

if [ "$PACK_BASE_BUNDLE_ONLY" = "1" ]; then
  pack_mzd_kit_base_tarball \
    "$MZD_KIT_VERSION" \
    "$PACK_BUNDLE_PROFILE" \
    "$PACK_BUNDLE_ZIMAGE" \
    "$PACK_BUNDLE_DTB" \
    "$PACK_BUNDLE_INITRAMFS" \
    "$PACK_BUNDLE_KEXEC_KO" \
    "$PACK_BUNDLE_OUT" \
    "$PACK_BUNDLE_STAGE1_BIN" \
    "$PACK_BUNDLE_STAGE2_OVERLAY" \
    "$PACK_BUNDLE_SLOT_INITRAMFS"
  exit $?
fi
}

finalize_base_image_outputs() {
if [ "$GREENLIGHT_FASTBOOT_PROFILE" = "1" ]; then
  RAW_FB_CPIO="$GREENLIGHT_OUT_DIR/initramfs-${IMAGE_TAG}-fastboot.cpio"
  ZST_FB_CPIO="$GREENLIGHT_OUT_DIR/initramfs-${IMAGE_TAG}-fastboot.cpio.zst"
  if [ -f "$RAW_FB_CPIO" ]; then
    echo "=== Compressing fast-boot initramfs with host zstd -19 (wlog=21) ==="
    zstd -19 -T1 --zstd=wlog=21 -f -q "$RAW_FB_CPIO" -o "$ZST_FB_CPIO"
    rm -f "$RAW_FB_CPIO"
  fi
  ZIMG_FB="$GREENLIGHT_OUT_DIR/zImage-7.3.7-greenlight-${IMAGE_TAG}-fastboot-${GREENLIGHT_KERNEL_COMP}-dtb"
  local zsz isz s1sz s2sz comp_upper
  zsz="$(wc -c < "$ZIMG_FB" | tr -d '[:space:]')"
  isz="$(wc -c < "$ZST_FB_CPIO" | tr -d '[:space:]')"
  s1sz=0
  s2sz=0
  [ -n "${MZD_STAGE1_BIN:-}" ] && [ -f "${MZD_STAGE1_BIN}" ] && s1sz="$(wc -c < "${MZD_STAGE1_BIN}" | tr -d '[:space:]')"
  [ -n "${MZD_STAGE2_OVERLAY:-}" ] && [ -f "${MZD_STAGE2_OVERLAY}" ] && s2sz="$(wc -c < "${MZD_STAGE2_OVERLAY}" | tr -d '[:space:]')"
  comp_upper="$(printf '%s' "$GREENLIGHT_KERNEL_COMP" | tr '[:lower:]' '[:upper:]')"
  awk -v comp="$comp_upper" \
      -v zname="$(basename "$ZIMG_FB")" -v zsz="$zsz" \
      -v iname="$(basename "$ZST_FB_CPIO")" -v isz="$isz" \
      -v s1name="$(basename "${MZD_STAGE1_BIN:-none}")" -v s1sz="$s1sz" \
      -v s2name="$(basename "${MZD_STAGE2_OVERLAY:-none}")" -v s2sz="$s2sz" '
    BEGIN {
      max_kernel = 16 * 1024 * 1024
      max_initrd = 64 * 1024 * 1024
      max_stage1 = 256 * 1024
      max_stage2 = 12 * 1024 * 1024
      printf "=== Two-Stage Fast-Boot Footprint (%s kernel + ZSTD-19 initramfs) ===\n", comp
      printf "  OS zImage+DTB   (%s): %10d B (%6.3f MiB / 16.000 MiB cap, headroom=%+.3f MiB)\n", zname, zsz, zsz/1048576, (max_kernel - zsz)/1048576
      printf "  OS initramfs    (%s): %10d B (%6.3f MiB / 64.000 MiB cap, headroom=%+.3f MiB)\n", iname, isz, isz/1048576, (max_initrd - isz)/1048576
      if (s1sz > 0) {
        printf "  Stage 1 MZD1    (%s): %10d B (%6.1f KiB / 256.0 KiB cap, headroom=%+.1f KiB)\n", s1name, s1sz, s1sz/1024, (max_stage1 - s1sz)/1024
      }
      if (s2sz > 0) {
        printf "  Stage 2 overlay (%s): %10d B (%6.3f MiB / 12.000 MiB cap on 16 MiB p3, headroom=%+.3f MiB)\n", s2name, s2sz, s2sz/1048576, (max_stage2 - s2sz)/1048576
      }
    }
  '
fi

# Emit reproducible mzd-kit-base-<ver>.tar.zst (or --emit-base-tarball) when requested or zstd is available
BASE_BUNDLE_OUT="${MZD_EMIT_BASE_TARBALL:-}"
if [ -z "$BASE_BUNDLE_OUT" ] && command -v zstd >/dev/null 2>&1; then
  BASE_BUNDLE_OUT="$GREENLIGHT_OUT_DIR/mzd-kit-base-${MZD_KIT_VERSION}.tar.zst"
fi
if [ -n "$BASE_BUNDLE_OUT" ]; then
  if [ "$GREENLIGHT_FASTBOOT_PROFILE" = "1" ]; then
    BUNDLE_ZIMG="$GREENLIGHT_OUT_DIR/zImage-7.3.7-greenlight-${IMAGE_TAG}-fastboot-${GREENLIGHT_KERNEL_COMP}"
    BUNDLE_DTB="$GREENLIGHT_OUT_DIR/imx6q-mazda-cmu-fastboot.dtb"
    if [ -f "$GREENLIGHT_OUT_DIR/initramfs-${IMAGE_TAG}-fastboot.cpio.zst" ]; then
      BUNDLE_INITRD="$GREENLIGHT_OUT_DIR/initramfs-${IMAGE_TAG}-fastboot.cpio.zst"
    else
      BUNDLE_INITRD="$GREENLIGHT_OUT_DIR/initramfs-${IMAGE_TAG}-fastboot.cpio"
    fi
    BUNDLE_PROF="fastboot-emmc-boot1"
  else
    BUNDLE_ZIMG="$GREENLIGHT_OUT_DIR/zImage-7.3.7-greenlight-${IMAGE_TAG}"
    BUNDLE_DTB="$GREENLIGHT_OUT_DIR/imx6q-mazda-cmu.dtb"
    case "${GREENLIGHT_INITRAMFS_COMPRESS}" in
      xz) BUNDLE_INITRD="$GREENLIGHT_OUT_DIR/initramfs-${IMAGE_TAG}.cpio.xz" ;;
      *)  BUNDLE_INITRD="$GREENLIGHT_OUT_DIR/initramfs-${IMAGE_TAG}.cpio.gz" ;;
    esac
    if [ ! -f "$BUNDLE_INITRD" ]; then
      for cand in \
        "$GREENLIGHT_OUT_DIR/initramfs-${IMAGE_TAG}.cpio.gz" \
        "$GREENLIGHT_OUT_DIR/initramfs-${IMAGE_TAG}.cpio.xz" \
        "$GREENLIGHT_OUT_DIR/initramfs-${IMAGE_TAG}.cpio"; do
        if [ -f "$cand" ]; then
          BUNDLE_INITRD="$cand"
          break
        fi
      done
    fi
    BUNDLE_PROF="sd-only"
  fi
  BUNDLE_KEXEC=""
  [ -f "$GREENLIGHT_OUT_DIR/oc_kexec_jump-${IMAGE_TAG}.ko" ] && BUNDLE_KEXEC="$GREENLIGHT_OUT_DIR/oc_kexec_jump-${IMAGE_TAG}.ko"
  BUNDLE_STAGE1="$MZD_STAGE1_BIN"
  BUNDLE_STAGE2_OV="$MZD_STAGE2_OVERLAY"
  if [ -z "$BUNDLE_STAGE2_OV" ] && [ -n "$BUNDLE_STAGE1" ] && [ "$GREENLIGHT_FASTBOOT_PROFILE" = "1" ] \
    && [ -f "$GREENLIGHT_OUT_DIR/option-a2-ffx00" ] && [ -f "$GREENLIGHT_OUT_DIR/mzd-carrier" ] \
    && [ -n "$BUNDLE_KEXEC" ]; then
    AUTO_S2_OV="$GREENLIGHT_OUT_DIR/stage2-overlay-${IMAGE_TAG}.cpio.gz"
    build_stage2_overlay_cpio_gz \
      "$GREENLIGHT_OUT_DIR/option-a2-ffx00" \
      "$GREENLIGHT_OUT_DIR/mzd-carrier" \
      "$BUNDLE_KEXEC" \
      "$AUTO_S2_OV"
    BUNDLE_STAGE2_OV="$AUTO_S2_OV"
  elif [ -z "$BUNDLE_STAGE1" ] && [ -n "$BUNDLE_STAGE2_OV" ]; then
    echo "INFO: --stage2-overlay provided without --stage1-bin; omitting unpaired stage2_overlay from base tarball" >&2
    BUNDLE_STAGE2_OV=""
  fi
  BUNDLE_SLOT_IR="$MZD_SLOT_INITRAMFS"
  if [ -z "$BUNDLE_SLOT_IR" ] && [ -n "$BUNDLE_STAGE1" ] && [ -f "$BUNDLE_INITRD" ]; then
    AUTO_SLOT_INIT="$REPO_DIR/bsp/mazda-gen1/init/slot-init"
    if [ -f "$GREENLIGHT_OUT_DIR/slot-init.elf" ]; then
      AUTO_SLOT_INIT="$GREENLIGHT_OUT_DIR/slot-init.elf"
    fi
    if [ "$AUTO_SLOT_INIT" = "$GREENLIGHT_OUT_DIR/slot-init.elf" ] && command -v lz4 >/dev/null 2>&1; then
      AUTO_SLOT_IR="$GREENLIGHT_OUT_DIR/slot-initramfs-${IMAGE_TAG}.cpio.lz4"
    else
      AUTO_SLOT_IR="$GREENLIGHT_OUT_DIR/slot-initramfs-${IMAGE_TAG}.cpio.zst"
    fi
    build_slot_initramfs_cpio \
      "$BUNDLE_INITRD" "" "" "$AUTO_SLOT_INIT" "$AUTO_SLOT_IR"
    BUNDLE_SLOT_IR="$AUTO_SLOT_IR"
  fi
  pack_mzd_kit_base_tarball \
    "$MZD_KIT_VERSION" "$BUNDLE_PROF" "$BUNDLE_ZIMG" "$BUNDLE_DTB" "$BUNDLE_INITRD" \
    "$BUNDLE_KEXEC" "$BASE_BUNDLE_OUT" "$BUNDLE_STAGE1" "$BUNDLE_STAGE2_OV" "$BUNDLE_SLOT_IR"
fi
}
