#!/bin/sh
# SPDX-License-Identifier: GPL-3.0-or-later
# mzd-kit — Full Offline Init Runtime Library (lazy-loaded deferred/Step-5 helpers).
#
# Auto-sources `lib-boot-fast.sh` (hot-boot subset) idempotently so every legacy caller
# sourcing `lib-runtime.sh` continues to see the complete single-source helper library.

_mzd_rt_dir=""
for _mzd_rt_cand in \
    "${MZD_INIT_DIR:-}" \
    "${INIT_DIR:-}" \
    "${SCRIPT_DIR:-}" \
    "${0%/*}" \
    "./bsp/mazda-gen1/init" \
    "/etc/mzd/init"; do
    if [ -n "$_mzd_rt_cand" ] && [ -r "${_mzd_rt_cand}/lib-boot-fast.sh" ] && [ ! -L "${_mzd_rt_cand}/lib-boot-fast.sh" ]; then
        _mzd_rt_dir="$_mzd_rt_cand"
        break
    fi
done

if [ "${_MZD_LIB_BOOT_FAST_LOADED:-0}" != "1" ] && [ -n "$_mzd_rt_dir" ]; then
    # shellcheck source=bsp/mazda-gen1/init/lib-boot-fast.sh
    . "${_mzd_rt_dir}/lib-boot-fast.sh"
fi

if [ "${_MZD_LIB_RUNTIME_LOADED:-0}" = "1" ]; then
    unset _mzd_rt_dir _mzd_rt_cand
    return 0 2>/dev/null || exit 0
fi
_MZD_LIB_RUNTIME_LOADED=1

if [ -n "$_mzd_rt_dir" ]; then
    # shellcheck source=bsp/mazda-gen1/init/lib-runtime-boot.sh
    [ -r "${_mzd_rt_dir}/lib-runtime-boot.sh" ] && [ ! -L "${_mzd_rt_dir}/lib-runtime-boot.sh" ] && . "${_mzd_rt_dir}/lib-runtime-boot.sh"
    # shellcheck source=bsp/mazda-gen1/init/lib-runtime-persist.sh
    [ -r "${_mzd_rt_dir}/lib-runtime-persist.sh" ] && [ ! -L "${_mzd_rt_dir}/lib-runtime-persist.sh" ] && . "${_mzd_rt_dir}/lib-runtime-persist.sh"
    # shellcheck source=bsp/mazda-gen1/init/lib-runtime-storage.sh
    [ -r "${_mzd_rt_dir}/lib-runtime-storage.sh" ] && [ ! -L "${_mzd_rt_dir}/lib-runtime-storage.sh" ] && . "${_mzd_rt_dir}/lib-runtime-storage.sh"
    # shellcheck source=bsp/mazda-gen1/init/lib-runtime-wifi.sh
    [ -r "${_mzd_rt_dir}/lib-runtime-wifi.sh" ] && [ ! -L "${_mzd_rt_dir}/lib-runtime-wifi.sh" ] && . "${_mzd_rt_dir}/lib-runtime-wifi.sh"
fi
unset _mzd_rt_dir _mzd_rt_cand
