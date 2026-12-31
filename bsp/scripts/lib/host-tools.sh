#!/usr/bin/env bash
# SPDX-License-Identifier: GPL-3.0-or-later
# Shared host-tool resolver for pure-Rust `mzd-pack`, `mzd-check`, and `xtask` binaries.
# Eliminates repeated `cargo run` overhead and supports both local builds and preinstalled binaries.

if [[ "${BASH_SOURCE[0]}" == "$0" ]]; then
  echo "Error: $(basename "${BASH_SOURCE[0]}") must be sourced, not executed directly" >&2
  exit 1
fi

mzd_ensure_cargo_on_path() {
  if command -v cargo >/dev/null 2>&1; then
    return 0
  fi
  local cargo_dir
  for cargo_dir in "${HOME}/.cargo/bin" /opt/homebrew/opt/rustup/bin /usr/local/opt/rustup/bin; do
    if [[ -x "${cargo_dir}/cargo" ]]; then
      export PATH="${cargo_dir}:${PATH}"
      return 0
    fi
  done
  return 1
}

mzd_resolve_workspace_bin() {
  local repo_dir="$1"
  local bin_name="$2"
  local pkg_name="$3"
  local override_bin="${4:-}"

  if [[ -n "${override_bin}" ]]; then
    if [[ ! -x "${override_bin}" ]]; then
      echo "ERROR: configured ${bin_name} binary is not executable: ${override_bin}" >&2
      return 1
    fi
    printf '%s\n' "${override_bin}"
    return 0
  fi

  local target_root="${CARGO_TARGET_DIR:-${repo_dir}/target}"
  local cand
  if mzd_ensure_cargo_on_path; then
    if [[ -f "${repo_dir}/Cargo.toml" && -f "${repo_dir}/Cargo.lock" ]]; then
      (cd "${repo_dir}" && cargo build --locked --quiet -p "${pkg_name}" --bin "${bin_name}") >&2 || return 1
      for cand in "${target_root}/debug/${bin_name}" "${target_root}/release/${bin_name}"; do
        if [[ -x "${cand}" ]]; then
          printf '%s\n' "${cand}"
          return 0
        fi
      done
    fi
  fi

  for cand in "${target_root}/release/${bin_name}" "${target_root}/debug/${bin_name}"; do
    if [[ -x "${cand}" ]]; then
      printf '%s\n' "${cand}"
      return 0
    fi
  done

  if command -v "${bin_name}" >/dev/null 2>&1; then
    command -v "${bin_name}"
    return 0
  fi

  echo "ERROR: unable to build or locate ${bin_name} (install Rust toolchain or set override env var)" >&2
  return 1
}

resolve_mzd_pack_bin() {
  local repo_dir="${1:-${REPO_DIR:-${ROOT_DIR:-.}}}"
  mzd_resolve_workspace_bin "${repo_dir}" "mzd-pack" "mzd-pack" "${MZD_PACK_BIN:-}"
}

resolve_mzd_check_bin() {
  local repo_dir="${1:-${REPO_DIR:-${ROOT_DIR:-.}}}"
  mzd_resolve_workspace_bin "${repo_dir}" "mzd-check" "mzd-check" "${MZD_CHECK_BIN:-}"
}

resolve_xtask_bin() {
  local repo_dir="${1:-${REPO_DIR:-${ROOT_DIR:-.}}}"
  mzd_resolve_workspace_bin "${repo_dir}" "xtask" "xtask" "${MZD_XTASK_BIN:-}"
}
