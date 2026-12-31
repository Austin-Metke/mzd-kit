// SPDX-License-Identifier: GPL-3.0-or-later
//! Pure-Rust slim-radio / STA / OpenSSH output directory verifier (`mzd-check sysroot-closure --verify-slim-radio`).

#![forbid(unsafe_code)]

use mzd_pack::elf::{GlibcVersion, contains_bytes, inspect_elf_file};
use std::fs;
use std::path::Path;

fn verify_token_list(
    path: &Path,
    label: &str,
    required: &[&str],
    forbidden: &[&str],
) -> Result<(), String> {
    let data = fs::read(path).map_err(|e| format!("read {}: {e}", path.display()))?;
    for tok in required {
        if !contains_bytes(&data, tok.as_bytes()) {
            return Err(format!("{label} missing required feature token: {tok}"));
        }
    }
    for bad in forbidden {
        if contains_bytes(&data, bad.as_bytes()) {
            return Err(format!(
                "{label} unexpectedly contains forbidden token: {bad}"
            ));
        }
    }
    Ok(())
}

fn verify_openssh_and_bluetooth_tokens(out_dir: &Path) -> Result<(), String> {
    verify_token_list(
        &out_dir.join("usr/sbin/sshd"),
        "sshd",
        &[
            "TrustedUserCAKeys",
            "PasswordAuthentication",
            "PermitRootLogin",
        ],
        &[],
    )?;
    verify_token_list(
        &out_dir.join("usr/libexec/openssh/sshd-session"),
        "sshd-session",
        &[
            "ssh-ed25519-cert-v01@openssh.com",
            "ecdsa-sha2-nistp256-cert-v01@openssh.com",
            "ecdsa-sha2-nistp384-cert-v01@openssh.com",
            "ecdsa-sha2-nistp521-cert-v01@openssh.com",
            "rsa-sha2-256-cert-v01@openssh.com",
            "rsa-sha2-512-cert-v01@openssh.com",
            "cert-authority",
            "chacha20-poly1305@openssh.com",
        ],
        &[],
    )?;
    let auth_path = out_dir.join("usr/libexec/openssh/sshd-auth");
    verify_token_list(
        &auth_path,
        "sshd-auth",
        &[
            "ssh-ed25519",
            "ssh-ed25519-cert-v01@openssh.com",
            "ecdsa-sha2-nistp256",
            "ecdsa-sha2-nistp384",
            "ecdsa-sha2-nistp521",
            "ecdsa-sha2-nistp256-cert-v01@openssh.com",
            "ecdsa-sha2-nistp384-cert-v01@openssh.com",
            "ecdsa-sha2-nistp521-cert-v01@openssh.com",
            "rsa-sha2-256",
            "rsa-sha2-512",
            "rsa-sha2-256-cert-v01@openssh.com",
            "rsa-sha2-512-cert-v01@openssh.com",
            "chacha20-poly1305@openssh.com",
            "aes128-gcm@openssh.com",
            "aes256-gcm@openssh.com",
            "curve25519-sha256",
            "mlkem768x25519-sha256",
        ],
        &[
            "PR_SET_SECCOMP",
            "SECCOMP_MODE_FILTER",
            "sandbox-seccomp-filter",
            "RLIMIT_NOFILE",
        ],
    )?;
    let auth_meta = inspect_elf_file(&auth_path)?
        .ok_or_else(|| "sshd-auth is not an ELF32 binary".to_string())?;
    if auth_meta.dynsyms.contains("prctl") {
        return Err(
            "sshd-auth unexpectedly imports prctl() (seccomp sandbox regression)".to_string(),
        );
    }
    verify_token_list(
        &out_dir.join("usr/bin/ssh-keygen"),
        "ssh-keygen",
        &[
            "ssh-ed25519",
            "ssh-ed25519-cert-v01@openssh.com",
            "ecdsa-sha2-nistp256",
            "ecdsa-sha2-nistp384",
            "ecdsa-sha2-nistp521",
            "rsa-sha2-256",
            "rsa-sha2-512",
        ],
        &[],
    )?;
    verify_token_list(
        &out_dir.join("usr/libexec/bluetooth/bluetoothd"),
        "slim bluetoothd",
        &[
            "org.bluez.Adapter1",
            "org.bluez.Device1",
            "org.bluez.ProfileManager1",
            "org.bluez.AgentManager1",
        ],
        &[],
    )
}

fn verify_wifi_radio_tokens(out_dir: &Path) -> Result<(), String> {
    verify_token_list(
        &out_dir.join("usr/sbin/hostapd"),
        "slim hostapd",
        &[
            "interworking",
            "ieee80211n",
            "vendor_elements",
            "assocresp_elements",
            "wpa_passphrase",
            "ctrl_interface",
            "beacon_int",
            "basic_rates",
        ],
        &["Failed to parse PKCS12", "OpenSSL "],
    )?;
    verify_token_list(
        &out_dir.join("usr/sbin/wpa_supplicant"),
        "slim wpa_supplicant",
        &[
            "ap_scan",
            "scan_ssid",
            "key_mgmt",
            "proto",
            "pairwise",
            "group",
            "country",
            "update_config",
            "WPA-PSK",
            "WPA-EAP",
            "SAE",
            "RSN",
            "CCMP",
            "ieee80211w",
            "sae_password",
            "EAP-TLS",
            "PEAP",
            "MSCHAPV2",
            "ca_cert",
            "client_cert",
            "private_key",
            "private_key_passwd",
            "domain_suffix_match",
            "Failed to parse PKCS12",
            "TLSv1.3",
        ],
        &[],
    )
}

/// Audit a slim-radio / STA / OpenSSH output directory (`build-slim-radio-userspace.sh`).
pub fn verify_slim_radio_dir(out_dir: &Path) -> Result<String, String> {
    let bins = [
        "usr/bin/dbus-daemon",
        "lib/arm-linux-gnueabihf/libdbus-1.so.3",
        "usr/libexec/bluetooth/bluetoothd",
        "usr/sbin/hostapd",
        "usr/sbin/wpa_supplicant",
        "usr/sbin/sshd",
        "usr/libexec/openssh/sshd-session",
        "usr/libexec/openssh/sshd-auth",
        "usr/libexec/openssh/sftp-server",
        "usr/bin/ssh-keygen",
        "usr/bin/scp",
    ];
    let forbidden = [
        "libsystemd",
        "libgcrypt",
        "libgpg-error",
        "libzstd",
        "liblz4",
        "libdw",
        "libelf",
        "libcrypto",
        "libssl",
        "libpam",
        "libz.so",
        "libatomic",
        "libudev",
        "libnl-route",
        "libpcsclite",
        "libtomcrypt",
        "libtommath",
        "libgmp",
    ];

    let mut report = String::from("=== Slim Radio, STA & OpenSSH Footprint Verification ===\n");
    let mut total_bytes = 0u64;

    for rel in bins {
        let p = out_dir.join(rel);
        let sz = fs::symlink_metadata(&p)
            .map_err(|e| format!("missing slim-radio artifact {}: {e}", p.display()))?
            .len();
        total_bytes += sz;
        let meta = inspect_elf_file(&p)?
            .ok_or_else(|| format!("{} is not an ELF32 binary", p.display()))?;
        if !meta.is_elf32_arm {
            return Err(format!("{} is not an ARMv7 ELF32 binary", p.display()));
        }
        let bad: Vec<&String> = meta
            .needed
            .iter()
            .filter(|d| forbidden.iter().any(|f| d.starts_with(f)))
            .collect();
        let max_g = meta.max_glibc.unwrap_or(GlibcVersion(0, 0, 0));
        report.push_str(&format!(
            "  {rel:44} {:7.1} KiB  max_glibc={max_g}  NEEDED={:?}\n",
            sz as f64 / 1024.0,
            meta.needed
        ));
        if !bad.is_empty() {
            return Err(format!("forbidden dependency in {rel}: {bad:?}"));
        }
        let is_openssh = rel.contains("/openssh/")
            || matches!(
                Path::new(rel).file_name().and_then(|s| s.to_str()),
                Some("sshd" | "ssh-keygen" | "scp")
            );
        let cap = if is_openssh {
            GlibcVersion(2, 36, 0)
        } else {
            GlibcVersion(2, 34, 0)
        };
        if max_g > cap {
            return Err(format!("{rel} requires GLIBC_{max_g} (> {cap})"));
        }
    }

    let dbus_meta = inspect_elf_file(&out_dir.join("lib/arm-linux-gnueabihf/libdbus-1.so.3"))?
        .ok_or_else(|| "libdbus-1.so.3 is not ELF32".to_string())?;
    if !dbus_meta.verdef.contains("LIBDBUS_1_3") {
        return Err("libdbus-1.so.3 missing LIBDBUS_1_3 VERDEF".to_string());
    }

    verify_wifi_radio_tokens(out_dir)?;
    verify_openssh_and_bluetooth_tokens(out_dir)?;

    report.push_str(&format!(
        "TOTAL SLIM RADIO/STA/OPENSSH BINARIES: {:.1} KiB ({:.2} MiB) (zero shared systemd/gcrypt/zstd/lz4/dw/libcrypto/libssl/PAM/zlib/libatomic/libnl-route)",
        total_bytes as f64 / 1024.0,
        total_bytes as f64 / 1_048_576.0
    ));
    Ok(report)
}
