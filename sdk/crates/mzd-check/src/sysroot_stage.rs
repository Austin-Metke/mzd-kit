// SPDX-License-Identifier: GPL-3.0-or-later
//! Pure-Rust jailed sysroot STA staging, slim-radio verification, and footprint treemap
//! helpers for `mzd-check sysroot-closure`.

#![forbid(unsafe_code)]

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
#[cfg(unix)]
use std::os::unix::fs::{MetadataExt, PermissionsExt, symlink};
use std::path::{Component, Path, PathBuf};

/// Normalize lexical path components (`..`, `.`) without touching the filesystem.
pub(crate) fn lexical_normalize(path: &Path) -> PathBuf {
    let mut out = PathBuf::new();
    for comp in path.components() {
        match comp {
            Component::CurDir => {}
            Component::ParentDir => {
                out.pop();
            }
            other => out.push(other.as_os_str()),
        }
    }
    out
}

/// Resolve `rel_path` strictly inside `root_real` (following up to 16 relative or jailed-absolute
/// symlinks so absolute symlinks inside a Debian armhf sysroot never escape to the host OS).
pub(crate) fn resolve_jailed(root_real: &Path, rel_path: &Path) -> Option<PathBuf> {
    let stripped = rel_path.strip_prefix("/").unwrap_or(rel_path);
    let mut cur = lexical_normalize(&root_real.join(stripped));
    for _ in 0..16 {
        if !(cur == root_real || cur.starts_with(root_real)) {
            return None;
        }
        let meta = fs::symlink_metadata(&cur).ok()?;
        if !meta.file_type().is_symlink() {
            let real_cur = fs::canonicalize(&cur).ok()?;
            if (real_cur == root_real || real_cur.starts_with(root_real)) && real_cur.is_file() {
                return Some(real_cur);
            }
            return None;
        }
        let target = fs::read_link(&cur).ok()?;
        if target.is_absolute() {
            let t_rel = target.strip_prefix("/").unwrap_or(&target);
            cur = lexical_normalize(&root_real.join(t_rel));
        } else {
            let parent = cur.parent()?;
            cur = lexical_normalize(&parent.join(&target));
        }
    }
    None
}

pub(crate) fn copy_regular_with_mode(src: &Path, dst: &Path, mode: u32) -> Result<(), String> {
    if let Some(parent) = dst.parent() {
        fs::create_dir_all(parent).map_err(|e| format!("mkdir {}: {e}", parent.display()))?;
    }
    if fs::symlink_metadata(dst).is_ok() {
        fs::remove_file(dst).map_err(|e| format!("unlink {}: {e}", dst.display()))?;
    }
    fs::copy(src, dst).map_err(|e| format!("copy {} -> {}: {e}", src.display(), dst.display()))?;
    #[cfg(unix)]
    fs::set_permissions(dst, fs::Permissions::from_mode(mode))
        .map_err(|e| format!("chmod {:o} {}: {e}", mode, dst.display()))?;
    let _ = mode;
    Ok(())
}

/// Jailed Post-Drive STA + opt-in OpenSSH staging (`base-image-container-userspace.sh`).
fn stage_xtables_plugins(
    stage_dir: &Path,
    root_real: &Path,
    sysroot_dir: &Path,
) -> Result<usize, String> {
    let required_xt = [
        "libxt_standard.so",
        "libxt_conntrack.so",
        "libxt_state.so",
        "libxt_udp.so",
        "libxt_tcp.so",
    ];
    let xt_dst_dir = stage_dir.join("usr/lib/arm-linux-gnueabihf/xtables");
    fs::create_dir_all(&xt_dst_dir).map_err(|e| format!("mkdir {}: {e}", xt_dst_dir.display()))?;
    let mut staged_xt = 0usize;
    for fname in required_xt {
        let mut ok = false;
        for xt_rel_dir in [
            "usr/lib/arm-linux-gnueabihf/xtables",
            "lib/arm-linux-gnueabihf/xtables",
        ] {
            if let Some(resolved) =
                resolve_jailed(root_real, Path::new(&format!("{xt_rel_dir}/{fname}")))
            {
                let dst = xt_dst_dir.join(fname);
                copy_regular_with_mode(&resolved, &dst, 0o755)?;
                ok = true;
                break;
            }
        }
        if !ok {
            return Err(format!(
                "postdrive-sta requires xtables plugin {fname} in {}",
                sysroot_dir.display()
            ));
        }
        staged_xt += 1;
    }
    Ok(staged_xt)
}

pub fn stage_postdrive_sta(
    stage_dir: &Path,
    sysroot_dir: &Path,
    slim_radio: bool,
) -> Result<String, String> {
    let root_real = fs::canonicalize(sysroot_dir)
        .map_err(|e| format!("canonicalize {}: {e}", sysroot_dir.display()))?;

    let stage_file = |rel_src: &str, rel_dst: &str, mode: u32| -> Result<bool, String> {
        let Some(resolved) = resolve_jailed(&root_real, Path::new(rel_src)) else {
            return Ok(false);
        };
        let dst = stage_dir.join(rel_dst.trim_start_matches('/'));
        copy_regular_with_mode(&resolved, &dst, mode)?;
        Ok(true)
    };

    if !(stage_file("usr/bin/iw", "usr/bin/iw", 0o755)?
        || stage_file("usr/sbin/iw", "usr/bin/iw", 0o755)?)
    {
        return Err(format!(
            "postdrive-sta requires usr/bin/iw (or usr/sbin/iw) in {}",
            sysroot_dir.display()
        ));
    }

    if !slim_radio {
        for req in ["usr/sbin/wpa_supplicant", "usr/sbin/hostapd"] {
            if !stage_file(req, req, 0o755)? {
                return Err(format!(
                    "postdrive-sta (non-slim) requires {req} in {}",
                    sysroot_dir.display()
                ));
            }
        }
        for ssh_rel in [
            "usr/sbin/sshd",
            "usr/libexec/openssh/sshd-session",
            "usr/libexec/openssh/sshd-auth",
            "usr/libexec/openssh/sftp-server",
            "usr/bin/ssh-keygen",
            "usr/bin/scp",
        ] {
            stage_file(ssh_rel, ssh_rel, 0o755)?;
        }
    }

    let have_leg = stage_file(
        "usr/sbin/xtables-legacy-multi",
        "usr/sbin/xtables-legacy-multi",
        0o755,
    )? || stage_file(
        "sbin/xtables-legacy-multi",
        "usr/sbin/xtables-legacy-multi",
        0o755,
    )?;
    if !have_leg {
        return Err(format!(
            "postdrive-sta requires usr/sbin/xtables-legacy-multi in {}",
            sysroot_dir.display()
        ));
    }
    let sbin_dir = stage_dir.join("usr/sbin");
    fs::create_dir_all(&sbin_dir).map_err(|e| format!("mkdir {}: {e}", sbin_dir.display()))?;
    #[cfg(unix)]
    for link_name in ["iptables-legacy", "iptables"] {
        let lp = sbin_dir.join(link_name);
        if fs::symlink_metadata(&lp).is_ok() {
            fs::remove_file(&lp).map_err(|e| format!("unlink {}: {e}", lp.display()))?;
        }
        symlink("xtables-legacy-multi", &lp)
            .map_err(|e| format!("symlink {}: {e}", lp.display()))?;
    }

    let staged_xt = stage_xtables_plugins(stage_dir, &root_real, sysroot_dir)?;
    let ca_ok = resolve_jailed(&root_real, Path::new("etc/ssl/certs/ca-certificates.crt"))
        .as_deref()
        .and_then(|p| fs::metadata(p).ok())
        .is_some_and(|m| m.len() > 0);
    if !ca_ok {
        return Err(format!(
            "postdrive-sta requires non-empty etc/ssl/certs/ca-certificates.crt in {}",
            sysroot_dir.display()
        ));
    }
    stage_file(
        "etc/ssl/certs/ca-certificates.crt",
        "etc/ssl/certs/ca-certificates.crt",
        0o644,
    )?;

    let mut have_udhcpc = false;
    for udh_rel in [
        "usr/sbin/udhcpc",
        "sbin/udhcpc",
        "usr/bin/udhcpc",
        "bin/udhcpc",
    ] {
        if stage_file(udh_rel, "usr/sbin/udhcpc", 0o755)? {
            have_udhcpc = true;
            break;
        }
    }

    Ok(format!(
        "Staged lean Post-Drive STA tools (iptables_legacy={have_leg} xtables_plugins={staged_xt} sysroot_udhcpc={have_udhcpc})"
    ))
}

fn classify_bucket(rel: &str, fname: &str) -> &'static str {
    if rel.starts_with("usr/lib/arm-linux-gnueabihf/dri/")
        || [
            "libEGL",
            "libGLES",
            "libgbm",
            "libglapi",
            "libgallium",
            "libdrm",
            "libexpat",
        ]
        .iter()
        .any(|k| fname.contains(k))
    {
        "Mesa + DRM (etnaviv)"
    } else if fname == "mzdd" {
        "mzdd"
    } else if matches!(fname, "libcrypto.so.3" | "libssl.so.3") {
        "OpenSSL (crypto+ssl)"
    } else if matches!(fname, "hostapd" | "iw") || fname.starts_with("libnl-") {
        "Wi-Fi AP (hostapd+iw+libnl)"
    } else if matches!(
        fname,
        "wpa_supplicant"
            | "sshd"
            | "sshd-session"
            | "sshd-auth"
            | "ssh-keygen"
            | "sftp-server"
            | "scp"
            | "xtables-legacy-multi"
            | "ca-certificates.crt"
    ) || fname.starts_with("libxt_")
        || fname.starts_with("libip4tc")
        || fname.starts_with("libip6tc")
        || fname.starts_with("libxtables")
        || fname.starts_with("libcrypt.so")
    {
        "Post-Drive STA + SSH"
    } else if matches!(fname, "dbus-daemon" | "bluetoothd")
        || [
            "libdbus",
            "libglib",
            "libpcre2",
            "libsystemd",
            "libgcrypt",
            "libgpg-error",
            "libzstd",
            "liblz4",
            "libdw",
            "libelf",
            "libcap",
            "liblzma",
        ]
        .iter()
        .any(|k| fname.starts_with(k))
    {
        "BT + D-Bus (+transitive)"
    } else if fname.starts_with("libstdc++") {
        "libstdc++"
    } else if fname == "busybox" {
        "BusyBox"
    } else if matches!(
        fname,
        "mzd-carrier" | "mzd-boot" | "mzd-vpu" | "mzd-cam" | "mzd-persist" | "mzdctl" | "mzd-check"
    ) {
        "mzd-kit tools + daemons"
    } else if rel.starts_with("lib/firmware/") {
        "Firmware (WL1285/VPU/SDMA)"
    } else if matches!(fname, "amixer" | "aplay" | "arecord")
        || fname.starts_with("libasound")
        || rel.starts_with("usr/share/alsa")
    {
        "Audio (ALSA)"
    } else if [
        "libc.so",
        "libm.so",
        "ld-linux",
        "libgcc_s",
        "libnss_",
        "libresolv",
        "libpthread",
        "libdl",
        "librt",
    ]
    .iter()
    .any(|k| fname.starts_with(k))
    {
        "glibc + runtime"
    } else {
        "Other"
    }
}

fn walk_footprint(
    stage_root: &Path,
    cur: &Path,
    seen_inodes: &mut BTreeSet<(u64, u64)>,
    buckets: &mut BTreeMap<&'static str, u64>,
    top_files: &mut Vec<(u64, String)>,
) -> Result<(), String> {
    let entries = fs::read_dir(cur).map_err(|e| format!("read_dir {}: {e}", cur.display()))?;
    for entry in entries {
        let entry = entry.map_err(|e| format!("read_dir entry: {e}"))?;
        let p = entry.path();
        let meta = match fs::symlink_metadata(&p) {
            Ok(m) => m,
            Err(_) => continue,
        };
        if meta.file_type().is_symlink() {
            continue;
        }
        if meta.is_dir() {
            walk_footprint(stage_root, &p, seen_inodes, buckets, top_files)?;
        } else if meta.is_file() {
            #[cfg(unix)]
            {
                let ino = (meta.dev(), meta.ino());
                if !seen_inodes.insert(ino) {
                    continue;
                }
            }
            let sz = meta.len();
            let rel = p
                .strip_prefix(stage_root)
                .unwrap_or(&p)
                .to_string_lossy()
                .replace('\\', "/");
            let fname = entry.file_name().to_string_lossy().into_owned();
            *buckets.entry(classify_bucket(&rel, &fname)).or_insert(0) += sz;
            top_files.push((sz, rel));
        }
    }
    Ok(())
}

/// Emit the per-component footprint treemap (`base-image-container-verify.sh`).
pub fn render_footprint_treemap(
    stage_dir: &Path,
    image_path: &Path,
    initramfs_obj_path: &Path,
    zimage_dtb_path: &Path,
    fastboot_profile: bool,
) -> Result<String, String> {
    let img_sz = fs::metadata(image_path)
        .map_err(|e| format!("stat {}: {e}", image_path.display()))?
        .len();
    let ir_obj_sz = fs::metadata(initramfs_obj_path)
        .map(|m| m.len())
        .unwrap_or(0);
    let kern_raw = img_sz.saturating_sub(ir_obj_sz);
    let zimg_sz = fs::metadata(zimage_dtb_path)
        .map_err(|e| format!("stat {}: {e}", zimage_dtb_path.display()))?
        .len();

    let mut seen_inodes = BTreeSet::new();
    let mut buckets: BTreeMap<&'static str, u64> = BTreeMap::new();
    let mut top_files = Vec::new();
    walk_footprint(
        stage_dir,
        stage_dir,
        &mut seen_inodes,
        &mut buckets,
        &mut top_files,
    )?;

    let ir_raw: u64 = buckets.values().sum();
    let mut sorted_buckets: Vec<(&'static str, u64)> = buckets.into_iter().collect();
    sorted_buckets.sort_by(|a, b| b.1.cmp(&a.1).then_with(|| a.0.cmp(b.0)));
    top_files.sort_by(|a, b| b.0.cmp(&a.0).then_with(|| a.1.cmp(&b.1)));

    let (cap_mib, cap_label) = if fastboot_profile {
        (16.0f64, "Two-Stage/Live-USB kernel+DTB cap")
    } else {
        (64.0f64, "SD-only DDR3 staging cap")
    };
    let headroom = (cap_mib * 1_048_576.0 - zimg_sz as f64) / 1_048_576.0;

    let mut out = String::from("=== Phase 1.5 Per-Component Footprint Breakdown ===\n");
    out.push_str(&format!(
        "  Kernel raw (Image - initramfs):   {:6.2} MiB\n",
        kern_raw as f64 / 1_048_576.0
    ));
    out.push_str(&format!(
        "  Initramfs raw (unique inodes):    {:6.2} MiB\n",
        ir_raw as f64 / 1_048_576.0
    ));
    for (name, sz) in sorted_buckets {
        out.push_str(&format!(
            "    - {name:28}  {:6.2} MiB ({:7.1} KiB)\n",
            sz as f64 / 1_048_576.0,
            sz as f64 / 1024.0
        ));
    }
    out.push_str("  Top 10 largest initramfs files:\n");
    for (sz, rel) in top_files.iter().take(10) {
        out.push_str(&format!("    * {:7.1} KiB  {rel}\n", *sz as f64 / 1024.0));
    }
    out.push_str(&format!(
        "  FINAL zImage-dtb (compressed):    {:6.2} MiB  (vs {cap_mib:.2} MiB {cap_label}: headroom {headroom:+.2} MiB)",
        zimg_sz as f64 / 1_048_576.0
    ));
    Ok(out)
}
