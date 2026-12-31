// SPDX-License-Identifier: GPL-3.0-or-later
//! Pure-Rust safety gate subcommands (`cargo xtask gate <subcommand>`).

#![forbid(unsafe_code)]

pub(crate) mod cargo_lock;
pub(crate) mod pid1_audit;
pub(crate) mod seam_contract;
pub(crate) mod zero_python;
pub(crate) mod zimage_initrd;

use std::path::Path;
use std::process::ExitCode;

pub(crate) fn run_gate_cli(args: &[String]) -> ExitCode {
    match args {
        [sub, dir] if sub == "pid1-audit" && !dir.is_empty() => {
            let (rc, lines) = pid1_audit::audit_pid1_helper(Path::new(dir));
            for line in lines {
                println!("{line}");
            }
            ExitCode::from(rc)
        }
        [sub, mode, lock_path]
            if sub == "cargo-lock"
                && matches!(mode.as_str(), "boot" | "layer1")
                && !lock_path.is_empty() =>
        {
            let p = Path::new(lock_path);
            let (rc, msg) = if mode == "boot" {
                cargo_lock::audit_boot_closure(p)
            } else {
                cargo_lock::audit_layer1_zero_serde(p)
            };
            println!("{msg}");
            ExitCode::from(rc)
        }
        [sub, root] if sub == "seam-contract" && !root.is_empty() => {
            let (rc, lines) = seam_contract::audit_seam_contract(Path::new(root));
            for line in lines {
                println!("{line}");
            }
            ExitCode::from(rc)
        }
        [sub, mode, path]
            if sub == "zimage-initrd"
                && matches!(mode.as_str(), "zimage" | "initrd")
                && !path.is_empty() =>
        {
            let (rc, msg) = if mode == "zimage" {
                zimage_initrd::audit_zimage(Path::new(path))
            } else {
                zimage_initrd::audit_initrd(Path::new(path), None)
            };
            println!("{msg}");
            ExitCode::from(rc)
        }
        [sub, mode, path, zimg]
            if sub == "zimage-initrd" && mode == "initrd" && !path.is_empty() =>
        {
            let zopt = (!zimg.is_empty()).then(|| Path::new(zimg));
            let (rc, msg) = zimage_initrd::audit_initrd(Path::new(path), zopt);
            println!("{msg}");
            ExitCode::from(rc)
        }
        [sub, root] if sub == "zero-python" && !root.is_empty() => {
            let (rc, lines) = zero_python::audit_zero_python(Path::new(root));
            for line in lines {
                println!("{line}");
            }
            ExitCode::from(rc)
        }
        _ => {
            eprintln!(
                "Usage:\n  \
                 cargo xtask gate pid1-audit <DIR>\n  \
                 cargo xtask gate cargo-lock <boot|layer1> <Cargo.lock>\n  \
                 cargo xtask gate seam-contract <REPO_ROOT>\n  \
                 cargo xtask gate zimage-initrd <zimage|initrd> <PATH> [ZIMAGE_PATH]\n  \
                 cargo xtask gate zero-python <REPO_ROOT>"
            );
            ExitCode::from(2)
        }
    }
}
