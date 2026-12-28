#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
"""Offline regression tests for scripts/lib/{patch_base_cpio,check_structure}.py."""

from __future__ import annotations

import gzip
import io
import json
import os
import shutil
import struct
import sys
import tarfile
import tempfile
import unittest

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import check_structure as cs  # noqa: E402
import patch_base_cpio as pbc  # noqa: E402


def write_bytes(path: str, data: bytes) -> None:
    with open(path, "wb") as fh:
        fh.write(data)


def make_arm32_elf(tag: bytes) -> bytes:
    buf = bytearray(52 + 32 + len(tag))
    buf[0:4] = b"\x7fELF"
    buf[4] = 1
    buf[5] = 1
    buf[6] = 1
    struct.pack_into("<HHIIIIIHHH", buf, 16, 2, 40, 1, 0x10000, 52, 0, 0x05000400, 52, 32, 1)
    struct.pack_into("<8I", buf, 52, 1, 0, 0x10000, 0x10000, len(buf), len(buf), 5, 0x1000)
    buf[52 + 32 :] = tag
    return bytes(buf)


class PatchBaseCpioTests(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = tempfile.mkdtemp(prefix="mzd-patch-ut-")

    def tearDown(self) -> None:
        shutil.rmtree(self.tmp, ignore_errors=True)

    def _make_two_stage_base(self) -> str:
        ir_cpio = pbc.build_newc_cpio([
            pbc.CpioEntry(1, 0o040755, 0, 0, 2, 0, 0, 0, 0, 0, 0, "bin", b""),
            pbc.CpioEntry(2, 0o100755, 0, 0, 1, 0, 0, 0, 0, 0, 0, "bin/mzdd", make_arm32_elf(b"OLD_MZDD")),
            pbc.CpioEntry(3, 0o100755, 0, 0, 1, 0, 0, 0, 0, 0, 0, "bin/mzd-boot", make_arm32_elf(b"OLD_CLI")),
            pbc.CpioEntry(4, 0o100755, 0, 0, 1, 0, 0, 0, 0, 0, 0, "bin/option-a2-ffx00", make_arm32_elf(b"OLD_A2")),
        ])
        s2_cpio = gzip.compress(
            pbc.build_newc_cpio([
                pbc.CpioEntry(1, 0o100755, 0, 0, 1, 0, 0, 0, 0, 0, 0, "mzd-boot", make_arm32_elf(b"OLD_S2_A2")),
                pbc.CpioEntry(2, 0o040755, 0, 0, 2, 0, 0, 0, 0, 0, 0, "bin", b""),
                pbc.CpioEntry(3, 0o100755, 0, 0, 1, 0, 0, 0, 0, 0, 0, "bin/mzd-carrier", make_arm32_elf(b"OLD_CAR")),
            ]),
            mtime=0,
        )
        manifest = {
            "schema_version": 1,
            "components": {
                "initramfs": {"path": "initramfs/base.cpio", "bytes": len(ir_cpio), "sha256": pbc.sha256_bytes(ir_cpio)},
                "stage2_overlay": {"path": "stage2/stage2-overlay.cpio.gz", "bytes": len(s2_cpio), "sha256": pbc.sha256_bytes(s2_cpio)},
            },
        }
        members = {
            "initramfs/base.cpio": ir_cpio,
            "stage2/stage2-overlay.cpio.gz": s2_cpio,
            "manifest.json": (json.dumps(manifest, indent=2, sort_keys=True) + "\n").encode(),
        }
        base_tar = os.path.join(self.tmp, "base.tar")
        pbc.write_base_tar(base_tar, "mzd-kit-base-0.4.3", members)
        return base_tar

    def test_stage2_mzd_boot_uses_option_a2_never_mzd_boot_cli(self) -> None:
        base_tar = self._make_two_stage_base()
        new_cli = make_arm32_elf(b"NEW_MZD_BOOT_CLI")
        new_a2 = make_arm32_elf(b"NEW_OPTION_A2_PID1")

        # CLI-only bins dir must NEVER touch stage2-overlay /mzd-boot.
        bins_cli = os.path.join(self.tmp, "bins-cli")
        os.makedirs(bins_cli)
        write_bytes(os.path.join(bins_cli, "mzd-boot"), new_cli)
        out_cli = os.path.join(self.tmp, "out-cli.tar")
        self.assertEqual(pbc.patch_base_bundle(base_tar, bins_cli, None, out_cli), 0)
        _, m_cli = pbc.read_base_tar(out_cli)
        ir_cli = {e.raw_name: e.data for e in pbc.parse_newc_cpio(m_cli["initramfs/base.cpio"])}
        s2_cli = {e.raw_name: e.data for e in pbc.parse_newc_cpio(gzip.decompress(m_cli["stage2/stage2-overlay.cpio.gz"]))}
        self.assertEqual(ir_cli["bin/mzd-boot"], new_cli)
        self.assertTrue(s2_cli["mzd-boot"].endswith(b"OLD_S2_A2"))

        # Both mzd-boot + option-a2-ffx00: stage2 /mzd-boot gets option-a2-ffx00; initramfs bin/mzd-boot gets mzd-boot.
        bins_both = os.path.join(self.tmp, "bins-both")
        os.makedirs(bins_both)
        write_bytes(os.path.join(bins_both, "mzd-boot"), new_cli)
        write_bytes(os.path.join(bins_both, "option-a2-ffx00"), new_a2)
        out_both = os.path.join(self.tmp, "out-both.tar")
        self.assertEqual(pbc.patch_base_bundle(base_tar, bins_both, None, out_both), 0)
        _, m_both = pbc.read_base_tar(out_both)
        ir_both = {e.raw_name: e.data for e in pbc.parse_newc_cpio(m_both["initramfs/base.cpio"])}
        s2_both = {e.raw_name: e.data for e in pbc.parse_newc_cpio(gzip.decompress(m_both["stage2/stage2-overlay.cpio.gz"]))}
        self.assertEqual(ir_both["bin/mzd-boot"], new_cli)
        self.assertEqual(ir_both["bin/option-a2-ffx00"], new_a2)
        self.assertEqual(s2_both["mzd-boot"], new_a2)

    def test_anti_skew_refuses_mzdd_without_mzdctl(self) -> None:
        base_tar = self._make_two_stage_base()
        bins_skew = os.path.join(self.tmp, "bins-skew")
        os.makedirs(bins_skew)
        write_bytes(os.path.join(bins_skew, "mzdd"), make_arm32_elf(b"NEW_MZDD"))
        with self.assertRaisesRegex(ValueError, "ANTI-SKEW GUARDRAIL"):
            pbc.patch_base_bundle(base_tar, bins_skew, None, os.path.join(self.tmp, "out.tar"))

    def test_init_dir_stages_init_and_all_modular_sh_helpers(self) -> None:
        base_tar = self._make_two_stage_base()
        repo_root = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
        init_dir = os.path.join(repo_root, "bsp", "mazda-gen1", "init")
        expected_sh = sorted(
            name for name in os.listdir(init_dir) if name.endswith(".sh")
        )
        self.assertGreaterEqual(len(expected_sh), 20)
        self.assertIn("lib-identity.sh", expected_sh)
        self.assertIn("lib-boot-core.sh", expected_sh)
        self.assertIn("lib-runtime-boot.sh", expected_sh)
        self.assertIn("lib-diag-mount.sh", expected_sh)

        out_tar = os.path.join(self.tmp, "out-init.tar")
        self.assertEqual(pbc.patch_base_bundle(base_tar, None, init_dir, out_tar), 0)
        _, members = pbc.read_base_tar(out_tar)
        ir_map = {
            e.raw_name: (e.mode, e.data)
            for e in pbc.parse_newc_cpio(members["initramfs/base.cpio"])
        }
        self.assertIn("init", ir_map)
        self.assertEqual(ir_map["init"][0], 0o100755)
        for name in expected_sh:
            dst = f"etc/mzd/init/{name}"
            self.assertIn(dst, ir_map, f"missing staged init helper {dst}")
            self.assertEqual(ir_map[dst][0], 0o100755)
            with open(os.path.join(init_dir, name), "rb") as fh:
                self.assertEqual(ir_map[dst][1], fh.read())

        # Symlinked .sh in --init-dir must fail closed.
        bad_init = os.path.join(self.tmp, "bad-init")
        os.makedirs(bad_init)
        os.symlink("/etc/passwd", os.path.join(bad_init, "evil.sh"))
        with self.assertRaisesRegex(ValueError, "non-symlink"):
            pbc.patch_base_bundle(base_tar, None, bad_init, os.path.join(self.tmp, "bad.tar"))

    def test_read_base_tar_rejects_traversal_leading_slash_and_duplicates(self) -> None:
        cases = [
            [("/etc/passwd", b"x"), ("mzd-kit-base-0.4.3/manifest.json", b"{}")],
            [("mzd-kit-base-0.4.3/../evil", b"x"), ("mzd-kit-base-0.4.3/manifest.json", b"{}")],
            [("mzd-kit-base-0.4.3/a\\b", b"x"), ("mzd-kit-base-0.4.3/manifest.json", b"{}")],
            [("mzd-kit-base-0.4.3//manifest.json", b"{}")],
            [("mzd-kit-base-0.4.3/manifest.json", b"{}"), ("./mzd-kit-base-0.4.3/manifest.json", b"{}")],
        ]
        for idx, entries in enumerate(cases):
            tar_p = os.path.join(self.tmp, f"bad-{idx}.tar")
            with tarfile.open(tar_p, "w", format=tarfile.PAX_FORMAT) as tf:
                for name, data in entries:
                    ti = tarfile.TarInfo(name=name)
                    ti.size = len(data)
                    ti.mode = 0o644
                    tf.addfile(ti, io.BytesIO(data))
            with self.assertRaises(ValueError, msg=f"case {idx} should fail closed"):
                pbc.read_base_tar(tar_p)


class CheckStructureTests(unittest.TestCase):
    def test_cfg_test_field_never_swallows_subsequent_prod_fn(self) -> None:
        src = (
            "struct S {\n"
            "    #[cfg(test)]\n"
            "    a: Result<u32, u32>,\n"
            "    b: u32,\n"
            "}\n"
            "pub fn big_prod() {\n" + "    let _ = 1;\n" * 180 + "}\n" + "pub fn p() {}\n" * 450
        )
        m = cs.measure_rs_file(src)
        self.assertEqual(m.inline_test_loc, 2)
        self.assertGreaterEqual(m.prod_loc, 635)

        src_no_comma = (
            "struct S {\n"
            "    #[cfg(test)]\n"
            "    a: u32\n"
            "}\n"
            "pub fn big_prod() {\n" + "    let _ = 1;\n" * 180 + "}\n"
        )
        m2 = cs.measure_rs_file(src_no_comma)
        self.assertEqual(m2.inline_test_loc, 2)
        self.assertGreaterEqual(m2.prod_loc, 184)

    def test_cfg_test_generic_where_fn_counts_full_body(self) -> None:
        src = (
            "pub fn prod() {}\n"
            "#[cfg(test)]\n"
            "fn helper<T, U>(x: T) -> Result<(), u32>\n"
            "where\n"
            "    T: Copy,\n"
            "    U: Clone,\n"
            "{\n"
            "    let _ = x;\n"
            "    Ok(())\n"
            "}\n"
        )
        m = cs.measure_rs_file(src)
        self.assertEqual(m.prod_loc, 1)
        self.assertEqual(m.inline_test_loc, 9)

    def test_whitespace_inner_attrs_and_char_raw_string_lexer(self) -> None:
        src = r'''
pub fn f<'a>() -> char {
    let _ = '\'';
    let _ = b'"';
    let _ = '\\';
    let _ = br#"#[allow(clippy::too_many_lines)]"#;
    let _ = cr#"#![allow(warnings)]"#;
    '"'
}
# ! [allow(clippy::too_many_lines)]
#
![allow(warnings)]
#[cfg_attr(all(), allow(clippy::too_many_lines))]
pub fn g() {}
'''
        blankets, counts = cs.scan_lint_suppressions(src)
        self.assertEqual(len(blankets), 2)
        self.assertEqual(counts, {"clippy::too_many_lines": 1})


if __name__ == "__main__":
    unittest.main()
