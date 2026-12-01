"""Packaging tests for P5: PEP 427 platform wheels, CLI launcher, and Official MCP Registry `server.json`."""
from __future__ import annotations

import base64
import csv
import hashlib
import importlib.util
import io
import json
import os
import pathlib
import re
import stat
import struct
import subprocess
import sys
import tempfile
import textwrap
import tomllib
import unittest
from unittest import mock
import zipfile

HERE = pathlib.Path(__file__).resolve().parent
PKG_DIR = HERE.parent
REPO = HERE.parents[2]
sys.path.insert(0, str(PKG_DIR / "src"))

import yuce  # noqa: E402
from yuce import _cli  # noqa: E402


def _load_wheel_builder():
    spec = importlib.util.spec_from_file_location("build_python_wheel", REPO / "scripts" / "build_python_wheel.py")
    assert spec and spec.loader
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


class McpRegistryManifest(unittest.TestCase):
    def test_server_json_matches_2025_12_11_schema_and_readme_marker(self):
        srv = json.loads((REPO / "server.json").read_text(encoding="utf-8"))
        pyproject = tomllib.loads((PKG_DIR / "pyproject.toml").read_text(encoding="utf-8"))
        cargo_ver = re.search(r'^version = "(.+)"', (REPO / "Cargo.toml").read_text(encoding="utf-8"), re.M).group(1)
        readme = (PKG_DIR / "README.md").read_text(encoding="utf-8")

        self.assertEqual(srv["$schema"], "https://static.modelcontextprotocol.io/schemas/2025-12-11/server.schema.json")
        self.assertRegex(srv["name"], r"^[a-zA-Z0-9.-]+/[a-zA-Z0-9._-]+$")
        self.assertEqual(srv["name"], "io.github.OrganeticSphere/yuce")
        self.assertTrue(1 <= len(srv["description"]) <= 100, f"description length {len(srv['description'])} > 100")
        self.assertEqual(srv["version"], cargo_ver)
        self.assertEqual(srv["version"], pyproject["project"]["version"])
        self.assertEqual(srv["version"], yuce.__version__)
        self.assertEqual(srv["repository"]["source"], "github")
        self.assertTrue(srv["repository"]["url"].startswith("https://github.com/"))

        # PyPI ownership verification marker required by Official MCP Registry
        self.assertIn(f"mcp-name: {srv['name']}", readme)

        self.assertEqual(len(srv["packages"]), 1)
        pkg = srv["packages"][0]
        self.assertEqual(pkg["registryType"], "pypi")
        self.assertEqual(pkg["identifier"], pyproject["project"]["name"])
        self.assertEqual(pkg["version"], srv["version"])
        self.assertEqual(pkg["runtimeHint"], "uvx")
        self.assertEqual(pkg["transport"], {"type": "stdio"})

        args = pkg["packageArguments"]
        self.assertEqual(args[0], {"type": "positional", "value": "mcp"})
        self.assertEqual(args[1]["type"], "named")
        self.assertEqual(args[1]["name"], "--docs")
        self.assertEqual(args[1]["format"], "filepath")
        self.assertTrue(args[1]["isRequired"])
        self.assertEqual(args[2]["type"], "named")
        self.assertEqual(args[2]["name"], "--ask")
        self.assertEqual(args[2]["format"], "string")
        self.assertTrue(args[2]["isRequired"])

        # Both console_scripts exist so both `yuce` and `uvx organetic-yuce` work out of the box
        scripts = pyproject["project"]["scripts"]
        self.assertEqual(scripts["yuce"], "yuce._cli:main")
        self.assertEqual(scripts["organetic-yuce"], "yuce._cli:main")


def _make_minimal_elf64_with_glibc(versions: list[str]) -> bytes:
    """Build a minimal 64-bit little-endian ELF with .dynstr and SHT_GNU_verneed for GLIBC_* tests."""
    dynstr = bytearray(b"\x00libc.so.6\x00")
    name_offsets: list[int] = []
    for ver in versions:
        name_offsets.append(len(dynstr))
        dynstr.extend(ver.encode("ascii") + b"\x00")

    # Elf64_Verneed (16 bytes) + N * Elf64_Vernaux (16 bytes each)
    verneed = bytearray()
    if versions:
        verneed.extend(struct.pack("<HHIII", 1, len(versions), 1, 16, 0))
        for i, off in enumerate(name_offsets):
            nxt = 16 if i + 1 < len(versions) else 0
            verneed.extend(struct.pack("<IHHII", 0, 0, i + 2, off, nxt))

    # Layout: [0..64) Ehdr, [64..64+len(dynstr)) .dynstr, [verneed_off..) .gnu.version_r, [shoff..) 3 Shdrs
    dynstr_off = 64
    verneed_off = dynstr_off + len(dynstr)
    shoff = verneed_off + len(verneed)

    ehdr = bytearray(64)
    ehdr[0:16] = b"\x7fELF\x02\x01\x01" + b"\x00" * 9
    struct.pack_into("<HHIQQQIHHHHHH", ehdr, 16, 3, 62, 1, 0, 0, shoff, 0, 64, 0, 0, 64, 3, 0)

    sh_null = b"\x00" * 64
    sh_dynstr = struct.pack("<IIQQQQIIQQ", 0, 3, 0, 0, dynstr_off, len(dynstr), 0, 0, 1, 0)
    sh_verneed = struct.pack("<IIQQQQIIQQ", 0, 0x6FFFFFFE, 0, 0, verneed_off, len(verneed), 1, 0, 4, 0)
    return bytes(ehdr) + bytes(dynstr) + bytes(verneed) + sh_null + sh_dynstr + sh_verneed


class WheelBuilder(unittest.TestCase):
    def _verify_record(self, zf: zipfile.ZipFile, dist_info: str):
        rec_name = f"{dist_info}/RECORD"
        rows = list(csv.reader(io.StringIO(zf.read(rec_name).decode("utf-8"))))
        listed = {r[0]: (r[1], r[2]) for r in rows}
        self.assertEqual(set(listed), set(zf.namelist()))
        for name, (h, sz) in listed.items():
            if name == rec_name:
                self.assertEqual((h, sz), ("", ""))
                continue
            data = zf.read(name)
            want = "sha256=" + base64.urlsafe_b64encode(hashlib.sha256(data).digest()).rstrip(b"=").decode("ascii")
            self.assertEqual(h, want, name)
            self.assertEqual(sz, str(len(data)), name)

    def test_builds_valid_platform_and_pure_wheels_with_record_and_permissions(self):
        builder = _load_wheel_builder()
        ver = yuce.__version__
        dist_info = f"organetic_yuce-{ver}.dist-info"
        with tempfile.TemporaryDirectory(prefix="yuce_whl_test_") as tmp:
            out = pathlib.Path(tmp)
            dummy_win = out / "yuce.exe"
            dummy_win.write_bytes(b"MZ-fake-pe")
            dummy_unix = out / "yuce"
            dummy_unix.write_bytes(_make_minimal_elf64_with_glibc(["GLIBC_2.17", "GLIBC_2.34", "GLIBC_2.35"]))

            win_whl = builder.build_wheel(out, target="x86_64-pc-windows-msvc", binary=dummy_win)
            self.assertEqual(win_whl.name, f"organetic_yuce-{ver}-py3-none-win_amd64.whl")
            with zipfile.ZipFile(win_whl) as zf:
                names = set(zf.namelist())
                self.assertIn("yuce/bin/yuce.exe", names)
                self.assertIn("yuce/_cli.py", names)
                self.assertIn(f"{dist_info}/licenses/LICENSE", names)
                self.assertIn(f"{dist_info}/licenses/NOTICE", names)
                self.assertIn(f"{dist_info}/licenses/THIRD_PARTY_LICENSES.md", names)
                self.assertIn("Root-Is-Purelib: false", zf.read(f"{dist_info}/WHEEL").decode("utf-8"))
                self.assertIn("Tag: py3-none-win_amd64", zf.read(f"{dist_info}/WHEEL").decode("utf-8"))
                meta = zf.read(f"{dist_info}/METADATA").decode("utf-8")
                self.assertIn("mcp-name: io.github.OrganeticSphere/yuce", meta)
                ep = zf.read(f"{dist_info}/entry_points.txt").decode("utf-8")
                self.assertIn("yuce = yuce._cli:main", ep)
                self.assertIn("organetic-yuce = yuce._cli:main", ep)
                self._verify_record(zf, dist_info)

            lin_whl = builder.build_wheel(out, target="x86_64-unknown-linux-gnu", binary=dummy_unix)
            self.assertEqual(lin_whl.name, f"organetic_yuce-{ver}-py3-none-manylinux_2_35_x86_64.whl")
            with zipfile.ZipFile(lin_whl) as zf:
                info = zf.getinfo("yuce/bin/yuce")
                mode = stat.S_IMODE(info.external_attr >> 16)
                self.assertEqual(mode, 0o755, "POSIX wheel binary must carry 0o755 executable bit")
                self._verify_record(zf, dist_info)

            # ELF requiring GLIBC newer than manylinux_2_35 must be refused before creating a wheel.
            too_new_elf = out / "yuce_glibc236"
            too_new_elf.write_bytes(_make_minimal_elf64_with_glibc(["GLIBC_2.34", "GLIBC_2.36"]))
            with self.assertRaisesRegex(ValueError, "GLIBC_2.36.*manylinux_2_35_x86_64"):
                builder.build_wheel(out, target="x86_64-unknown-linux-gnu", binary=too_new_elf)

            pure_whl = builder.build_wheel(out, pure=True)
            self.assertEqual(pure_whl.name, f"organetic_yuce-{ver}-py3-none-any.whl")
            with zipfile.ZipFile(pure_whl) as zf:
                self.assertNotIn("yuce/bin/yuce", zf.namelist())
                self.assertNotIn("yuce/bin/yuce.exe", zf.namelist())
                self.assertIn("Root-Is-Purelib: true", zf.read(f"{dist_info}/WHEEL").decode("utf-8"))
                self._verify_record(zf, dist_info)

    def test_cli_returns_exit_2_when_no_binary_is_bundled(self):
        old = os.environ.pop("YUCE_BIN", None)
        try:
            self.assertIsNone(_cli.binary_path())
            buf = io.StringIO()
            old_err = sys.stderr
            sys.stderr = buf
            try:
                rc = _cli.main(["--version"])
            finally:
                sys.stderr = old_err
            self.assertEqual(rc, 2)
            self.assertIn("no bundled `yuce` binary", buf.getvalue())
        finally:
            if old is not None:
                os.environ["YUCE_BIN"] = old

    def test_windows_wrapper_ctrl_c_exits_130_quietly(self):
        class FakeProc:
            def __init__(self):
                self.terminated = False

            def wait(self, timeout=None):
                raise KeyboardInterrupt()

            def terminate(self):
                self.terminated = True

        fake = FakeProc()
        buf = io.StringIO()
        with (
            mock.patch.object(_cli, "binary_path", return_value=pathlib.Path("yuce.exe")),
            mock.patch.object(_cli.os, "name", "nt"),
            mock.patch.object(_cli.subprocess, "Popen", return_value=fake),
            mock.patch.object(_cli.sys, "stderr", buf),
        ):
            rc = _cli.main(["--version"])
        self.assertEqual(rc, 130)
        self.assertEqual(buf.getvalue(), "")
        self.assertTrue(fake.terminated)


class PublishWorkflowGuard(unittest.TestCase):
    def test_publish_workflow_blocks_untagged_runs_and_pins_platform_targets(self):
        pub_text = (REPO / ".github" / "workflows" / "publish-python.yml").read_text(encoding="utf-8")
        rel_text = (REPO / ".github" / "workflows" / "release-build.yml").read_text(encoding="utf-8")
        builder = _load_wheel_builder()
        ver = yuce.__version__

        # PR83-P2-2: the weakened conditional tag check must be gone and `publish` job itself must require a v* tag.
        self.assertNotIn("if tag.startswith('v'):", pub_text)
        pub_job = pub_text.split("\n  publish:\n", 1)[1]
        pub_if = re.search(r"^\s+if:\s*(.+)$", pub_job, re.M)
        self.assertIsNotNone(pub_if)
        cond = pub_if.group(1)
        self.assertIn("github.repository == 'OrganeticSphere/yuce'", cond)
        self.assertIn("github.ref_type == 'tag'", cond)
        self.assertIn("startsWith(github.ref, 'refs/tags/v')", cond)

        # Extract the exact inline Python check from check-version and execute it against branch/tag cases.
        m = re.search(r'python -I -c "\n(.*?)\n\s*"', pub_text, re.S)
        self.assertIsNotNone(m, "could not extract inline check-version python snippet from publish-python.yml")
        script = textwrap.dedent(m.group(1)).replace('\\"', '"')

        def run_check(ref_type: str, ref_name: str) -> subprocess.CompletedProcess[str]:
            env = {k: v for k, v in os.environ.items() if k not in ("GITHUB_REF_TYPE", "GITHUB_REF_NAME")}
            env["GITHUB_REF_TYPE"] = ref_type
            env["GITHUB_REF_NAME"] = ref_name
            return subprocess.run([sys.executable, "-I", "-c", script], cwd=REPO, env=env, capture_output=True, text=True)

        ok = run_check("tag", f"v{ver}")
        self.assertEqual(ok.returncode, 0, ok.stderr)
        self.assertIn(f"Version aligned: {ver}", ok.stdout)

        for ref_type, ref_name in [
            ("branch", "main"),
            ("branch", f"v{ver}"),
            ("tag", "v9.9.9"),
            ("tag", ver),
            ("", "main"),
        ]:
            bad = run_check(ref_type, ref_name)
            self.assertNotEqual(bad.returncode, 0, f"expected refusal for ({ref_type!r}, {ref_name!r})")

        # P3-1 & P3-2: both workflows verify GLIBC on Linux and pin MACOSX_DEPLOYMENT_TARGET matching TARGET_MAP.
        arm_tag = builder.TARGET_MAP["aarch64-apple-darwin"][0]
        x64_tag = builder.TARGET_MAP["x86_64-apple-darwin"][0]
        lin_tag = builder.TARGET_MAP["x86_64-unknown-linux-gnu"][0]
        self.assertEqual(arm_tag, "macosx_11_0_arm64")
        self.assertEqual(x64_tag, "macosx_10_12_x86_64")
        self.assertEqual(lin_tag, "manylinux_2_35_x86_64")
        for name, wf in [("publish-python.yml", pub_text), ("release-build.yml", rel_text)]:
            self.assertIn("MACOSX_DEPLOYMENT_TARGET=11.0", wf, name)
            self.assertIn("MACOSX_DEPLOYMENT_TARGET=10.12", wf, name)
            self.assertIn("readelf --version-info", wf, name)
        self.assertIn(f"-{lin_tag}.whl", pub_text)


if __name__ == "__main__":
    unittest.main()
