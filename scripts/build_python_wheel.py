"""Build PEP 427 wheels for `organetic-yuce` (with a bundled native `yuce` binary or pure-Python fallback).

Standard library only (Python 3.11+ `tomllib`, `zipfile`, `hashlib`, `base64`): no third-party build backend
or Rust/Python bridge dependency required. Reuses the exact Rust release binary built for each platform so
`pip install organetic-yuce` and `uvx organetic-yuce` install both the `yuce` MCP server/CLI and the client.

Usage:
  python -I scripts/build_python_wheel.py --target x86_64-pc-windows-msvc --binary target/release/yuce.exe --out dist
  python -I scripts/build_python_wheel.py --pure --out dist
"""
from __future__ import annotations

import argparse
import base64
import csv
import hashlib
import io
import pathlib
import re
import stat
import struct
import sys
import tomllib
import zipfile

REPO_ROOT = pathlib.Path(__file__).resolve().parent.parent
PKG_DIR = REPO_ROOT / "clients" / "python"
SRC_DIR = PKG_DIR / "src" / "yuce"

# Rust target triple -> (PEP 425 platform tag, binary filename inside yuce/bin/, is_posix_exec)
# Linux wheels are built on ubuntu-22.04 (glibc 2.35) and verified against their ELF GLIBC_* symbols.
# macOS targets pin MACOSX_DEPLOYMENT_TARGET to 11.0 (arm64) and 10.12 (x86_64) in CI to match these tags.
TARGET_MAP: dict[str, tuple[str, str, bool]] = {
    "x86_64-pc-windows-msvc": ("win_amd64", "yuce.exe", False),
    "x86_64-unknown-linux-gnu": ("manylinux_2_35_x86_64", "yuce", True),
    "aarch64-apple-darwin": ("macosx_11_0_arm64", "yuce", True),
    "x86_64-apple-darwin": ("macosx_10_12_x86_64", "yuce", True),
}

ZIP_TIME = (2026, 1, 1, 0, 0, 0)
SHT_GNU_VERNEED = 0x6FFFFFFE
GLIBC_VER_RE = re.compile(r"^GLIBC_(\d+(?:\.\d+)+)$")
MANYLINUX_TAG_RE = re.compile(r"^manylinux_(\d+)_(\d+)_")


def read_elf_glibc_versions(binary: pathlib.Path) -> list[tuple[int, ...]]:
    """Parse required GLIBC_* version symbols from a 64-bit little-endian ELF binary (SHT_GNU_verneed)."""
    data = binary.read_bytes()
    if len(data) < 64 or data[:4] != b"\x7fELF":
        raise ValueError(f"{binary}: not an ELF binary")
    ei_class, ei_data = data[4], data[5]
    if ei_class != 2 or ei_data != 1:
        raise ValueError(f"{binary}: expected 64-bit little-endian ELF (class={ei_class}, data={ei_data})")
    e_shoff = struct.unpack_from("<Q", data, 40)[0]
    e_shentsize, e_shnum = struct.unpack_from("<HH", data, 58)
    if e_shoff == 0 or e_shnum == 0 or e_shentsize < 64:
        raise ValueError(f"{binary}: ELF has no valid section header table")
    if e_shoff + e_shnum * e_shentsize > len(data):
        raise ValueError(f"{binary}: ELF section header table extends past EOF")

    sections: list[tuple[int, int, int, int]] = []
    for idx in range(e_shnum):
        off = e_shoff + idx * e_shentsize
        sh_type = struct.unpack_from("<I", data, off + 4)[0]
        sh_offset, sh_size = struct.unpack_from("<QQ", data, off + 24)
        sh_link = struct.unpack_from("<I", data, off + 40)[0]
        sections.append((sh_type, sh_offset, sh_size, sh_link))

    versions: set[tuple[int, ...]] = set()
    for sh_type, sh_offset, sh_size, sh_link in sections:
        if sh_type != SHT_GNU_VERNEED:
            continue
        if sh_link >= len(sections):
            raise ValueError(f"{binary}: invalid sh_link {sh_link} for SHT_GNU_verneed")
        _, str_off, str_size, _ = sections[sh_link]
        dynstr = data[str_off : str_off + str_size]
        pos = sh_offset
        end = sh_offset + sh_size
        if end > len(data):
            raise ValueError(f"{binary}: SHT_GNU_verneed extends past EOF")
        while pos + 16 <= end:
            _vn_version, vn_cnt, _vn_file, vn_aux, vn_next = struct.unpack_from("<HHIII", data, pos)
            aux_pos = pos + vn_aux
            for _ in range(vn_cnt):
                if aux_pos + 16 > end:
                    raise ValueError(f"{binary}: Elf64_Vernaux extends past SHT_GNU_verneed")
                _vna_hash, _vna_flags, _vna_other, vna_name, vna_next = struct.unpack_from("<IHHII", data, aux_pos)
                if vna_name < len(dynstr):
                    nul = dynstr.find(b"\x00", vna_name)
                    raw_name = dynstr[vna_name:] if nul == -1 else dynstr[vna_name:nul]
                    name = raw_name.decode("ascii", errors="ignore")
                    m = GLIBC_VER_RE.match(name)
                    if m:
                        versions.add(tuple(int(part) for part in m.group(1).split(".")))
                if vna_next == 0:
                    break
                aux_pos += vna_next
            if vn_next == 0:
                break
            pos += vn_next
    return sorted(versions)


def verify_linux_glibc_tag(binary: pathlib.Path, plat_tag: str) -> tuple[int, ...] | None:
    """Verify every GLIBC_* requirement of a Linux ELF fits within its PEP 600 manylinux_X_Y tag."""
    m = MANYLINUX_TAG_RE.match(plat_tag)
    if not m:
        return None
    tag_limit = (int(m.group(1)), int(m.group(2)))
    versions = read_elf_glibc_versions(binary)
    if not versions:
        return None
    max_ver = max(versions)
    # Pad tuples to compare (2, 35, 1) > (2, 35, 0) accurately.
    width = max(len(max_ver), len(tag_limit))
    padded_max = max_ver + (0,) * (width - len(max_ver))
    padded_lim = tag_limit + (0,) * (width - len(tag_limit))
    if padded_max > padded_lim:
        got = ".".join(str(x) for x in max_ver)
        lim = ".".join(str(x) for x in tag_limit)
        raise ValueError(f"{binary} requires GLIBC_{got}, which exceeds wheel tag {plat_tag} (limit GLIBC_{lim})")
    return max_ver


def _record_hash(data: bytes) -> str:
    digest = hashlib.sha256(data).digest()
    return "sha256=" + base64.urlsafe_b64encode(digest).rstrip(b"=").decode("ascii")


def _build_metadata(pyproject: dict, readme_text: str, license_files: list[str]) -> bytes:
    proj = pyproject["project"]
    lines = [
        "Metadata-Version: 2.4",
        f"Name: {proj['name']}",
        f"Version: {proj['version']}",
        f"Summary: {proj['description']}",
    ]
    for author in proj.get("authors", []):
        name = author.get("name", "")
        email = author.get("email", "")
        if name and email:
            lines.append(f"Author-email: {name} <{email}>")
        elif email:
            lines.append(f"Author-email: {email}")
        elif name:
            lines.append(f"Author: {name}")
    if "license" in proj and isinstance(proj["license"], str):
        lines.append(f"License-Expression: {proj['license']}")
    for lf in license_files:
        lines.append(f"License-File: {lf}")
    for label, url in proj.get("urls", {}).items():
        lines.append(f"Project-URL: {label}, {url}")
    if "requires-python" in proj:
        lines.append(f"Requires-Python: {proj['requires-python']}")
    lines.append("Description-Content-Type: text/markdown")
    header = "\n".join(lines) + "\n\n"
    return (header + readme_text.replace("\r\n", "\n")).encode("utf-8")


def _build_entry_points(pyproject: dict) -> bytes:
    scripts = pyproject["project"].get("scripts", {})
    lines = ["[console_scripts]"]
    for name in sorted(scripts):
        lines.append(f"{name} = {scripts[name]}")
    return ("\n".join(lines) + "\n").encode("utf-8")


def _build_wheel_file(tag: str, pure: bool) -> bytes:
    return (
        "Wheel-Version: 1.0\n"
        "Generator: organetic-yuce-wheel-builder\n"
        f"Root-Is-Purelib: {'true' if pure else 'false'}\n"
        f"Tag: {tag}\n"
    ).encode("utf-8")


def build_wheel(out_dir: pathlib.Path, target: str | None = None, binary: pathlib.Path | None = None, pure: bool = False) -> pathlib.Path:
    if pure and (target or binary):
        raise ValueError("--pure cannot be combined with --target or --binary")
    if not pure and (not target or not binary):
        raise ValueError("specify either --pure or both --target and --binary")
    if not pure:
        assert target is not None and binary is not None
        if target not in TARGET_MAP:
            raise ValueError(f"unsupported target '{target}'; expected one of {sorted(TARGET_MAP)}")
        if not binary.is_file():
            raise FileNotFoundError(f"binary not found: {binary}")
        plat_tag, bin_name, is_posix = TARGET_MAP[target]
        if plat_tag.startswith("manylinux_"):
            verify_linux_glibc_tag(binary, plat_tag)
        wheel_tag = f"py3-none-{plat_tag}"
    else:
        plat_tag, bin_name, is_posix = "any", "", False
        wheel_tag = "py3-none-any"

    pyproject = tomllib.loads((PKG_DIR / "pyproject.toml").read_text(encoding="utf-8"))
    readme_text = (PKG_DIR / "README.md").read_text(encoding="utf-8")
    name_norm = pyproject["project"]["name"].replace("-", "_")
    version = pyproject["project"]["version"]
    dist_info = f"{name_norm}-{version}.dist-info"

    # Collect license files (include NOTICE and THIRD_PARTY_LICENSES.md when bundling the compiled Rust binary).
    licenses: list[tuple[str, bytes]] = [("LICENSE", (PKG_DIR / "LICENSE").read_bytes())]
    if not pure:
        for extra in ("NOTICE", "THIRD_PARTY_LICENSES.md"):
            p = REPO_ROOT / extra
            if p.is_file():
                licenses.append((extra, p.read_bytes()))

    entries: list[tuple[str, bytes, int]] = []
    # 1. Python package sources
    for py_file in sorted(SRC_DIR.glob("*.py")):
        entries.append((f"yuce/{py_file.name}", py_file.read_bytes(), 0o644))

    # 2. Bundled native binary (platform wheels only)
    if not pure:
        assert binary is not None
        mode = 0o755 if is_posix else 0o644
        entries.append((f"yuce/bin/{bin_name}", binary.read_bytes(), mode))

    # 3. dist-info metadata, wheel header, console_scripts entry points, and license files
    entries.append((f"{dist_info}/METADATA", _build_metadata(pyproject, readme_text, [name for name, _ in licenses]), 0o644))
    entries.append((f"{dist_info}/WHEEL", _build_wheel_file(wheel_tag, pure), 0o644))
    entries.append((f"{dist_info}/entry_points.txt", _build_entry_points(pyproject), 0o644))
    for lic_name, lic_bytes in licenses:
        entries.append((f"{dist_info}/licenses/{lic_name}", lic_bytes, 0o644))

    entries.sort(key=lambda item: item[0])

    # 4. RECORD (PEP 427)
    record_buf = io.StringIO(newline="")
    writer = csv.writer(record_buf, lineterminator="\n")
    for arcname, data, _ in entries:
        writer.writerow([arcname, _record_hash(data), str(len(data))])
    record_path = f"{dist_info}/RECORD"
    writer.writerow([record_path, "", ""])
    record_bytes = record_buf.getvalue().encode("utf-8")

    out_dir.mkdir(parents=True, exist_ok=True)
    wheel_path = out_dir / f"{name_norm}-{version}-{wheel_tag}.whl"
    with zipfile.ZipFile(wheel_path, "w", compression=zipfile.ZIP_DEFLATED, compresslevel=9) as zf:
        for arcname, data, mode in entries + [(record_path, record_bytes, 0o644)]:
            info = zipfile.ZipInfo(arcname, date_time=ZIP_TIME)
            info.compress_type = zipfile.ZIP_DEFLATED
            info.create_system = 3  # Unix permissions respected by pip/uv/installer on POSIX
            info.external_attr = (stat.S_IFREG | mode) << 16
            zf.writestr(info, data)
    return wheel_path


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Build PEP 427 wheel for organetic-yuce")
    parser.add_argument("--target", choices=sorted(TARGET_MAP), help="Rust target triple for a platform wheel")
    parser.add_argument("--binary", type=pathlib.Path, help="Path to compiled yuce executable for --target")
    parser.add_argument("--pure", action="store_true", help="Build pure-Python fallback wheel (py3-none-any)")
    parser.add_argument("--out", type=pathlib.Path, required=True, help="Output directory for the .whl file")
    args = parser.parse_args(argv)
    wheel = build_wheel(args.out, target=args.target, binary=args.binary, pure=args.pure)
    digest = hashlib.sha256(wheel.read_bytes()).hexdigest()
    print(f"Built {wheel} ({wheel.stat().st_size} bytes, sha256={digest})")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
