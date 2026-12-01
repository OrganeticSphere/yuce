"""Launcher for the bundled `yuce` audit server and CLI executable. Standard library only."""
from __future__ import annotations

import os
import pathlib
import subprocess
import sys


def binary_name() -> str:
    return "yuce.exe" if os.name == "nt" else "yuce"


def binary_path() -> pathlib.Path | None:
    """Return the path to the `yuce` executable bundled in this wheel, or from `YUCE_BIN`."""
    override = os.environ.get("YUCE_BIN")
    if override:
        candidate = pathlib.Path(override)
        return candidate if candidate.is_file() else None
    bundled = pathlib.Path(__file__).resolve().parent / "bin" / binary_name()
    return bundled if bundled.is_file() else None


def main(argv: list[str] | None = None) -> int:
    args = list(sys.argv[1:] if argv is None else argv)
    exe = binary_path()
    if exe is None:
        sys.stderr.write(
            "organetic-yuce: no bundled `yuce` binary is installed for this platform.\n"
            "Prebuilt wheels with the server are published for Windows x86_64, Linux x86_64 (glibc >= 2.35), "
            "and macOS (arm64, x86_64). On other platforms, download a release archive from "
            "https://github.com/OrganeticSphere/yuce/releases or set YUCE_BIN to your `yuce` binary.\n"
        )
        return 2
    if os.name != "nt":
        os.execv(str(exe), [str(exe), *args])
    proc = subprocess.Popen([str(exe), *args])
    try:
        return proc.wait()
    except KeyboardInterrupt:
        try:
            proc.wait(timeout=2)
        except (KeyboardInterrupt, subprocess.TimeoutExpired):
            proc.terminate()
        return 130


if __name__ == "__main__":
    raise SystemExit(main())
