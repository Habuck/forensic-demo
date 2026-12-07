#!/usr/bin/env python3
"""Chụp 1 ảnh camera trước (FaceTime) → JPEG."""
from __future__ import annotations

import os
import subprocess
import sys
from datetime import datetime
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
HELPER = ROOT / "tools" / "mac_front_cam"
SWIFT = ROOT / "tools" / "mac_front_cam.swift"


def capture(dest: Path | None = None) -> Path | None:
    dest = dest or Path(f"/tmp/dfir_front_{datetime.now():%Y%m%d_%H%M%S}.jpg")
    dest.parent.mkdir(parents=True, exist_ok=True)
    cmds: list[list[str]] = []
    if HELPER.is_file() and os.access(HELPER, os.X_OK):
        cmds.append([str(HELPER), str(dest)])
    if SWIFT.is_file():
        cmds.append(["/usr/bin/swift", str(SWIFT), str(dest)])
    if subprocess.call(["which", "imagesnap"], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL) == 0:
        cmds.append(["imagesnap", "-w", "1.6", str(dest)])

    for cmd in cmds:
        try:
            proc = subprocess.run(cmd, timeout=16, capture_output=True, text=True)
        except (subprocess.TimeoutExpired, FileNotFoundError, OSError):
            continue
        if proc.returncode == 0 and dest.is_file() and dest.stat().st_size > 800:
            return dest
    return dest if dest.is_file() and dest.stat().st_size > 800 else None


def to_png_preview(jpeg: Path, max_edge: int = 360) -> Path | None:
    png = jpeg.with_suffix(".png")
    try:
        proc = subprocess.run(
            ["sips", "-s", "format", "png", "-Z", str(max_edge), str(jpeg), "--out", str(png)],
            timeout=8,
            capture_output=True,
        )
    except (subprocess.TimeoutExpired, FileNotFoundError, OSError):
        return None
    if proc.returncode == 0 and png.is_file():
        return png
    return None


if __name__ == "__main__":
    out = Path(sys.argv[1]) if len(sys.argv) > 1 else None
    shot = capture(out)
    if not shot:
        print("FAIL", file=sys.stderr)
        raise SystemExit(1)
    print(shot)
