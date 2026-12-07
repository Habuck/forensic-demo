#!/usr/bin/env python3
"""Phát hiện Word sửa / Save As / nén file .docx đã gài canary."""
from __future__ import annotations

import argparse
import hashlib
import os
import sys
import time
import zipfile
from dataclasses import dataclass
from io import BytesIO
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))

from docx_canary import (  # noqa: E402
    COVER_MARK,
    COVER_MARK_LEGACY,
    _has_cover_mark,
    _read_doc_xml,
    decode_from_bytes,
)

SKIP_DIR_NAMES = {
    ".git",
    ".svn",
    "__pycache__",
    "node_modules",
    "snapshot_vault_ro",
    "hosphapy",
}
SKIP_ZIP_NAMES = {"ev-002_data_personal.zip"}
DOCX_LIKE = {".docx", ".pages"}
ZIP_LIKE = {".zip"}


@dataclass
class Hit:
    kind: str
    path: Path
    detail: str

    @property
    def key(self) -> str:
        try:
            return str(self.path.resolve())
        except OSError:
            return str(self.path)


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as fh:
        for chunk in iter(lambda: fh.read(1024 * 1024), b""):
            h.update(chunk)
    return h.hexdigest()


def is_protected(path: Path) -> bool:
    try:
        return _has_cover_mark(_read_doc_xml(path).decode("utf-8", "ignore"))
    except Exception:
        return False


def canary_tag(path: Path) -> str:
    try:
        return decode_from_bytes(_read_doc_xml(path))
    except Exception:
        return ""


def is_drive_path(path: Path) -> bool:
    text = str(path).lower()
    return any(
        key in text
        for key in (
            "googledrive",
            "google drive",
            "cloudstorage/googledrive",
            "com.google.drivefs",
            "onedrive",
        )
    )


def watch_roots(file_path: Path) -> list[Path]:
    home = Path.home()
    roots: list[Path] = [file_path.parent]
    extras = [
        home / "Desktop",
        home / "Downloads",
        home / "Documents",
        home / "Library" / "Mobile Documents" / "com~apple~CloudDocs",
        home / "Library" / "Containers" / "com.microsoft.Word" / "Data" / "Documents",
        home / "Library" / "Containers" / "com.microsoft.Word" / "Data" / "tmp",
        home
        / "Library"
        / "Containers"
        / "com.microsoft.Word"
        / "Data"
        / "Library"
        / "Preferences"
        / "AutoRecovery",
        home / "Library" / "CloudStorage",
    ]
    seen: set[str] = set()
    out: list[Path] = []
    for extra in roots + extras:
        try:
            if not extra.is_dir():
                continue
            key = str(extra.resolve())
        except OSError:
            continue
        if key in seen:
            continue
        seen.add(key)
        out.append(extra)
    return out


def _should_skip_dir(path: Path, origin_parent: Path) -> bool:
    name = path.name.lower()
    if name in SKIP_DIR_NAMES:
        return True
    if name.startswith(".") and path != origin_parent:
        return True
    return False


def _is_lock_or_junk(path: Path) -> bool:
    name = path.name
    if name.startswith("~$") or name.startswith(".~"):
        return True
    if name.endswith(".bak") or name.endswith(".audit.log"):
        return True
    if name.startswith("EV-002_") or name.lower() in SKIP_ZIP_NAMES:
        return True
    return False


def iter_candidates(roots: list[Path], origin: Path, max_files: int = 280) -> list[Path]:
    found: list[Path] = []
    seen: set[str] = set()
    try:
        origin_parent = origin.parent.resolve()
    except OSError:
        origin_parent = origin.parent

    def add(path: Path) -> None:
        if len(found) >= max_files:
            return
        if _is_lock_or_junk(path):
            return
        suf = path.suffix.lower()
        if suf not in DOCX_LIKE | ZIP_LIKE:
            return
        try:
            key = str(path.resolve())
        except OSError:
            return
        if key in seen:
            return
        seen.add(key)
        found.append(path)

    for root in roots:
        try:
            root_res = root.resolve()
        except OSError:
            continue
        # CloudStorage: one extra level of provider folders
        depth_limit = 3 if "CloudStorage" in str(root) or "com.microsoft.Word" in str(root) else 2
        stack: list[tuple[Path, int]] = [(root_res, 0)]
        while stack and len(found) < max_files:
            current, depth = stack.pop()
            try:
                entries = list(current.iterdir())
            except OSError:
                continue
            for p in entries:
                if p.is_file():
                    add(p)
                    continue
                if not p.is_dir() or depth >= depth_limit:
                    continue
                if _should_skip_dir(p, origin_parent):
                    continue
                stack.append((p, depth + 1))
    return found


def zip_contains_protected(zip_path: Path, docx_name: str) -> bool:
    try:
        if zip_path.stat().st_size > 80 * 1024 * 1024:
            return False
        with zipfile.ZipFile(zip_path, "r") as zf:
            want = docx_name.lower()
            for name in zf.namelist():
                base = Path(name).name.lower()
                if base == want or base.rstrip("/") == want:
                    return True
                if base.endswith(".docx"):
                    try:
                        inner = zf.read(name)
                        with zipfile.ZipFile(BytesIO(inner), "r") as doc:
                            xml = doc.read("word/document.xml").decode("utf-8", "ignore")
                        if COVER_MARK in xml or COVER_MARK_LEGACY in xml:
                            return True
                    except Exception:
                        continue
    except (zipfile.BadZipFile, OSError):
        return False
    return False


def zip_looks_like_exfil(zip_path: Path, docx_path: Path) -> bool:
    zname = zip_path.name.lower()
    docx_name = docx_path.name.lower()
    stem = docx_path.stem.lower()
    if docx_name in zname:
        return True
    if len(stem) >= 4 and stem in zname:
        return True
    return zip_contains_protected(zip_path, docx_path.name)


def docx_is_copy_of_protected(path: Path, original: Path) -> bool:
    try:
        if path.resolve() == original.resolve():
            return False
    except OSError:
        return False
    if _is_lock_or_junk(path):
        return False
    tag_orig = canary_tag(original)
    tag_copy = canary_tag(path)
    if tag_orig and tag_copy and tag_orig == tag_copy:
        return True
    stem = original.stem.lower()
    if tag_orig and tag_copy and stem and stem in path.stem.lower() and stem in tag_copy.lower():
        return True
    return False


def _is_recent(path: Path, mtime: float, since: float, now: float) -> bool:
    if mtime >= since - 2:
        return True
    text = str(path).lower()
    if any(key in text for key in ("com.microsoft.word", "autorecovery", "cloudstorage")):
        return (now - mtime) <= 8 * 60
    return False


def check(
    origin: Path,
    baseline: str,
    since: float | None = None,
    skip: set[str] | None = None,
    also: list[tuple[Path, str]] | None = None,
    skip_hash: bool = False,
    origin_tag: str = "",
) -> Hit | None:
    """Trả về Hit nếu file gốc đổi hash, file phụ đổi, hoặc có bản sao/ZIP mới."""
    skip = set(skip or ())
    since = time.time() if since is None else since
    now = time.time()

    def skipped(path: Path) -> bool:
        try:
            return str(path.resolve()) in skip
        except OSError:
            return str(path) in skip

    if not skip_hash:
        targets = [(origin, baseline)]
        if also:
            targets.extend(also)
        for path, expect in targets:
            if not path.is_file() or not expect:
                continue
            try:
                current = sha256_file(path)
            except OSError:
                continue
            if current and current != expect:
                return Hit("HASH", path, f"SHA-256 đổi: {path.name}")

    tag = origin_tag
    for cand in iter_candidates(watch_roots(origin), origin):
        if skipped(cand):
            continue
        try:
            mtime = cand.stat().st_mtime
        except OSError:
            continue
        if not _is_recent(cand, mtime, since, now):
            continue
        suf = cand.suffix.lower()
        if suf == ".zip" and zip_looks_like_exfil(cand, origin):
            where = "Google Drive" if is_drive_path(cand) else str(cand.parent)
            return Hit("ZIP", cand, f"Nén {origin.name} → {cand.name} ({where})")
        if suf in DOCX_LIKE:
            if tag:
                other = canary_tag(cand)
                if not (other and other == tag):
                    continue
            elif not docx_is_copy_of_protected(cand, origin):
                continue
            where = "Google Drive" if is_drive_path(cand) else str(cand.parent)
            return Hit("COPY", cand, f"Bản sao {cand.name} tại {where}")
    return None


def main() -> int:
    parser = argparse.ArgumentParser(description="FIM tick: Word save / copy / zip")
    parser.add_argument("cmd", choices=["check"])
    parser.add_argument("--file", required=True, type=Path)
    parser.add_argument("--hash", default="", help="SHA-256 baseline của --file")
    parser.add_argument("--also", type=Path, action="append", default=[])
    parser.add_argument("--also-hash", action="append", default=[])
    parser.add_argument("--since", type=float, default=0.0)
    args = parser.parse_args()

    origin = args.file.expanduser()
    if not args.hash and origin.is_file():
        args.hash = sha256_file(origin)

    extras: list[tuple[Path, str]] = []
    for i, extra in enumerate(args.also):
        h = args.also_hash[i] if i < len(args.also_hash) else ""
        if extra.is_file() and not h:
            h = sha256_file(extra)
        extras.append((extra, h))

    hit = check(
        origin=origin,
        baseline=args.hash,
        since=args.since or time.time(),
        also=extras or None,
    )
    if hit:
        print(f"{hit.kind}\t{hit.path}\t{hit.detail}")
        return 0
    print("OK")
    return 1


if __name__ == "__main__":
    try:
        raise SystemExit(main())
    except KeyboardInterrupt:
        raise SystemExit(1)
