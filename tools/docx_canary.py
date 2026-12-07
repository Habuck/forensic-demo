#!/usr/bin/env python3
"""OOXML canary helper — works with any valid .docx.

wrap   — copy source .docx, prepend a cover, embed zero-width canary
decode — recover the hidden signature from document.xml
tamper — erase visible identifiers on the cover only; keep ZW bytes
cover  — print cover lines (ZW stripped) for the terminal viewer
"""
from __future__ import annotations

import argparse
import re
import shutil
import sys
import zipfile
from pathlib import Path
from xml.sax.saxutils import escape

ZW0 = "\u200b"  # bit 0  — U+200B ZERO WIDTH SPACE
ZW1 = "\u200c"  # bit 1  — U+200C ZERO WIDTH NON-JOINER
DOC_XML = "word/document.xml"
COVER_MARK = "DFIR_CANARY_COVER"
COVER_MARK_LEGACY = "TECHGLOBAL_COVER"
DEFAULT_TAG = "CANARY_ID:tranvanx|IP:192.168.1.105|TIME:2026-10-03_20:30"
DEFAULT_TOKENS = ("tranvanx", "192.168.1.105")


def encode_canary(tag: str) -> str:
    bits = []
    for byte in tag.encode("ascii", errors="replace"):
        for shift in range(7, -1, -1):
            bits.append(ZW1 if (byte >> shift) & 1 else ZW0)
    return "".join(bits)


def decode_from_bytes(raw: bytes) -> str:
    bits: list[str] = []
    i = 0
    n = len(raw)
    while i < n - 2:
        if raw[i] == 0xE2 and raw[i + 1] == 0x80:
            if raw[i + 2] == 0x8B:
                bits.append("0")
                i += 3
                continue
            if raw[i + 2] == 0x8C:
                bits.append("1")
                i += 3
                continue
        i += 1
    chars = []
    for j in range(0, len(bits) - 7, 8):
        val = int("".join(bits[j : j + 8]), 2)
        if 32 <= val <= 126:
            chars.append(chr(val))
    return "".join(chars)


def _read_doc_xml(path: Path) -> bytes:
    with zipfile.ZipFile(path, "r") as z:
        try:
            return z.read(DOC_XML)
        except KeyError as exc:
            raise SystemExit(
                f"[docx_canary] not a Word document (missing {DOC_XML}): {path}"
            ) from exc


def _has_cover_mark(xml: str) -> bool:
    return COVER_MARK in xml or COVER_MARK_LEGACY in xml


def _w_p(text: str, extra_zw: str | None = None) -> str:
    runs = (
        f'<w:r><w:t xml:space="preserve">{escape(text)}</w:t></w:r>'
    )
    if extra_zw:
        runs += (
            f'<w:r><w:t xml:space="preserve">{extra_zw}</w:t></w:r>'
        )
    return f"<w:p>{runs}</w:p>"


def build_cover_xml(
    tag: str,
    *,
    source_name: str = "document.docx",
    user: str = "suspect",
    ip: str = "0.0.0.0",
    org: str = "Protected Document",
    when: str = "",
) -> str:
    zw = encode_canary(tag)
    stamp = when or "auto"
    lines = [
        COVER_MARK,
        "===========================================================================",
        f"      HO SO BAO VE: {org}",
        "===========================================================================",
        f"1. File nguon        : {source_name}",
        f"2. Tai khoan         : {user}",
        f"3. Dia chi IP        : {ip}",
        f"4. Thoi gian gan bay : {stamp}",
        "5. Canary            : zero-width (an trong document.xml)",
        "===========================================================================",
    ]
    parts = []
    for i, line in enumerate(lines):
        extra = zw if i == 0 else None
        parts.append(_w_p(line, extra))
    return "".join(parts)


def _rewrite_docx(src: Path, dst: Path, xml_bytes: bytes) -> None:
    tmp = dst.with_suffix(dst.suffix + ".tmp")
    with zipfile.ZipFile(src, "r") as zin, zipfile.ZipFile(
        tmp, "w", compression=zipfile.ZIP_DEFLATED
    ) as zout:
        for item in zin.infolist():
            data = xml_bytes if item.filename == DOC_XML else zin.read(item.filename)
            zout.writestr(item, data)
    tmp.replace(dst)


def cmd_wrap(
    src: Path,
    dst: Path,
    tag: str,
    *,
    source_name: str,
    user: str,
    ip: str,
    org: str,
    when: str,
) -> None:
    if not src.is_file():
        raise SystemExit(f"[docx_canary] source not found: {src}")
    if src.suffix.lower() != ".docx":
        raise SystemExit(f"[docx_canary] not a .docx: {src}")
    dst.parent.mkdir(parents=True, exist_ok=True)
    if src.resolve() != dst.resolve():
        shutil.copy2(src, dst)
    xml = _read_doc_xml(dst).decode("utf-8")
    if _has_cover_mark(xml):
        shutil.copy2(src, dst)
        xml = _read_doc_xml(dst).decode("utf-8")
    cover = build_cover_xml(
        tag,
        source_name=source_name,
        user=user,
        ip=ip,
        org=org,
        when=when,
    )
    new_xml, n = re.subn(
        r"(<w:body[^>]*>)",
        r"\1" + cover,
        xml,
        count=1,
    )
    if n != 1:
        raise SystemExit("[docx_canary] could not find <w:body> in document.xml")
    _rewrite_docx(dst, dst, new_xml.encode("utf-8"))
    print(f"[docx_canary] wrapped {dst}")
    print(f"[docx_canary] canary tag: {tag}")


def cmd_decode(path: Path) -> None:
    raw = _read_doc_xml(path)
    sig = decode_from_bytes(raw)
    print(sig)


def _parse_tokens(raw: str | None) -> tuple[str, ...]:
    if not raw:
        return DEFAULT_TOKENS
    parts = [p.strip() for p in raw.split(",") if p.strip()]
    return tuple(parts) if parts else DEFAULT_TOKENS


def _strip_visible_tokens(text: str, tokens: tuple[str, ...]) -> str:
    out = text
    for token in tokens:
        out = out.replace(token, "")
    return out


def cmd_tamper(path: Path, tokens: tuple[str, ...]) -> None:
    xml = _read_doc_xml(path).decode("utf-8")
    if not _has_cover_mark(xml):
        raise SystemExit("[docx_canary] cover mark missing — run wrap first")

    def repl_t(match: re.Match[str]) -> str:
        prefix, body, suffix = match.group(1), match.group(2), match.group(3)
        if body and all(ch in (ZW0, ZW1) for ch in body):
            return match.group(0)
        if COVER_MARK in body or COVER_MARK_LEGACY in body or any(
            tok in body for tok in tokens
        ):
            return prefix + _strip_visible_tokens(body, tokens) + suffix
        return match.group(0)

    new_xml = re.sub(
        r'(<w:t(?:\s[^>]*)?>)(.*?)(</w:t>)',
        repl_t,
        xml,
        flags=re.DOTALL,
    )
    _rewrite_docx(path, path, new_xml.encode("utf-8"))
    print("[docx_canary] visible identifiers removed from cover; canary kept")


def _cover_lines_from_xml(xml: str) -> list[str]:
    texts = re.findall(r"<w:t(?:\s[^>]*)?>(.*?)</w:t>", xml, flags=re.DOTALL)
    lines: list[str] = []
    in_cover = False
    for raw in texts:
        visible = raw.replace(ZW0, "").replace(ZW1, "")
        if not visible:
            continue
        if COVER_MARK in visible or COVER_MARK_LEGACY in visible:
            in_cover = True
            continue
        if in_cover:
            lines.append(visible)
            if visible.startswith("====") and len(lines) > 3:
                if sum(1 for ln in lines if ln.startswith("====")) >= 2:
                    break
    return lines


def cmd_cover(path: Path) -> None:
    xml = _read_doc_xml(path).decode("utf-8")
    lines = _cover_lines_from_xml(xml)
    if not lines:
        print("[docx_canary] no cover text found")
        return
    print("\n".join(lines))


def cmd_has_cover(path: Path) -> None:
    xml = _read_doc_xml(path).decode("utf-8")
    print("yes" if _has_cover_mark(xml) else "no")


def _is_cover_text(visible: str, tokens: tuple[str, ...]) -> bool:
    return (
        visible.startswith("====")
        or "HO SO MAT" in visible
        or "HO SO BAO VE" in visible
        or "Ma du an" in visible
        or "Gia tri bao mat" in visible
        or "Nhat ky truy cap" in visible
        or "Tai khoan" in visible
        or "Dia chi IP" in visible
        or "Thoi gian" in visible
        or "Tep nguon" in visible
        or "File nguon" in visible
        or "Canary" in visible
        or any(tok in visible for tok in tokens)
    )


def cmd_apply_cover(path: Path, cover_file: Path, tokens: tuple[str, ...]) -> None:
    """Write edited cover lines back into the cover <w:t> nodes (ZW runs untouched)."""
    new_lines = [ln.rstrip("\n") for ln in cover_file.read_text(encoding="utf-8").splitlines()]
    xml = _read_doc_xml(path).decode("utf-8")
    if not _has_cover_mark(xml):
        raise SystemExit("[docx_canary] cover mark missing — run wrap first")

    idx = {"i": 0}

    def repl_t(match: re.Match[str]) -> str:
        prefix, body, suffix = match.group(1), match.group(2), match.group(3)
        if body and all(ch in (ZW0, ZW1) for ch in body):
            return match.group(0)
        visible = body.replace(ZW0, "").replace(ZW1, "")
        if COVER_MARK in visible or COVER_MARK_LEGACY in visible:
            return match.group(0)
        if not _is_cover_text(visible, tokens):
            return match.group(0)
        if idx["i"] >= len(new_lines):
            return match.group(0)
        replacement = escape(new_lines[idx["i"]])
        idx["i"] += 1
        return prefix + replacement + suffix

    new_xml = re.sub(
        r'(<w:t(?:\s[^>]*)?>)(.*?)(</w:t>)',
        repl_t,
        xml,
        flags=re.DOTALL,
    )
    _rewrite_docx(path, path, new_xml.encode("utf-8"))
    print(f"[docx_canary] applied {idx['i']} cover line(s)")


def main() -> None:
    parser = argparse.ArgumentParser(description="Generic OOXML canary helper")
    sub = parser.add_subparsers(dest="cmd", required=True)

    p_wrap = sub.add_parser("wrap")
    p_wrap.add_argument("--src", required=True, type=Path)
    p_wrap.add_argument("--dst", required=True, type=Path)
    p_wrap.add_argument("--tag", default=DEFAULT_TAG)
    p_wrap.add_argument("--source-name", default="")
    p_wrap.add_argument("--user", default="suspect")
    p_wrap.add_argument("--ip", default="0.0.0.0")
    p_wrap.add_argument("--org", default="Protected Document")
    p_wrap.add_argument("--when", default="")

    p_dec = sub.add_parser("decode")
    p_dec.add_argument("path", type=Path)

    p_tam = sub.add_parser("tamper")
    p_tam.add_argument("path", type=Path)
    p_tam.add_argument("--tokens", default="")

    p_cov = sub.add_parser("cover")
    p_cov.add_argument("path", type=Path)

    p_has = sub.add_parser("has_cover")
    p_has.add_argument("path", type=Path)

    p_app = sub.add_parser("apply_cover")
    p_app.add_argument("path", type=Path)
    p_app.add_argument("cover_file", type=Path)
    p_app.add_argument("--tokens", default="")

    args = parser.parse_args()
    if args.cmd == "wrap":
        src_name = args.source_name or args.src.name
        cmd_wrap(
            args.src,
            args.dst,
            args.tag,
            source_name=src_name,
            user=args.user,
            ip=args.ip,
            org=args.org,
            when=args.when,
        )
    elif args.cmd == "decode":
        cmd_decode(args.path)
    elif args.cmd == "tamper":
        cmd_tamper(args.path, _parse_tokens(args.tokens))
    elif args.cmd == "cover":
        cmd_cover(args.path)
    elif args.cmd == "has_cover":
        cmd_has_cover(args.path)
    elif args.cmd == "apply_cover":
        cmd_apply_cover(args.path, args.cover_file, _parse_tokens(args.tokens))


if __name__ == "__main__":
    try:
        main()
    except zipfile.BadZipFile as exc:
        print(f"[docx_canary] not a valid docx: {exc}", file=sys.stderr)
        sys.exit(2)
