#!/usr/bin/env python3
"""Mime_Scope — identify file types by their magic bytes. Zero dependencies, pure stdlib."""
from __future__ import annotations

import argparse
import json
import os
import sys
from typing import Any, Dict, List, Optional

# Explicit tool description (constant, not __doc__) for macOS Python 3.9 compat.
_DESCRIPTION = (
    "Mime_Scope identifies file types by their magic bytes — not by extension. "
    "It reads the head of a file, matches it against a built-in signature table, "
    "and reports the MIME type, a human description, and the detected extension."
)

# Number of leading bytes to read. 512 covers every signature in the table,
# including the TAR 'ustar' magic at offset 257.
_READ_SIZE = 512

# Built-in magic-byte signature table.
# Each entry: (name, mime, extension, offset, pattern, mask)
#   offset  — where in the file the signature begins (0 = start of file)
#   pattern — the bytes to look for
#   mask    — same length as `pattern`; 0x00 = wildcard (ignore), 0xff = must match.
#             None means every byte in `pattern` must match exactly.
_SIGNATURES = [
    ("PNG image", "image/png", ".png", 0, b"\x89PNG\r\n\x1a\n", None),
    ("JPEG image", "image/jpeg", ".jpg", 0, b"\xff\xd8\xff", None),
    ("GIF image", "image/gif", ".gif", 0, b"GIF8", None),
    ("WebP image", "image/webp", ".webp", 0,
     b"RIFF\x00\x00\x00\x00WEBP",
     b"\xff\xff\xff\xff\x00\x00\x00\x00\xff\xff\xff\xff"),
    ("BMP image", "image/bmp", ".bmp", 0, b"BM", None),
    ("PDF document", "application/pdf", ".pdf", 0, b"%PDF", None),
    ("ZIP archive", "application/zip", ".zip", 0, b"PK\x03\x04", None),
    ("GZIP archive", "application/gzip", ".gz", 0, b"\x1f\x8b", None),
    ("7-Zip archive", "application/x-7z-compressed", ".7z", 0, b"7z\xbc\xaf", None),
    ("RAR archive", "application/vnd.rar", ".rar", 0, b"Rar!\x1a\x07", None),
    ("TAR archive", "application/x-tar", ".tar", 257, b"ustar", None),
    ("ELF executable", "application/x-elf", ".elf", 0, b"\x7fELF", None),
    ("Mach-O binary (32-bit, big-endian)", "application/x-mach-o", "", 0, b"\xfe\xed\xfa\xce", None),
    ("Mach-O binary (32-bit, little-endian)", "application/x-mach-o", "", 0, b"\xce\xfa\xed\xfe", None),
    ("Mach-O binary (64-bit, big-endian)", "application/x-mach-o", "", 0, b"\xfe\xed\xfa\xcf", None),
    ("Mach-O binary (64-bit, little-endian)", "application/x-mach-o", "", 0, b"\xcf\xfa\xed\xfe", None),
    ("Mach-O universal (fat) binary", "application/x-mach-o", "", 0, b"\xca\xfe\xba\xbe", None),
    ("Windows PE executable", "application/x-dosexec", ".exe", 0, b"MZ", None),
    ("MP3 audio (ID3 tag)", "audio/mpeg", ".mp3", 0, b"ID3", None),
    ("MP3 audio (frame sync 0xFF 0xFB)", "audio/mpeg", ".mp3", 0, b"\xff\xfb", None),
    ("MP3 audio (frame sync 0xFF 0xF3)", "audio/mpeg", ".mp3", 0, b"\xff\xf3", None),
    ("MP3 audio (frame sync 0xFF 0xF2)", "audio/mpeg", ".mp3", 0, b"\xff\xf2", None),
    ("WAV audio", "audio/wav", ".wav", 0,
     b"RIFF\x00\x00\x00\x00WAVE",
     b"\xff\xff\xff\xff\x00\x00\x00\x00\xff\xff\xff\xff"),
    ("FLAC audio", "audio/flac", ".flac", 0, b"fLaC", None),
    ("Ogg audio", "audio/ogg", ".ogg", 0, b"OggS", None),
    ("MP4 / MOV video", "video/mp4", ".mp4", 4, b"ftyp", None),
    ("SQLite database", "application/vnd.sqlite3", ".sqlite", 0, b"SQLite format 3\x00", None),
]

# Structural/text rules applied after the binary table. Each entry:
# (name, mime, extension, rule_description)
_TEXT_RULES = [
    ("JSON data", "application/json", ".json", "leading '{' or '['"),
    ("XML document", "application/xml", ".xml", "leading '<?xml' or '<'"),
    ("Plain text", "text/plain", ".txt", "printable-text fallback"),
]


def build_parser() -> argparse.ArgumentParser:
    """Construct the CLI parser with a shared --format parent (SUPPRESS default)."""
    # Shared parent: subcommands inherit --format so it works AFTER the subcommand.
    common = argparse.ArgumentParser(add_help=False)
    common.add_argument(
        "--format", choices=["text", "json"], default=argparse.SUPPRESS,
        help="Output format (default: text)",
    )

    parser = argparse.ArgumentParser(
        prog="Mime_Scope",
        description=_DESCRIPTION,
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    # Top-level --format so it also works BEFORE the subcommand.
    # SUPPRESS (not 'text') avoids the subparser default overwriting this value.
    parser.add_argument(
        "--format", choices=["text", "json"], default=argparse.SUPPRESS,
        help="Output format (default: text)",
    )

    sub = parser.add_subparsers(dest="cmd", required=True)

    # `detect FILE` — inspect one file's magic bytes.
    p_detect = sub.add_parser(
        "detect", parents=[common],
        help="Detect the type of a file from its magic bytes",
    )
    p_detect.add_argument("file", help="Path to the file to inspect")

    # `list` — dump the full signature table.
    sub.add_parser(
        "list", parents=[common],
        help="List every supported signature and its MIME type",
    )
    return parser


def _matches(data: bytes, offset: int, pattern: bytes, mask: Optional[bytes]) -> bool:
    """Return True if `data` matches `pattern` at `offset`, honoring wildcard mask."""
    # Not enough data before/at the offset => cannot match.
    if offset < 0 or offset + len(pattern) > len(data):
        return False
    seg = data[offset:offset + len(pattern)]
    if mask is None:
        return seg == pattern
    # A 0x00 mask byte marks a wildcard position; others must match exactly.
    return all((m == 0) or (s == p) for s, p, m in zip(seg, pattern, mask))


def _strip_ws(data: bytes) -> bytes:
    """Strip a UTF-8 BOM and leading ASCII whitespace (for JSON/XML checks)."""
    if data.startswith(b"\xef\xbb\xbf"):
        data = data[3:]
    return data.lstrip(b" \t\r\n")


def _looks_like_text(data: bytes) -> bool:
    """Heuristic: does a byte sample look like human-readable text?"""
    if not data or b"\x00" in data:
        return False
    try:
        data.decode("utf-8")  # valid UTF-8 => treat as text
        return True
    except UnicodeDecodeError:
        pass
    # Fallback: high ratio of printable ASCII / whitespace bytes.
    printable = sum(1 for b in data if b in (9, 10, 13) or 32 <= b <= 126)
    return (printable / len(data)) >= 0.90


def identify(data: bytes, path: str) -> Dict[str, Any]:
    """Classify a raw byte sample into a result dict."""
    # Empty file: nothing to match.
    if not data:
        return {
            "path": path, "status": "empty", "name": "Empty file",
            "mime": "application/x-empty", "extension": None,
            "note": "The file is empty (0 bytes).",
        }

    # 1) Match against the binary signature table (specific magics first).
    for name, mime, ext, offset, pattern, mask in _SIGNATURES:
        if _matches(data, offset, pattern, mask):
            return {
                "path": path, "status": "identified", "name": name,
                "mime": mime, "extension": ext or None,
            }

    # 2) Structural text formats.
    stripped = _strip_ws(data)
    if stripped[:1] in (b"{", b"["):
        return {
            "path": path, "status": "identified", "name": "JSON data",
            "mime": "application/json", "extension": ".json",
        }
    if stripped.startswith(b"<?xml") or stripped[:1] == b"<":
        return {
            "path": path, "status": "identified", "name": "XML document",
            "mime": "application/xml", "extension": ".xml",
        }

    # 3) Plain-text fallback.
    if _looks_like_text(data):
        return {
            "path": path, "status": "identified", "name": "Plain text",
            "mime": "text/plain", "extension": ".txt",
        }

    # 4) Unknown — offer the file's real extension as a hint.
    guessed = os.path.splitext(path)[1] or None
    note = "No matching magic-byte signature."
    note += f" Try the file extension '{guessed}'." if guessed else " No extension to try."
    return {
        "path": path, "status": "unknown", "name": "Unknown",
        "mime": "application/octet-stream", "extension": guessed, "note": note,
    }


def _format_detect_text(res: Dict[str, Any]) -> str:
    """Render a detect result as aligned human-readable text."""
    lines = [
        f"Path:      {res['path']}",
        f"Status:    {res['status']}",
        f"Type:      {res['name']}",
        f"MIME:      {res['mime']}",
        f"Extension: {res.get('extension') or '(none)'}",
    ]
    if res.get("note"):
        lines.append(f"Note:      {res['note']}")
    return "\n".join(lines)


def _format_magic(pattern: bytes, mask: Optional[bytes]) -> str:
    """Render a signature pattern as readable hex ('??' = wildcard byte)."""
    if mask is None:
        return " ".join(f"{b:02x}" for b in pattern)
    return " ".join("??" if m == 0 else f"{b:02x}" for b, m in zip(pattern, mask))


def _list_data() -> List[Dict[str, Any]]:
    """Build the JSON-serializable list of every supported signature."""
    out: List[Dict[str, Any]] = []
    for name, mime, ext, offset, pattern, mask in _SIGNATURES:
        out.append({
            "name": name, "mime": mime, "extension": ext or None,
            "offset": offset, "magic": _format_magic(pattern, mask),
        })
    for name, mime, ext, rule in _TEXT_RULES:
        out.append({
            "name": name, "mime": mime, "extension": ext or None,
            "offset": 0, "magic": rule,
        })
    return out


def _format_list_text() -> str:
    """Render the full signature table as aligned columns."""
    rows = [(n, m, e, _format_magic(p, mask)) for n, m, e, _o, p, mask in _SIGNATURES]
    rows += [(n, m, e, rule) for n, m, e, rule in _TEXT_RULES]
    name_w = max(len(r[0]) for r in rows)
    mime_w = max(len(r[1]) for r in rows)
    ext_w = max(len(r[2] or "-") for r in rows)

    header = f"{'TYPE':<{name_w}}  {'MIME':<{mime_w}}  {'EXT':<{ext_w}}  MAGIC"
    lines = [header, "-" * len(header)]
    for name, mime, ext, magic in rows:
        lines.append(f"{name:<{name_w}}  {mime:<{mime_w}}  {(ext or '-'):<{ext_w}}  {magic}")
    lines.append("")
    lines.append(f"{len(rows)} signatures supported.")
    return "\n".join(lines)


def cmd_detect(args: argparse.Namespace, fmt: str) -> int:
    """Run the `detect` subcommand; returns the process exit code."""
    path = args.file
    # Read the head of the file, mapping common I/O failures to exit 1 + stderr.
    try:
        with open(path, "rb") as fh:
            data = fh.read(_READ_SIZE)
    except FileNotFoundError:
        print(f"error: file not found: {path}", file=sys.stderr)
        return 1
    except IsADirectoryError:
        print(f"error: '{path}' is a directory, not a file", file=sys.stderr)
        return 1
    except PermissionError:
        print(f"error: permission denied: {path}", file=sys.stderr)
        return 1
    except OSError as exc:
        print(f"error: could not read '{path}': {exc}", file=sys.stderr)
        return 1

    res = identify(data, path)
    if fmt == "json":
        print(json.dumps(res, indent=2))
    else:
        print(_format_detect_text(res))
    return 0


def cmd_list(fmt: str) -> int:
    """Run the `list` subcommand; returns the process exit code."""
    data = _list_data()
    if fmt == "json":
        print(json.dumps(data, indent=2))
    else:
        print(_format_list_text())
    return 0


def main(argv: Optional[List[str]] = None) -> int:
    """Entry point: build parser, resolve --format fallback, dispatch subcommand."""
    parser = build_parser()
    args = parser.parse_args(argv)
    # With default=SUPPRESS the attribute is absent unless --format was given,
    # so fall back to 'text' here.
    fmt = getattr(args, "format", "text")
    if args.cmd == "detect":
        return cmd_detect(args, fmt)
    return cmd_list(fmt)


if __name__ == "__main__":
    sys.exit(main())
