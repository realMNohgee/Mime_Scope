# Mime_Scope 🔍
![CI](https://github.com/realMNohgee/Mime_Scope/actions/workflows/ci.yml/badge.svg) ![Python](https://img.shields.io/badge/python-3.9%2B-blue.svg) ![License](https://img.shields.io/badge/license-MIT-blue.svg)

🧰 **[Tool on Hermtica Marketplace](https://hermtica.com/marketplace)**

**Identify any file's true type by its magic bytes — not its extension.** Zero dependencies, pure Python standard library.

Mime_Scope reads the head of a file, matches it against a built-in table of 27+ magic-byte signatures, and reports the MIME type, a human-readable description, and the detected extension. Extensions lie; magic bytes don't.

> Part of the **Trust & Reliability Layer for Agentic AI** — provenance, economics, truth, and interop tools for people building on agentic models.

## Why it exists

AI agents ingest files from untrusted sources all the time — uploads, scraped downloads, attachments, model outputs. Acting on a file purely because of its `.png` extension is how you get tricked into running an ELF binary renamed to `.jpg`. Mime_Scope gives agents (and humans) a cheap, dependency-free ground truth: *what is this file, really?* — before any parser, decoder, or executor touches it.

## One tool, many domains

| Domain | What Mime_Scope does |
|---|---|
| 🛡️ **Security & triage** | Detect disguised executables (ELF, Mach-O, PE) hiding behind innocent extensions |
| 🤖 **Agentic AI** | Pre-flight file validation so agents route content to the right parser safely |
| 📦 **Data engineering** | Distinguish archive formats (ZIP, GZIP, 7z, RAR, TAR) before decompression |
| 🎬 **Media pipelines** | Separate image/audio/video (PNG, WebP, MP3, WAV, FLAC, OGG, MP4) for transcoding |
| 🗄️ **Databases & docs** | Spot SQLite, JSON, XML, and PDF at a glance for ETL and indexing |
| 🧹 **File forensics** | Ground-truth content inspection for audits, dedup, and recovery |

## Install

```bash
git clone git@github.com:realMNohgee/Mime_Scope.git
cd Mime_Scope
python3 Mime_Scope.py --help
```

No `pip install`, no virtualenv, no dependencies — just Python 3.9+.

## Quick start

```bash
# Detect a single file
python3 Mime_Scope.py detect image.png
```

```
Path:      image.png
Status:    identified
Type:      PNG image
MIME:      image/png
Extension: .png
```

```bash
# List every supported signature with its MIME type
python3 Mime_Scope.py list
```

## Examples

```bash
# Machine-readable JSON (works before OR after the subcommand)
python3 Mime_Scope.py --format json detect photo.jpg
python3 Mime_Scope.py detect photo.jpg --format json
```

```json
{
  "path": "photo.jpg",
  "status": "identified",
  "name": "JPEG image",
  "mime": "image/jpeg",
  "extension": ".jpg"
}
```

```bash
# Empty file → 'empty'
python3 Mime_Scope.py detect blank.dat

# No matching signature → 'unknown' + a hint to try the extension
python3 Mime_Scope.py detect mystery.bin

# Missing file → nonzero exit, error on stderr
python3 Mime_Scope.py detect nope.txt; echo "exit: $?"
```

## Detection rules

Mime_Scope matches these families from the first bytes (512-byte sample, so TAR's `ustar` at offset 257 is caught): PNG, JPEG, GIF, WebP, BMP, PDF, ZIP, GZIP, 7z, RAR, TAR, ELF, Mach-O (all four endian/width variants + universal/fat), PE, MP3 (ID3 or frame sync), WAV, FLAC, OGG, MP4/MOV, and SQLite. Structural checks then catch JSON (`{` / `[`), XML (`<?xml` / `<`), and plain text before falling back to `unknown`.

## License

MIT — see [LICENSE](LICENSE).
