"""Attachment inspection: type sniffing, risky extensions, macro and archive checks."""

from __future__ import annotations

import io
import tarfile
import zipfile

# Executable / script extensions that are dangerous in mail.
EXECUTABLE_EXTS = {
    "exe", "scr", "com", "pif", "cpl", "msi", "msp", "hta", "jar", "lnk",
    "url", "reg", "bat", "cmd", "ps1", "psm1", "vbs", "vbe", "js", "jse",
    "wsf", "wsh", "ws", "sct", "shs", "iso", "img", "vhd", "vhdx", "cab",
    "apk", "dll", "sys", "drv", "msc", "gadget", "application", "appx",
}

MACRO_EXTS = {"docm", "xlsm", "pptm", "dotm", "xltm", "potm", "xlam", "doc", "xls", "ppt"}

ARCHIVE_EXTS = {"zip", "rar", "7z", "tar", "gz", "tgz", "bz2", "xz", "cab", "iso", "img", "jar"}

DOC_EXTS = {"pdf", "doc", "docx", "xls", "xlsx", "ppt", "pptx", "rtf", "txt", "csv",
            "html", "htm", "xml", "jpg", "jpeg", "png", "gif", "bmp", "tif", "tiff"}

# Extension -> (magic signature, human type)
_SIGNATURES = [
    (b"MZ", "windows_executable"),
    (b"\x7fELF", "elf_binary"),
    (b"%PDF", "pdf"),
    (b"PK\x03\x04", "zip_container"),
    (b"Rar!\x1a\x07", "rar_archive"),
    (b"7z\xbc\xaf\x27\x1c", "7z_archive"),
    (b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1", "ole2_document"),
    (b"\x1f\x8b", "gzip"),
    (b"BZh", "bzip2"),
    (b"{\\rtf", "rtf"),
    (b"<!DOCTYPE html", "html"),
    (b"<html", "html"),
    (b"<?xml", "xml"),
    (b"#!", "script"),
]


def sniff(payload: bytes, filename: str = "") -> str:
    """Return a coarse content type from the first bytes."""
    head = (payload or b"")[:2048]
    stripped = head.lstrip()[:64].lower()
    if stripped.startswith((b"<!doctype html", b"<html", b"<head", b"<body", b"<meta")):
        return "html"
    for sig, name in _SIGNATURES:
        if head.startswith(sig):
            if name == "zip_container":
                return _zip_kind(payload, filename)
            return name
    if head.startswith(b"<"):
        return "html"
    return "unknown"


def _zip_kind(payload: bytes, filename: str) -> str:
    try:
        with zipfile.ZipFile(io.BytesIO(payload)) as zf:
            names = zf.namelist()
    except Exception:
        return "zip_container"
    low = [n.lower() for n in names]
    if any(n.startswith("word/") or n.startswith("xl/") or n.startswith("ppt/") for n in low):
        return "ooxml_document"
    return "zip_container"


def extension(filename: str) -> str:
    name = (filename or "").strip().lower()
    if "." not in name:
        return ""
    return name.rsplit(".", 1)[-1]


def double_extension(filename: str) -> str | None:
    """Return the trailing pair when a document name hides a script/exe."""
    name = (filename or "").lower().replace(" ", "")
    parts = name.split(".")
    if len(parts) < 3:
        return None
    last = parts[-1]
    prev = parts[-2]
    if last in EXECUTABLE_EXTS | {"html", "htm", "svg"} and prev in DOC_EXTS:
        return f"{prev}.{last}"
    return None


def has_macros(payload: bytes, magic: str) -> bool:
    if magic == "ooxml_document":
        try:
            with zipfile.ZipFile(io.BytesIO(payload)) as zf:
                for name in zf.namelist():
                    low = name.lower()
                    if "vbaproject" in low or low.endswith("vba.bin"):
                        return True
                    if "activex" in low or "embeddings/" in low:
                        return True
        except Exception:
            return False
    if magic == "ole2_document":
        # VBA project streams are stored as plain names inside the OLE container
        return b"VBA" in payload[:2_000_000] or b"_VBA_PROJECT" in payload[:2_000_000]
    return False


def inspect_archive(payload: bytes, filename: str, depth: int = 0) -> list[dict]:
    """List entries of a zip/tar attachment so nested payloads are visible."""
    if depth > 2 or not payload:
        return []
    entries: list[dict] = []
    head = payload[:8]
    try:
        if head.startswith(b"PK\x03\x04"):
            with zipfile.ZipFile(io.BytesIO(payload)) as zf:
                infos = zf.infolist()[:200]
                encrypted = any(i.flag_bits & 0x1 for i in infos)
                for info in infos:
                    entries.append(
                        {
                            "name": info.filename,
                            "size": info.file_size,
                            "encrypted": bool(info.flag_bits & 0x1),
                        }
                    )
                if encrypted:
                    entries.append({"name": "<archive is password protected>", "size": 0, "encrypted": True})
        elif head.startswith(b"\x1f\x8b") or head.startswith(b"BZh") or payload[:5] == b"ustar":
            mode = "r:*"
            with tarfile.open(fileobj=io.BytesIO(payload), mode=mode) as tf:
                for member in tf.getmembers()[:200]:
                    if member.isfile():
                        entries.append({"name": member.name, "size": member.size, "encrypted": False})
    except Exception:
        return entries
    return entries


def inspect_attachment(att) -> dict:
    """Run all attachment checks for one parsed attachment."""
    from . import intel  # local import to avoid cycles

    ext = extension(att.filename)
    magic = att.magic or "unknown"
    dbl = double_extension(att.filename)
    flags: list[str] = []
    notes: list[str] = []
    score = 0

    if ext in EXECUTABLE_EXTS:
        flags.append("executable")
        notes.append(f"executable/script attachment (.{ext})")
        score += 18
    if dbl:
        flags.append("double_extension")
        notes.append(f"double extension {dbl} hides the real type")
        score += 14
    if ext in MACRO_EXTS:
        flags.append("macro_capable")
        notes.append(f"macro-capable document (.{ext})")
        score += 9

    if magic in ("windows_executable", "elf_binary") and ext not in EXECUTABLE_EXTS:
        flags.append("type_mismatch")
        notes.append(f"content is {magic} but filename says .{ext or 'none'}")
        score += 16
    if magic == "html" and ext not in ("html", "htm", "xhtml", "eml", "mht"):
        flags.append("type_mismatch")
        notes.append("HTML page disguised under another extension")
        score += 10

    if has_macros(att.raw_payload if hasattr(att, "raw_payload") else b"", magic):
        flags.append("macros_present")
        notes.append("document contains a VBA macro project")
        score += 12

    nested_risky = []
    for entry in att.nested or []:
        name = str(entry.get("name", ""))
        if entry.get("encrypted"):
            flags.append("encrypted_archive")
            notes.append("password-protected archive cannot be inspected")
            score += 10
            continue
        inner_ext = extension(name)
        if inner_ext in EXECUTABLE_EXTS:
            nested_risky.append(name)
    if nested_risky:
        flags.append("archive_with_executable")
        notes.append("archive contains executable/script: " + ", ".join(nested_risky[:3]))
        score += 16

    if att.text_preview and magic == "html":
        from .htmlscan import scan_html

        scan = scan_html(att.text_preview)
        if scan.has_password_field:
            flags.append("html_attachment_credential_form")
            notes.append("HTML attachment contains a password form")
            score += 16

    return {
        "filename": att.filename,
        "content_type": att.content_type,
        "size": att.size,
        "sha256": att.sha256,
        "md5": att.md5,
        "magic": magic,
        "extension": ext,
        "flags": flags,
        "notes": notes,
        "score": score,
        "nested": att.nested,
    }
