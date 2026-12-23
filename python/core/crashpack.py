"""Crash-report bundle: version/device-info snapshot with serials scrubbed.

Collects environment info plus any log files the caller passes in, scrubs
device serials/IMEIs, and packs everything into a single .tar.gz the user
can attach to a bug report. Pure stdlib; safe to run without hardware.
"""

import platform
import re
import sys
import tarfile
from pathlib import Path

_SERIAL_RE = re.compile(r"(?i)(serial(?:no|number)?\s*[=:]\s*)\S+")
_IMEI_RE = re.compile(r"\b\d{15}\b")
_ANDROID_ID_RE = re.compile(r"(?i)(android[_-]?id\s*[=:]\s*)[0-9a-f]{8,}")


def scrub_text(text):
    """Redact serials, IMEIs and android ids from free-form log text."""
    text = _SERIAL_RE.sub(r"\1***", text)
    text = _ANDROID_ID_RE.sub(r"\1***", text)
    return _IMEI_RE.sub("***", text)


def collect_info():
    try:
        from . import APP_VERSION
    except Exception:
        APP_VERSION = "unknown"
    try:
        from .bridge import BRIDGE

        bridge = str(BRIDGE)
    except Exception:
        bridge = "unknown"
    return (
        f"FlashPilot: {APP_VERSION}\n"
        f"Python: {sys.version}\n"
        f"Platform: {platform.platform()}\n"
        f"Machine: {platform.machine()} ({platform.system()} {platform.release()})\n"
        f"Bridge: {bridge}\n"
    )


def collect_crash_pack(out_path, log_files=()):
    """Write a scrubbed .tar.gz crash pack to ``out_path``; returns the path."""
    p = Path(out_path)
    p.parent.mkdir(parents=True, exist_ok=True)
    with tarfile.open(p, "w:gz") as tar:
        info = Path("flashpilot-info.txt")
        info.write_text(scrub_text(collect_info()), encoding="utf-8")
        tar.add(info, arcname=info.name)
        info.unlink(missing_ok=True)
        for lf in log_files or ():
            lf = Path(lf)
            if lf.is_file():
                data = lf.read_bytes()[-200_000:]
                member = scrub_text(data.decode("utf-8", "replace"))
                import io

                buf = io.BytesIO(member.encode("utf-8"))
                ti = tarfile.TarInfo(lf.name)
                ti.size = len(member.encode("utf-8"))
                tar.addfile(ti, buf)
    return p
