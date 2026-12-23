"""Known-bad firmware hash database (local JSON, sha256-keyed).

Entries flag firmware images that must not be flashed (corrupt builds,
wrong-region archives, known-bricking packages). The DB ships empty
(``firmware_db.json`` next to this module); shops can drop in a curated
file. Remote refresh is deliberately out of scope here — a signed update
channel should be designed before fetching this over the network.
"""

import hashlib
import json
from pathlib import Path

DEFAULT_DB_PATH = Path(__file__).resolve().parent / "firmware_db.json"


def load_db(path=None):
    """Load the hash DB; returns {"version": 1, "entries": {...}}."""
    p = Path(path) if path else DEFAULT_DB_PATH
    try:
        data = json.loads(p.read_text(encoding="utf-8"))
    except Exception:
        return {"version": 1, "entries": {}}
    if not isinstance(data, dict) or not isinstance(data.get("entries"), dict):
        return {"version": 1, "entries": {}}
    return data


def sha256_file(path, _chunk=1024 * 1024):
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(_chunk), b""):
            h.update(chunk)
    return h.hexdigest()


def check_hash(digest, db):
    """Return the bad-firmware entry for ``digest`` or None."""
    if not digest:
        return None
    return db.get("entries", {}).get(str(digest).lower())


def check_file(path, db=None):
    """Hash ``path`` and look it up; returns (sha256, entry_or_None)."""
    digest = sha256_file(path)
    return digest, check_hash(digest, db or load_db())
