"""Persistence for unfinished jobs across restarts.

Only active (CREATED/VALIDATED/RUNNING) jobs are saved; on load they are
re-created as CREATED so the user confirms before anything re-runs —
a flash must never resume silently after a restart.
"""

import json
from datetime import datetime, timezone
from pathlib import Path


def save_unfinished(path, manager=None):
    """Persist active-job summaries to ``path`` (JSON). Returns count."""
    from . import jobs as _jobs

    mgr = manager or _jobs._manager
    data = {
        "version": 1,
        "saved_at": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "jobs": mgr.snapshot(),
    }
    p = Path(path)
    p.parent.mkdir(parents=True, exist_ok=True)
    p.write_text(json.dumps(data, indent=2), encoding="utf-8")
    return len(data["jobs"])


def load_unfinished(path, manager=None):
    """Restore saved unfinished jobs into ``manager``. Returns count (0 on error)."""
    from . import jobs as _jobs

    mgr = manager or _jobs._manager
    try:
        data = json.loads(Path(path).read_text(encoding="utf-8"))
        summaries = data.get("jobs") or []
    except Exception:
        return 0
    return mgr.restore_summaries(summaries)
