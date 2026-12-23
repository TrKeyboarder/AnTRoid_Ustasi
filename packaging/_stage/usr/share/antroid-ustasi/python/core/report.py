"""Post-operation report generation (markdown).

Builds a shareable before/after report from a job summary (see
``jobs.FlashJob.summary``) plus optional device-state snapshots taken
before and after the operation. Pure functions — no Qt, no device I/O.
"""

from datetime import datetime, timezone


def _diff_lines(before, after):
    before = before or {}
    after = after or {}
    lines = []
    for key in sorted(set(before) | set(after)):
        old, new = before.get(key), after.get(key)
        if old != new:
            lines.append(f"- `{key}`: {old!r} -> {new!r}")
    return lines or ["No changes."]


def build_report(summary, before=None, after=None, logs=None):
    """Render a markdown report for one finished job summary dict."""
    when = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    lines = [
        f"# AnTRoid_Ustası operation report — {when}",
        "",
        "| Field | Value |",
        "|---|---|",
    ]
    for key in ("job_id", "device_key", "job", "mode", "method", "state",
                "error", "error_code", "duration_s"):
        lines.append(f"| {key} | {summary.get(key, '')} |")
    lines += ["", "## State changes (before -> after)", ""]
    lines += _diff_lines(before, after)
    if logs:
        lines += ["", "## Log (tail)", "", "```"] + list(logs)[-50:] + ["```"]
    return "\n".join(lines) + "\n"


def write_report(path, summary, before=None, after=None, logs=None):
    """Write :func:`build_report` output to ``path``; returns the path."""
    from pathlib import Path

    p = Path(path)
    p.write_text(build_report(summary, before, after, logs), encoding="utf-8")
    return p
