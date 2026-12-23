"""Regression tests for the deep-review fix pass (2026-12-23).

Covers: single-source version, canonical repo constant, bridge dry-run,
dead-code removal, firmware hash DB, crash-pack scrubbing, report
generation, and persistent unfinished-job queue save/load.
"""

import hashlib
import json
import tomllib
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent


def _pyproject():
    return tomllib.loads((ROOT / "pyproject.toml").read_text(encoding="utf-8"))


def test_version_single_source():
    import re

    from python.core import APP_VERSION

    cargo = (ROOT / "Cargo.toml").read_text(encoding="utf-8")
    cargo_version = re.search(r'^version = "([^"]+)"', cargo, re.M).group(1)
    expected = _pyproject()["project"]["version"]
    assert APP_VERSION == expected
    assert cargo_version == expected
    assert (ROOT / "python/core/core.py").read_text(encoding="utf-8").count('"1.2.0"') == 0


def test_github_repo_constant():
    from python.core import GITHUB_API_RELEASES, GITHUB_REPO

    assert GITHUB_REPO == "TrKeyboarder/AnTRoid_Ustasi"
    assert GITHUB_API_RELEASES == (
        "https://api.github.com/repos/TrKeyboarder/AnTRoid_Ustasi/releases"
    )


def test_dead_select_flash_engine_removed():
    from python.core import bridge

    assert not hasattr(bridge, "select_flash_engine")


def test_dry_run_short_circuits_bridge(monkeypatch):
    from python.core import bridge

    monkeypatch.setenv("ANTROID_USTASI_DRY_RUN", "1")
    # Even with no built binary present this must not raise BinaryNotFoundError.
    assert bridge._run(["detect-all"]) == {}


def test_hil_hooks_live_in_conftest():
    hil = (ROOT / "tests/test_hil.py").read_text(encoding="utf-8")
    conftest = (ROOT / "tests/conftest.py").read_text(encoding="utf-8")
    assert "def pytest_collection_modifyitems" not in hil
    assert "def pytest_collection_modifyitems" in conftest
    assert "def pytest_addoption" in conftest


def test_firmware_db_blocks_known_bad(tmp_path):
    from python.core import firmware_db

    payload = tmp_path / "fw.img"
    payload.write_bytes(b"corrupt-build")
    digest = hashlib.sha256(b"corrupt-build").hexdigest()
    db = {"version": 1, "entries": {digest: {"reason": "known corrupt build"}}}
    got_digest, entry = firmware_db.check_file(payload, db)
    assert got_digest == digest
    assert entry == {"reason": "known corrupt build"}
    assert firmware_db.check_hash("0" * 64, db) is None


def test_crashpack_scrubs_serials(tmp_path):
    from python.core import crashpack

    text = "serial=R9X123ABC imei 490154203237518 android_id=abcdef1234567890"
    scrubbed = crashpack.scrub_text(text)
    assert "R9X123ABC" not in scrubbed
    assert "490154203237518" not in scrubbed
    assert "abcdef1234567890" not in scrubbed

    log = tmp_path / "bridge.log"
    log.write_text("serial=SECRET1 ok\n", encoding="utf-8")
    out = tmp_path / "pack.tar.gz"
    crashpack.collect_crash_pack(out, log_files=[log])
    assert out.is_file() and out.stat().st_size > 0


def test_report_diff(tmp_path):
    from python.core import report

    summary = {"job_id": "j1", "device_key": "dev1", "job": "Flash Firmware",
               "mode": "ADB", "method": "x", "state": "COMPLETED",
               "duration_s": 1.0}
    text = report.build_report(summary, before={"ro.build": "A"},
                               after={"ro.build": "B"})
    assert "ro.build" in text and "A" in text and "B" in text
    p = report.write_report(tmp_path / "r.md", summary)
    assert p.read_text(encoding="utf-8").startswith("# AnTRoid_Ustası")


def test_job_queue_roundtrip(tmp_path):
    from python.core import job_queue, jobs

    mgr = jobs.JobManager()
    mgr.start_job("dev1", "Flash Firmware", "ADB", "some_method")
    path = tmp_path / "queue.json"
    assert job_queue.save_unfinished(path, mgr) == 1

    mgr2 = jobs.JobManager()
    assert job_queue.load_unfinished(path, mgr2) == 1
    restored = mgr2.active_jobs()
    assert len(restored) == 1
    assert restored[0].device_key == "dev1"
    assert restored[0].state == "CREATED"
