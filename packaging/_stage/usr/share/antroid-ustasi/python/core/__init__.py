"""FlashPilot core package."""

from pathlib import Path as _Path


def _source_version():
    """Version for source runs: pyproject.toml is the single source of truth."""
    try:
        import tomllib

        root = _Path(__file__).resolve().parents[2]
        data = tomllib.loads((root / "pyproject.toml").read_text(encoding="utf-8"))
        return str(data["project"]["version"])
    except Exception:
        return "1.3.2"


try:
    from importlib.metadata import version as _pkg_version

    try:
        APP_VERSION = _pkg_version("antroid-ustasi")
    except Exception:
        APP_VERSION = _source_version()
except Exception:
    APP_VERSION = _source_version()

# Canonical GitHub repo — update checks and links must go through this,
# never a hard-coded owner string scattered across the GUI.
GITHUB_REPO = "TrKeyboarder/AnTRoid_Ustasi"
GITHUB_API_RELEASES = f"https://api.github.com/repos/{GITHUB_REPO}/releases"

__all__ = ["APP_VERSION", "GITHUB_REPO", "GITHUB_API_RELEASES"]
