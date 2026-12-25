"""Build a source bundle on demand, so the archive a user downloads is never stale."""

from __future__ import annotations

import io
import zipfile
from pathlib import Path

from .config import ROOT

# Directories that hold runtime state, dependencies or VCS noise. Shipping them would
# leak credentials and inflate the archive.
_EXCLUDED_DIRS = {
    ".venv", "venv", "data", "__pycache__", ".pytest_cache", ".git", ".mypy_cache",
    ".ruff_cache", "node_modules", ".idea", ".vscode",
}
_EXCLUDED_FILES = {".env", ".session_secret"}
_EXCLUDED_SUFFIXES = {".pyc", ".pyo", ".log", ".db", ".db-wal", ".db-shm"}

_TOP_LEVEL = (
    "app", "tests", "README.md", "AGENTS.md", "run.sh", "supervise.sh",
    "requirements.txt", ".env.example",
    # Deployment layer, so the archive can be published as-is.
    "api", "vercel.json", ".vercelignore",
)
_ARCHIVE_ROOT = "mantis-governance-console"


def _wanted(path: Path) -> bool:
    rel = path.relative_to(ROOT)
    if any(part in _EXCLUDED_DIRS for part in rel.parts[:-1]):
        return False
    if path.name in _EXCLUDED_FILES or path.suffix in _EXCLUDED_SUFFIXES:
        return False
    return path.is_file()


def build_bundle() -> tuple[bytes, int]:
    """Return (zip bytes, file count) for the current tree."""
    buffer = io.BytesIO()
    count = 0
    with zipfile.ZipFile(buffer, "w", zipfile.ZIP_DEFLATED) as archive:
        for entry in _TOP_LEVEL:
            target = ROOT / entry
            if target.is_file() and _wanted(target):
                archive.write(target, f"{_ARCHIVE_ROOT}/{entry}")
                count += 1
                continue
            if not target.is_dir():
                continue
            for path in sorted(target.rglob("*")):
                if not _wanted(path):
                    continue
                archive.write(path, f"{_ARCHIVE_ROOT}/{path.relative_to(ROOT)}")
                count += 1
    return buffer.getvalue(), count
