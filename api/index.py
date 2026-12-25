"""Vercel serverless entrypoint for MANTIS.

Vercel's Python runtime looks for an ASGI callable named ``app`` in this module.
The project root is added to ``sys.path`` so the ``app`` package (application
code) resolves no matter where the function bundle is unpacked.
"""

from __future__ import annotations

import sys
from pathlib import Path

_ROOT = Path(__file__).resolve().parent.parent
if str(_ROOT) not in sys.path:
    sys.path.insert(0, str(_ROOT))

from app.main import app  # noqa: E402  (import after sys.path setup)

__all__ = ["app"]
