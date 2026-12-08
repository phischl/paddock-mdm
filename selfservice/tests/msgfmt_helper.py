"""Compiles po/de.po for a test (tools/msgfmt.py, as test_i18n does)."""

from __future__ import annotations

import os
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(ROOT, "tools"))

import msgfmt  # noqa: E402

from paddock_self_service import i18n  # noqa: E402


def compile_de(localedir: str) -> None:
    mo = os.path.join(localedir, "de", "LC_MESSAGES", i18n.DOMAIN + ".mo")
    msgfmt.main(["msgfmt.py", os.path.join(ROOT, "po", "de.po"), mo])
