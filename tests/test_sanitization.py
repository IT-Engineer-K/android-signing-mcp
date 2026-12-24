"""リポジトリのサニタイズおよびコーディング規約準拠チェック。"""

from __future__ import annotations

import importlib
import re
import unittest
from pathlib import Path
from typing import Any

REPO_ROOT = Path(__file__).resolve().parent.parent
PACKAGE_NAME = "android_signing_mcp"


class TestRepositorySanitization(unittest.TestCase):
    def test_repo_sanitization(self) -> None:
        try:
            sanitization: Any = importlib.import_module("agent_devtools.sanitization")
        except ImportError:
            self._run_stdlib_fallback()
            return
        sanitization.assert_repo_sanitized(
            REPO_ROOT,
            package_name=PACKAGE_NAME,
            require_py_typed=True,
            require_zero_dependencies=False,
            forbid_library_print=True,
            forbid_library_basic_config=True,
        )

    def _run_stdlib_fallback(self) -> None:
        self.assertTrue((REPO_ROOT / "LICENSE").is_file())
        self.assertTrue((REPO_ROOT / "src" / PACKAGE_NAME / "py.typed").is_file())
        url_re = re.compile("".join(["ht", "tp", "s?://"]), re.IGNORECASE)
        phone_re = re.compile(r"\b0[1-9]\d{0,3}-\d{2,4}-\d{4}\b")
        invoice_re = re.compile(r"\bT\d{13}\b")
        for folder in ("src", "tests"):
            for path in sorted((REPO_ROOT / folder).rglob("*.py")):
                text = path.read_text(encoding="utf-8")
                self.assertLess(len(text.splitlines()), 1000, msg=str(path))
                self.assertIsNone(url_re.search(text), msg=str(path))
                self.assertIsNone(phone_re.search(text), msg=str(path))
                self.assertIsNone(invoice_re.search(text), msg=str(path))


if __name__ == "__main__":
    unittest.main()
