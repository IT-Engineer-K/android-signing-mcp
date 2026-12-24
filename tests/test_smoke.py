"""パッケージメタデータとインポートのスモークテスト。"""

from __future__ import annotations

import unittest

import android_signing_mcp


class TestSmoke(unittest.TestCase):
    def test_version_is_defined(self) -> None:
        self.assertTrue(bool(android_signing_mcp.__version__))


if __name__ == "__main__":
    unittest.main()
