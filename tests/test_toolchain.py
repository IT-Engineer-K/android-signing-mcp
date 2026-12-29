"""ツールチェイン探索(Android Studio2 JBR 優先・JDK 17+ フォールバック)の単体テスト。"""

from __future__ import annotations

from pathlib import Path

import pytest

from android_signing_mcp import toolchain


def _touch_exe(path: Path) -> Path:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_bytes(b"")
    return path


def test_find_jdk_binary_prefers_android_studio2_over_legacy_studio(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(toolchain.sys, "platform", "win32")
    monkeypatch.delenv("JAVA_HOME", raising=False)
    monkeypatch.setenv("PROGRAMFILES", str(tmp_path))
    monkeypatch.setattr(toolchain.shutil, "which", lambda _name: None)

    legacy_java = _touch_exe(tmp_path / "Android" / "Android Studio" / "jbr" / "bin" / "java.exe")
    studio2_java = _touch_exe(tmp_path / "Android" / "Android Studio2" / "jbr" / "bin" / "java.exe")
    studio2_jarsigner = _touch_exe(
        tmp_path / "Android" / "Android Studio2" / "jbr" / "bin" / "jarsigner.exe"
    )
    assert legacy_java.is_file()

    assert toolchain._find_jdk_binary("java") == str(studio2_java)
    assert toolchain._find_jdk_binary("jarsigner") == str(studio2_jarsigner)


def test_find_jdk_binary_falls_back_when_studio_lacks_jbr_bin(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(toolchain.sys, "platform", "win32")
    monkeypatch.delenv("JAVA_HOME", raising=False)
    monkeypatch.setenv("PROGRAMFILES", str(tmp_path))
    monkeypatch.setattr(toolchain.shutil, "which", lambda _name: None)

    # Android Studio / Android Studio1 に jbr/bin が無くても Android Studio2 を検出できること
    (tmp_path / "Android" / "Android Studio" / "jbr" / "lib").mkdir(parents=True)
    (tmp_path / "Android" / "Android Studio1" / "jbr" / "lib").mkdir(parents=True)
    studio2_jarsigner = _touch_exe(
        tmp_path / "Android" / "Android Studio2" / "jbr" / "bin" / "jarsigner.exe"
    )

    assert toolchain._find_jdk_binary("jarsigner") == str(studio2_jarsigner)


def test_find_jdk_binary_skips_jdk_below_17_and_falls_back_to_jdk17(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(toolchain.sys, "platform", "win32")
    monkeypatch.delenv("JAVA_HOME", raising=False)
    monkeypatch.setenv("PROGRAMFILES", str(tmp_path))
    monkeypatch.setattr(toolchain.shutil, "which", lambda _name: None)

    _touch_exe(tmp_path / "Java" / "jdk-11.0.2" / "bin" / "java.exe")
    jdk17_java = _touch_exe(tmp_path / "BellSoft" / "LibericaJDK-17" / "bin" / "java.exe")

    assert toolchain._find_jdk_binary("java") == str(jdk17_java)


def test_diagnose_toolchain_detects_aapt2(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    sdk_root = tmp_path / "sdk"
    bt_dir = sdk_root / "build-tools" / "36.0.0"
    _touch_exe(bt_dir / "apksigner.bat")
    _touch_exe(bt_dir / "zipalign.exe")
    aapt2 = _touch_exe(bt_dir / "aapt2.exe")

    monkeypatch.setattr(toolchain.sys, "platform", "win32")
    monkeypatch.setenv("ANDROID_HOME", str(sdk_root))
    monkeypatch.setenv("ANDROID_SIGNING_MCP_CONFIG_DIR", str(tmp_path / "cfg"))
    monkeypatch.setattr(toolchain, "_find_jdk_binary", lambda name: f"/jdk/{name}")

    diag = toolchain.diagnose_toolchain()
    assert diag.aapt2_path == str(aapt2)
    assert diag.issues == ()
