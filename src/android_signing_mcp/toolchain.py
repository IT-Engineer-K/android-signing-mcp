"""JDK および Android SDK ビルドツールチェーンの検出・診断。"""

from __future__ import annotations

import os
import re
import shutil
import sys
from pathlib import Path

from .config import get_profiles_path, load_config
from .credentials import describe_keyring_backend
from .models import ToolDiagnostics

SEMVER_PART_RE = re.compile(r"\d+")


def _version_sort_key(name: str) -> tuple[int, ...]:
    parts = [int(m.group(0)) for m in SEMVER_PART_RE.finditer(name)]
    return tuple(parts) if parts else (0,)


def _iter_win_jdk_bin_dirs(program_files: Path) -> list[Path]:
    """Windows 標準インストール先の JDK/JBR bin 候補を優先順で列挙する。"""
    # Android Studio2 等の番号付き最新版を優先しつつ旧 Android Studio もフォールバックに残す
    studio_dirs = sorted(
        program_files.glob("Android/Android Studio*/jbr/bin"),
        key=lambda folder: _version_sort_key(folder.parent.parent.name),
        reverse=True,
    )
    jdk_dirs: list[Path] = []
    for pattern in (
        "BellSoft/LibericaJDK-*/bin",
        "Eclipse Adoptium/jdk-*/bin",
        "Java/jdk-*/bin",
    ):
        matches = [
            folder
            for folder in program_files.glob(pattern)
            if _version_sort_key(folder.parent.name) >= (17,)
        ]
        jdk_dirs.extend(
            sorted(
                matches,
                key=lambda folder: _version_sort_key(folder.parent.name),
                reverse=True,
            )
        )
    return [*studio_dirs, *jdk_dirs]


def _find_jdk_binary(name: str) -> str | None:
    java_home = os.environ.get("JAVA_HOME", "").strip()
    if java_home:
        candidate = Path(java_home) / "bin" / (f"{name}.exe" if sys.platform == "win32" else name)
        if candidate.is_file():
            return str(candidate)

    found = shutil.which(name)
    if found:
        return found

    if sys.platform == "win32":
        program_files = Path(os.environ.get("PROGRAMFILES", r"C:\Program Files"))
        for folder in _iter_win_jdk_bin_dirs(program_files):
            exe = folder / f"{name}.exe"
            if exe.is_file():
                return str(exe)
    return None


def find_android_sdk_root() -> Path | None:
    """環境変数または標準インストール先から Android SDK ルートを探索する。"""
    for env_name in ("ANDROID_HOME", "ANDROID_SDK_ROOT"):
        raw = os.environ.get(env_name, "").strip()
        if raw:
            path = Path(raw).expanduser()
            if path.is_dir():
                return path.resolve()

    candidates: list[Path] = []
    if sys.platform == "win32":
        local_app_data = os.environ.get("LOCALAPPDATA", "").strip()
        if local_app_data:
            candidates.append(Path(local_app_data) / "Android" / "Sdk")
        candidates.append(Path.home() / "AppData" / "Local" / "Android" / "Sdk")
    elif sys.platform == "darwin":
        candidates.append(Path.home() / "Library" / "Android" / "sdk")
    else:
        candidates.append(Path.home() / "Android" / "Sdk")

    for candidate in candidates:
        if candidate.is_dir():
            return candidate.resolve()
    return None


def find_latest_build_tools(sdk_root: Path | None) -> tuple[str | None, Path | None]:
    """最新の build-tools バージョン名とディレクトリを返す。"""
    if sdk_root is None:
        return None, None
    bt_root = sdk_root / "build-tools"
    if not bt_root.is_dir():
        return None, None
    versions = [p for p in bt_root.iterdir() if p.is_dir()]
    if not versions:
        return None, None
    latest = max(versions, key=lambda p: _version_sort_key(p.name))
    return latest.name, latest


def _find_build_tool(bt_dir: Path | None, stem: str) -> str | None:
    names = [f"{stem}.bat", f"{stem}.exe", stem] if sys.platform == "win32" else [stem]
    if bt_dir is not None:
        for name in names:
            candidate = bt_dir / name
            if candidate.is_file():
                return str(candidate)
    for name in names:
        found = shutil.which(name)
        if found:
            return found
    return None


def diagnose_toolchain(config_dir: Path | None = None) -> ToolDiagnostics:
    """ローカル環境の利用可否とプロファイル設定状況を診断する。"""
    java_path = _find_jdk_binary("java")
    keytool_path = _find_jdk_binary("keytool")
    jarsigner_path = _find_jdk_binary("jarsigner")

    sdk_root = find_android_sdk_root()
    bt_version, bt_dir = find_latest_build_tools(sdk_root)
    apksigner_path = _find_build_tool(bt_dir, "apksigner")
    zipalign_path = _find_build_tool(bt_dir, "zipalign")
    aapt2_path = _find_build_tool(bt_dir, "aapt2")

    issues: list[str] = []
    if jarsigner_path is None:
        issues.append(
            "jarsigner が見つかりません(JDK 17+ を導入し JAVA_HOME または PATH を設定してください)。"
        )
    if sdk_root is None:
        issues.append(
            "Android SDK が見つかりません(ANDROID_HOME または ANDROID_SDK_ROOT を設定してください)。"
        )
    elif apksigner_path is None or zipalign_path is None:
        issues.append("Android SDK build-tools 内に apksigner または zipalign が見つかりません。")

    profiles_path = get_profiles_path(config_dir)
    profiles_count = 0
    try:
        cfg = load_config(config_dir)
        profiles_count = len(cfg.profiles)
    except Exception as exc:
        issues.append(f"設定ファイル検証エラー: {exc}")

    return ToolDiagnostics(
        java_path=java_path,
        keytool_path=keytool_path,
        jarsigner_path=jarsigner_path,
        apksigner_path=apksigner_path,
        zipalign_path=zipalign_path,
        android_sdk_root=str(sdk_root) if sdk_root is not None else None,
        build_tools_version=bt_version,
        keyring_backend=describe_keyring_backend(),
        config_path=str(profiles_path),
        profiles_count=profiles_count,
        issues=tuple(issues),
        aapt2_path=aapt2_path,
    )
