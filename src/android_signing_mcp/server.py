"""Antigravity 等へ Android 署名付きビルド・検証ツールを提供する FastMCP stdio サーバー。"""

from __future__ import annotations

from typing import Any, Literal

from mcp.server.fastmcp import FastMCP

from .config import get_profiles_path, load_config
from .credentials import has_profile_secrets
from .gradle_runner import DEFAULT_GRADLE_TIMEOUT_SEC, build_unsigned_artifact
from .models import SigningMcpError
from .signer import sign_artifact
from .toolchain import diagnose_toolchain
from .verifier import verify_artifact

mcp = FastMCP("android-signing-mcp")


def _error_payload(exc: Exception, **extra: Any) -> dict[str, Any]:
    payload: dict[str, Any] = {
        "ok": False,
        "error_type": type(exc).__name__,
        "summary": str(exc),
    }
    payload.update(extra)
    return payload


@mcp.tool()
def android_signing_doctor() -> dict[str, Any]:
    """パスワード値を読み取らずに、JDK(jarsigner/keytool)・Android SDK(apksigner/zipalign)・keyring・プロファイル設定の稼働可否を診断する。"""
    try:
        diag = diagnose_toolchain()
        return {
            "ok": len(diag.issues) == 0,
            **diag.to_dict(),
        }
    except SigningMcpError as exc:
        return _error_payload(exc)


@mcp.tool()
def android_list_profiles() -> dict[str, Any]:
    """登録済みの署名プロファイル一覧(キーストア存在有無・OS資格情報の登録有無のみ、秘密情報は完全マスク)を返す。"""
    try:
        from pathlib import Path

        cfg = load_config()
        items = [
            profile.to_masked_dict(
                keystore_exists=Path(profile.keystore_path).expanduser().is_file(),
                secrets_configured=has_profile_secrets(profile.name),
            )
            for _, profile in sorted(cfg.profiles.items())
        ]
        return {
            "ok": True,
            "config_path": str(get_profiles_path()),
            "allowed_packages": list(cfg.allowed_packages),
            "profiles": items,
        }
    except SigningMcpError as exc:
        return _error_payload(exc)


@mcp.tool()
def android_build_unsigned(
    project_dir: str,
    artifact_kind: Literal["aab", "apk"] = "aab",
    module: str = "app",
    variant: str = "release",
    retry_on_lock: bool = True,
    no_daemon: bool = False,
    timeout_sec: int = DEFAULT_GRADLE_TIMEOUT_SEC,
    dry_run: bool = False,
) -> dict[str, Any]:
    """指定 Android プロジェクトで未署名 `.aab`(bundleRelease)または `.apk`(assembleRelease)をビルドする。ロック競合時は `--stop` 再試行可。"""
    try:
        res = build_unsigned_artifact(
            project_dir,
            artifact_kind=artifact_kind,
            module=module,
            variant=variant,
            retry_on_lock=retry_on_lock,
            no_daemon=no_daemon,
            timeout_sec=timeout_sec,
            dry_run=dry_run,
        )
        return res.to_dict()
    except SigningMcpError as exc:
        return _error_payload(exc, project_dir=project_dir, artifact_kind=artifact_kind)


@mcp.tool()
def android_sign_artifact(
    input_path: str,
    profile: str = "default",
    output_path: str | None = None,
    artifact_kind: Literal["aab", "apk"] | None = None,
    package_name: str | None = None,
    dry_run: bool = False,
) -> dict[str, Any]:
    """未署名 `.aab`(jarsigner)または `.apk`(zipalign + apksigner)を OS 資格情報ストアのパスワードを用いて署名する。"""
    try:
        res = sign_artifact(
            input_path,
            profile_name=profile,
            output_path=output_path,
            artifact_kind=artifact_kind,
            package_name_override=package_name,
            dry_run=dry_run,
        )
        return res.to_dict()
    except SigningMcpError as exc:
        return _error_payload(exc, profile=profile, input_path=input_path)


@mcp.tool()
def android_verify_artifact(
    artifact_path: str,
    artifact_kind: Literal["aab", "apk"] | None = None,
    require_signature: bool = True,
    baseline_path: str | None = None,
    expected_package: str | None = None,
    fail_on_manifest_diff: bool = False,
) -> dict[str, Any]:
    """`.aab` / `.apk` の署名検証・16KB ELF整列・debugsymbols・proguard.map・テスト用AdMob ID・SHA-256・Manifest/第4条差分を一括検査する。"""
    try:
        res = verify_artifact(
            artifact_path,
            artifact_kind=artifact_kind,
            require_signature=require_signature,
            baseline_path=baseline_path,
            expected_package=expected_package,
            fail_on_manifest_diff=fail_on_manifest_diff,
        )
        return res.to_dict()
    except SigningMcpError as exc:
        return _error_payload(exc, artifact_path=artifact_path)


@mcp.tool()
def android_build_signed(
    project_dir: str,
    profile: str = "default",
    artifact_kind: Literal["aab", "apk"] = "aab",
    module: str = "app",
    variant: str = "release",
    output_path: str | None = None,
    package_name: str | None = None,
    retry_on_lock: bool = True,
    no_daemon: bool = False,
    timeout_sec: int = DEFAULT_GRADLE_TIMEOUT_SEC,
    dry_run: bool = False,
    baseline_path: str | None = None,
    expected_package: str | None = None,
    fail_on_manifest_diff: bool = False,
) -> dict[str, Any]:
    """未署名リリースビルド→OS資格情報ストア参照による署名→署名・16KB・テストID一括検証までを1コールで完結させる統合ツール。"""
    try:
        build_res = build_unsigned_artifact(
            project_dir,
            artifact_kind=artifact_kind,
            module=module,
            variant=variant,
            retry_on_lock=retry_on_lock,
            no_daemon=no_daemon,
            timeout_sec=timeout_sec,
            dry_run=dry_run,
        )
        if not build_res.ok:
            return {
                "ok": False,
                "dry_run": dry_run,
                "stage": "build",
                "build": build_res.to_dict(),
                "summary": build_res.summary,
            }

        if dry_run:
            return {
                "ok": True,
                "dry_run": True,
                "stage": "dry_run",
                "build": build_res.to_dict(),
                "profile": profile,
                "summary": (
                    f"[dry_run] {build_res.summary} -> プロファイル '{profile}' で署名・検証予定"
                ),
            }

        assert build_res.artifact_path is not None
        sign_res = sign_artifact(
            build_res.artifact_path,
            profile_name=profile,
            output_path=output_path,
            artifact_kind=artifact_kind,
            package_name_override=package_name,
            dry_run=False,
        )
        if not sign_res.ok:
            return {
                "ok": False,
                "dry_run": False,
                "stage": "sign",
                "build": build_res.to_dict(),
                "sign": sign_res.to_dict(),
                "summary": sign_res.summary,
            }

        verify_res = verify_artifact(
            sign_res.output_path,
            artifact_kind=artifact_kind,
            require_signature=True,
            baseline_path=baseline_path,
            expected_package=expected_package,
            fail_on_manifest_diff=fail_on_manifest_diff,
        )
        return {
            "ok": verify_res.ok,
            "dry_run": False,
            "stage": "verify",
            "signed_artifact_path": sign_res.output_path,
            "build": build_res.to_dict(),
            "sign": sign_res.to_dict(),
            "verify": verify_res.to_dict(),
            "summary": verify_res.summary,
        }
    except SigningMcpError as exc:
        return _error_payload(exc, project_dir=project_dir, profile=profile)


def main() -> None:
    """FastMCP stdio サーバーを起動する。"""
    mcp.run()


if __name__ == "__main__":
    main()
