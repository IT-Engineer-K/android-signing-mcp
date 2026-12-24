"""Gradle ビルドランナー・署名モジュール(dry_run・ロック再試行・秘密マスク)のテスト。"""

from __future__ import annotations

import subprocess
from pathlib import Path

import pytest

from android_signing_mcp.config import upsert_profile
from android_signing_mcp.credentials import set_profile_secrets
from android_signing_mcp.gradle_runner import build_unsigned_artifact
from android_signing_mcp.models import SigningProfile, ToolDiagnostics
from android_signing_mcp.signer import sign_artifact


class _MemoryKeyring:
    def __init__(self) -> None:
        self._store: dict[tuple[str, str], str] = {}

    def get_password(self, service_name: str, username: str) -> str | None:
        return self._store.get((service_name, username))

    def set_password(self, service_name: str, username: str, password: str) -> None:
        self._store[(service_name, username)] = password

    def delete_password(self, service_name: str, username: str) -> None:
        del self._store[(service_name, username)]


def _create_fake_project(root: Path) -> Path:
    proj = root / "SampleAndroidApp"
    proj.mkdir(parents=True)
    (proj / "gradlew").write_text("#!/bin/sh\n", encoding="utf-8")
    (proj / "gradlew.bat").write_text("@echo off\n", encoding="utf-8")
    return proj


def test_build_unsigned_dry_run(tmp_path: Path) -> None:
    proj = _create_fake_project(tmp_path)
    res = build_unsigned_artifact(proj, artifact_kind="aab", dry_run=True)
    assert res.ok is True
    assert res.dry_run is True
    assert ":app:bundleRelease" in res.task


def test_build_unsigned_lock_retry_and_output_discovery(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    proj = _create_fake_project(tmp_path)
    out_aab = proj / "app" / "build" / "outputs" / "bundle" / "release" / "app-release.aab"
    calls: list[list[str]] = []

    def fake_run(
        cmd: list[str], *, cwd: Path, timeout_sec: int
    ) -> subprocess.CompletedProcess[str]:
        calls.append(cmd)
        if "--stop" in cmd:
            return subprocess.CompletedProcess(cmd, 0, "Daemon stopped", "")
        if len(calls) == 1:
            return subprocess.CompletedProcess(cmd, 1, "", "Could not lock config cache")
        out_aab.parent.mkdir(parents=True, exist_ok=True)
        out_aab.write_bytes(b"PK\x03\x04")
        return subprocess.CompletedProcess(cmd, 0, "BUILD SUCCESSFUL", "")

    monkeypatch.setattr("android_signing_mcp.gradle_runner._run_gradle_command", fake_run)
    res = build_unsigned_artifact(proj, artifact_kind="aab")
    assert res.ok is True
    assert res.daemon_stopped_retried is True
    assert res.artifact_path == str(out_aab)
    assert len(calls) == 3


def test_sign_artifact_dry_run_and_secret_scrubbing(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    ks = tmp_path / "release.jks"
    ks.write_bytes(b"dummy-ks")
    aab = tmp_path / "app-unsigned.aab"
    aab.write_bytes(b"PK\x03\x04")

    upsert_profile(
        SigningProfile(name="default", keystore_path=str(ks), key_alias="rel"),
        config_dir=tmp_path,
    )
    kr = _MemoryKeyring()
    set_profile_secrets("default", "TOP_SECRET_STORE", "TOP_SECRET_KEY", backend=kr)

    monkeypatch.setattr(
        "android_signing_mcp.signer.diagnose_toolchain",
        lambda config_dir=None: ToolDiagnostics(
            java_path="java",
            keytool_path="keytool",
            jarsigner_path="jarsigner",
            apksigner_path="apksigner",
            zipalign_path="zipalign",
            android_sdk_root="/sdk",
            build_tools_version="36.0.0",
            keyring_backend="MemoryKeyring",
            config_path=str(tmp_path / "profiles.json"),
            profiles_count=1,
            issues=(),
        ),
    )

    dry = sign_artifact(
        aab, profile_name="default", config_dir=tmp_path, keyring_backend=kr, dry_run=True
    )
    assert dry.ok is True
    assert dry.dry_run is True
    assert dry.output_path.endswith("app-signed.aab")

    def fake_subprocess_run(*args: object, **kwargs: object) -> subprocess.CompletedProcess[str]:
        return subprocess.CompletedProcess(
            ["jarsigner"],
            1,
            "error with TOP_SECRET_STORE",
            "bad TOP_SECRET_KEY",
        )

    monkeypatch.setattr("android_signing_mcp.signer.subprocess.run", fake_subprocess_run)
    failed = sign_artifact(aab, profile_name="default", config_dir=tmp_path, keyring_backend=kr)
    assert failed.ok is False
    assert "TOP_SECRET_STORE" not in failed.summary
    assert "TOP_SECRET_KEY" not in failed.summary
    assert "***" in failed.summary
