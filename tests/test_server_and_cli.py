"""MCP サーバーツールおよび CLI コマンドの統合テスト。"""

from __future__ import annotations

import json
import zipfile
from pathlib import Path

import pytest

from android_signing_mcp import cli, server
from android_signing_mcp.models import ToolDiagnostics


def test_cli_main_no_args() -> None:
    assert cli.main([]) == 0


def test_cli_profile_add_and_list(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    monkeypatch.setenv("ANDROID_SIGNING_MCP_CONFIG_DIR", str(tmp_path))
    monkeypatch.setattr("android_signing_mcp.cli.has_profile_secrets", lambda _name: False)

    ks = tmp_path / "my.jks"
    ks.write_bytes(b"ks")

    rc = cli.main(
        [
            "profile",
            "add",
            "--name",
            "demo",
            "--keystore",
            str(ks),
            "--alias",
            "demo-alias",
            "--package",
            "com.example.demo",
        ]
    )
    assert rc == 0
    out_add = json.loads(capsys.readouterr().out)
    assert out_add["ok"] is True
    assert out_add["keystore_exists"] is True

    rc_list = cli.main(["profile", "list"])
    assert rc_list == 0
    out_list = json.loads(capsys.readouterr().out)
    assert len(out_list["profiles"]) == 1
    assert out_list["profiles"][0]["name"] == "demo"
    assert out_list["profiles"][0]["secrets_configured"] is False


def test_mcp_server_doctor_and_dry_run_tools(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setenv("ANDROID_SIGNING_MCP_CONFIG_DIR", str(tmp_path))
    monkeypatch.setattr(
        "android_signing_mcp.server.diagnose_toolchain",
        lambda: ToolDiagnostics(
            java_path="java",
            keytool_path="keytool",
            jarsigner_path="jarsigner",
            apksigner_path="apksigner",
            zipalign_path="zipalign",
            android_sdk_root="/sdk",
            build_tools_version="36.0.0",
            keyring_backend="MemoryKeyring",
            config_path=str(tmp_path / "profiles.json"),
            profiles_count=0,
            issues=(),
        ),
    )

    doc = server.android_signing_doctor()
    assert doc["ok"] is True
    assert doc["ready_for_aab"] is True
    assert doc["ready_for_apk"] is True

    proj = tmp_path / "proj"
    proj.mkdir()
    (proj / "gradlew").write_text("#!/bin/sh\n", encoding="utf-8")
    (proj / "gradlew.bat").write_text("@echo off\n", encoding="utf-8")

    dry = server.android_build_signed(str(proj), profile="default", dry_run=True)
    assert dry["ok"] is True
    assert dry["dry_run"] is True
    assert dry["stage"] == "dry_run"


def test_cli_verify_and_server_verify_with_baseline_diff(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    from tests.test_verifier import build_minimal_proto_manifest

    base_aab = tmp_path / "base.aab"
    curr_aab = tmp_path / "curr.aab"
    for target, ver, sdk in ((base_aab, 1, 35), (curr_aab, 2, 37)):
        with zipfile.ZipFile(target, "w") as zf:
            zf.writestr("META-INF/CERT.RSA", b"dummy")
            zf.writestr("BUNDLE-METADATA/com.android.tools.build.obfuscation/proguard.map", b"map")
            zf.writestr(
                "base/manifest/AndroidManifest.xml",
                build_minimal_proto_manifest(
                    package="com.example.cli",
                    version_code=ver,
                    target_sdk=sdk,
                ),
            )

    diag = ToolDiagnostics(
        java_path="java",
        keytool_path="keytool",
        jarsigner_path="jarsigner",
        apksigner_path="apksigner",
        zipalign_path="zipalign",
        android_sdk_root="/sdk",
        build_tools_version="36.0.0",
        keyring_backend="MemoryKeyring",
        config_path=str(tmp_path / "profiles.json"),
        profiles_count=0,
        issues=(),
        aapt2_path=None,
    )
    monkeypatch.setattr("android_signing_mcp.verifier.diagnose_toolchain", lambda **_kw: diag)
    monkeypatch.setattr(
        "android_signing_mcp.verifier.subprocess.run",
        lambda cmd, **_kw: __import__("subprocess").CompletedProcess(cmd, 0, stdout="", stderr=""),
    )

    rc = cli.main(
        [
            "verify",
            str(curr_aab),
            "--baseline",
            str(base_aab),
            "--expected-package",
            "com.example.cli",
            "--fail-on-manifest-diff",
        ]
    )
    assert rc == 1
    out = json.loads(capsys.readouterr().out)
    assert out["ok"] is False
    assert out["article4_hold"] is True

    mcp_res = server.android_verify_artifact(
        str(curr_aab),
        baseline_path=str(base_aab),
        expected_package="com.example.cli",
        fail_on_manifest_diff=False,
    )
    assert mcp_res["ok"] is True
    assert mcp_res["article4_hold"] is True
