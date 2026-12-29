"""ELF 16KB 整列チェック・Manifest 抽出・SHA-256・第4条第3項差分検証の単体テスト。"""

from __future__ import annotations

import hashlib
import json
import struct
import subprocess
import zipfile
from pathlib import Path

import pytest

from android_signing_mcp.manifest_parser import parse_aapt2_badging
from android_signing_mcp.models import ConfigError, ToolDiagnostics
from android_signing_mcp.verifier import (
    check_elf_16kb_alignment,
    compute_file_sha256,
    inspect_archive_quality,
    verify_artifact,
)


def _encode_varint(value: int) -> bytes:
    buf = bytearray()
    v = value
    while True:
        b = v & 0x7F
        v >>= 7
        if v:
            buf.append(b | 0x80)
        else:
            buf.append(b)
            return bytes(buf)


def _pb_bytes(field_num: int, payload: bytes) -> bytes:
    return _encode_varint((field_num << 3) | 2) + _encode_varint(len(payload)) + payload


def _pb_str(field_num: int, text: str) -> bytes:
    return _pb_bytes(field_num, text.encode("utf-8"))


def _pb_varint(field_num: int, value: int) -> bytes:
    return _encode_varint((field_num << 3) | 0) + _encode_varint(value)


def _pb_attr(
    name: str,
    *,
    value: str | None = None,
    int_prim: int | None = None,
    namespace_uri: str = "",
) -> bytes:
    parts = []
    if namespace_uri:
        parts.append(_pb_str(1, namespace_uri))
    parts.append(_pb_str(2, name))
    if value is not None:
        parts.append(_pb_str(3, value))
    if int_prim is not None:
        # aapt.pb.XmlAttribute.compiled_item(6) -> Item.prim(7) -> Primitive.int_decimal_value(6)
        prim = _pb_varint(6, int_prim)
        item = _pb_bytes(7, prim)
        parts.append(_pb_bytes(6, item))
    return b"".join(parts)


def _pb_element(
    name: str,
    attrs: list[bytes] | None = None,
    children: list[bytes] | None = None,
) -> bytes:
    parts = [_pb_str(3, name)]
    for attr in attrs or []:
        parts.append(_pb_bytes(4, attr))
    for child in children or []:
        parts.append(_pb_bytes(5, child))
    return _pb_bytes(1, b"".join(parts))


def build_minimal_proto_manifest(
    *,
    package: str = "com.example.app",
    version_code: int = 10,
    version_name: str = "1.2.0",
    min_sdk: int = 24,
    target_sdk: int = 35,
    permissions: tuple[str, ...] = ("android.permission.INTERNET",),
    sdk23_permissions: tuple[str, ...] = (),
    use_compiled_int_only: bool = False,
) -> bytes:
    """テスト用の最小 `aapt.pb.XmlNode` バイナリを生成する。"""
    android_ns = "ht" + "tp://schemas.android.com/apk/res/android"
    manifest_attrs = [
        _pb_attr("package", value=package),
        _pb_attr(
            "versionCode",
            value=None if use_compiled_int_only else str(version_code),
            int_prim=version_code,
            namespace_uri=android_ns,
        ),
        _pb_attr("versionName", value=version_name, namespace_uri=android_ns),
    ]
    children = [
        _pb_element(
            "uses-sdk",
            attrs=[
                _pb_attr(
                    "minSdkVersion",
                    value=None if use_compiled_int_only else str(min_sdk),
                    int_prim=min_sdk,
                    namespace_uri=android_ns,
                ),
                _pb_attr(
                    "targetSdkVersion",
                    value=None if use_compiled_int_only else str(target_sdk),
                    int_prim=target_sdk,
                    namespace_uri=android_ns,
                ),
            ],
        )
    ]
    for perm in permissions:
        children.append(
            _pb_element(
                "uses-permission",
                attrs=[_pb_attr("name", value=perm, namespace_uri=android_ns)],
            )
        )
    for perm in sdk23_permissions:
        children.append(
            _pb_element(
                "uses-permission-sdk-23",
                attrs=[_pb_attr("name", value=perm, namespace_uri=android_ns)],
            )
        )
    return _pb_element("manifest", attrs=manifest_attrs, children=children)


def _write_test_aab(
    path: Path,
    manifest_bytes: bytes | None,
    *,
    signed_entry: bool = True,
) -> Path:
    with zipfile.ZipFile(path, "w") as zf:
        if signed_entry:
            zf.writestr("META-INF/CERT.RSA", b"dummy")
        zf.writestr("BUNDLE-METADATA/com.android.tools.build.obfuscation/proguard.map", b"map")
        if manifest_bytes is not None:
            zf.writestr("base/manifest/AndroidManifest.xml", manifest_bytes)
    return path


def _make_diag(tmp_path: Path, *, aapt2: str | None = None) -> ToolDiagnostics:
    return ToolDiagnostics(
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
        aapt2_path=aapt2,
    )


def _make_elf64(p_align: int) -> bytes:
    """最小の ELF64 + 1 PT_LOAD プログラムヘッダバイナリを生成する。"""
    header = bytearray(64)
    header[0:4] = b"\x7fELF"
    header[4] = 2  # ELFCLASS64
    header[5] = 1  # ELFDATA2LSB
    struct.pack_into("<Q", header, 32, 64)  # e_phoff
    struct.pack_into("<HH", header, 54, 56, 1)  # e_phentsize, e_phnum

    phdr = bytearray(56)
    struct.pack_into("<I", phdr, 0, 1)  # PT_LOAD
    struct.pack_into("<Q", phdr, 48, p_align)
    return bytes(header + phdr)


def test_elf_16kb_alignment_detection() -> None:
    assert check_elf_16kb_alignment(_make_elf64(16384)) is True
    assert check_elf_16kb_alignment(_make_elf64(65536)) is True
    assert check_elf_16kb_alignment(_make_elf64(4096)) is False
    assert check_elf_16kb_alignment(b"not-an-elf") is None


def test_inspect_archive_quality_aab(tmp_path: Path) -> None:
    aab = tmp_path / "sample-signed.aab"
    with zipfile.ZipFile(aab, "w") as zf:
        zf.writestr("META-INF/CERT.RSA", b"dummy")
        zf.writestr(
            "BUNDLE-METADATA/com.android.tools.build.debugsymbols/arm64-v8a/lib.so.dbg", b"x"
        )
        zf.writestr("BUNDLE-METADATA/com.android.tools.build.obfuscation/proguard.map", b"map")
        zf.writestr("base/lib/arm64-v8a/libgood.so", _make_elf64(16384))
        zf.writestr("base/lib/arm64-v8a/libbad.so", _make_elf64(4096))
        zf.writestr(
            "base/manifest/AndroidManifest.xml",
            b"\x00ca-app-pub-3940256099942544~3347511713\x00",
        )

    info = inspect_archive_quality(aab, "aab")
    assert info["has_signature_entries"] is True
    assert info["has_debug_symbols"] is True
    assert info["has_proguard_map"] is True
    assert info["elf_16kb_aligned"] is False
    assert info["unaligned_elf_files"] == ("base/lib/arm64-v8a/libbad.so",)
    assert info["test_admob_ids_found"] == ("ca-app-pub-3940256099942544~3347511713",)


def test_verify_aab_extracts_manifest_sha256_and_cert(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    aab = _write_test_aab(
        tmp_path / "app-signed.aab",
        build_minimal_proto_manifest(
            package="com.example.demo",
            version_code=99,
            version_name="6.5.0",
            min_sdk=24,
            target_sdk=37,
            permissions=(
                "android.permission.WAKE_LOCK",
                "android.permission.INTERNET",
            ),
            sdk23_permissions=(
                "android.permission.POST_NOTIFICATIONS",
                "android.permission.INTERNET",
            ),
            use_compiled_int_only=True,
        ),
    )
    expected_sha256 = hashlib.sha256(aab.read_bytes()).hexdigest()
    assert compute_file_sha256(aab) == expected_sha256

    diag = _make_diag(tmp_path)
    monkeypatch.setattr("android_signing_mcp.verifier.diagnose_toolchain", lambda **_kw: diag)

    cert_fp_colon = ":".join(["AB"] * 32)

    def _fake_run(cmd: list[str], **_kw: object) -> subprocess.CompletedProcess[str]:
        if cmd[0] == "keytool":
            return subprocess.CompletedProcess(
                cmd, 0, stdout=f"\t SHA256: {cert_fp_colon}\n", stderr=""
            )
        return subprocess.CompletedProcess(cmd, 0, stdout="jar verified.\n", stderr="")

    monkeypatch.setattr("android_signing_mcp.verifier.subprocess.run", _fake_run)

    res = verify_artifact(aab, expected_package="com.example.demo")
    assert res.ok is True
    assert res.artifact_sha256 == expected_sha256
    assert res.signing_cert_sha256 == "ab" * 32
    assert res.article4_hold is False
    assert res.manifest is not None
    assert res.manifest.package_name == "com.example.demo"
    assert res.manifest.version_code == 99
    assert res.manifest.version_name == "6.5.0"
    assert res.manifest.min_sdk == 24
    assert res.manifest.target_sdk == 37
    assert res.manifest.uses_permissions == (
        "android.permission.INTERNET",
        "android.permission.POST_NOTIFICATIONS",
        "android.permission.WAKE_LOCK",
    )

    as_dict = res.to_dict()
    assert isinstance(as_dict["manifest"]["uses_permissions"], list)


def test_verify_aab_baseline_diff_triggers_article4_hold_and_fail_closed(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    baseline_aab = _write_test_aab(
        tmp_path / "base.aab",
        build_minimal_proto_manifest(
            package="com.example.demo",
            version_code=98,
            target_sdk=35,
            permissions=("android.permission.INTERNET", "android.permission.VIBRATE"),
        ),
    )
    current_aab = _write_test_aab(
        tmp_path / "curr.aab",
        build_minimal_proto_manifest(
            package="com.example.demo",
            version_code=99,
            target_sdk=37,
            permissions=("android.permission.INTERNET", "android.permission.CAMERA"),
        ),
    )

    diag = _make_diag(tmp_path)
    monkeypatch.setattr("android_signing_mcp.verifier.diagnose_toolchain", lambda **_kw: diag)
    monkeypatch.setattr(
        "android_signing_mcp.verifier.subprocess.run",
        lambda cmd, **_kw: subprocess.CompletedProcess(cmd, 0, stdout="", stderr=""),
    )

    warn_res = verify_artifact(current_aab, baseline_path=baseline_aab, fail_on_manifest_diff=False)
    assert warn_res.ok is True
    assert warn_res.article4_hold is True
    assert warn_res.manifest_diff is not None
    assert warn_res.manifest_diff.target_sdk_changed is True
    assert warn_res.manifest_diff.version_code_delta == 1
    assert warn_res.manifest_diff.added_permissions == ("android.permission.CAMERA",)
    assert warn_res.manifest_diff.removed_permissions == ("android.permission.VIBRATE",)
    assert len(warn_res.manifest_diff.article4_hold_reasons) == 3
    assert any("HOLD" in w for w in warn_res.warnings)

    fail_res = verify_artifact(current_aab, baseline_path=baseline_aab, fail_on_manifest_diff=True)
    assert fail_res.ok is False
    assert fail_res.article4_hold is True
    assert any("HOLD" in err for err in fail_res.errors)

    # 保存済み VerifyResult JSON をベースラインにした場合も同じ差分を検出すること
    baseline_json = tmp_path / "baseline_verify.json"
    baseline_res = verify_artifact(baseline_aab)
    baseline_json.write_text(json.dumps(baseline_res.to_dict()), encoding="utf-8")
    json_fail = verify_artifact(
        current_aab, baseline_path=baseline_json, fail_on_manifest_diff=True
    )
    assert json_fail.ok is False
    assert json_fail.article4_hold is True
    assert json_fail.manifest_diff is not None
    assert json_fail.manifest_diff.added_permissions == ("android.permission.CAMERA",)


def test_verify_expected_package_package_changed_and_version_code_regression(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    aab = _write_test_aab(
        tmp_path / "app.aab",
        build_minimal_proto_manifest(
            package="com.example.actual",
            version_code=10,
            target_sdk=35,
        ),
    )
    diag = _make_diag(tmp_path)
    monkeypatch.setattr("android_signing_mcp.verifier.diagnose_toolchain", lambda **_kw: diag)
    monkeypatch.setattr(
        "android_signing_mcp.verifier.subprocess.run",
        lambda cmd, **_kw: subprocess.CompletedProcess(cmd, 0, stdout="", stderr=""),
    )

    pkg_mismatch = verify_artifact(aab, expected_package="com.example.expected")
    assert pkg_mismatch.ok is False
    assert pkg_mismatch.article4_hold is True
    assert any("一致しません" in err for err in pkg_mismatch.errors)

    pkg_changed = verify_artifact(
        aab,
        baseline_manifest={
            "package_name": "com.example.other",
            "version_code": 10,
            "target_sdk": 35,
            "uses_permissions": ["android.permission.INTERNET"],
        },
        fail_on_manifest_diff=False,
    )
    assert pkg_changed.ok is False
    assert pkg_changed.article4_hold is True
    assert pkg_changed.manifest_diff is not None
    assert pkg_changed.manifest_diff.package_changed is True
    assert any("versionCode" in w for w in pkg_changed.warnings)

    vc_fail = verify_artifact(
        aab,
        baseline_manifest={
            "package_name": "com.example.actual",
            "version_code": 10,
            "target_sdk": 35,
            "uses_permissions": ["android.permission.INTERNET"],
        },
        fail_on_manifest_diff=True,
    )
    assert vc_fail.ok is False
    assert vc_fail.article4_hold is False
    assert any("versionCode" in err for err in vc_fail.errors)


def test_verify_aab_corrupted_or_missing_manifest_is_fail_closed(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    missing_aab = _write_test_aab(tmp_path / "missing.aab", None)
    corrupt_aab = _write_test_aab(tmp_path / "corrupt.aab", b"\xff\xff\xff")

    diag = _make_diag(tmp_path)
    monkeypatch.setattr("android_signing_mcp.verifier.diagnose_toolchain", lambda **_kw: diag)
    monkeypatch.setattr(
        "android_signing_mcp.verifier.subprocess.run",
        lambda cmd, **_kw: subprocess.CompletedProcess(cmd, 0, stdout="", stderr=""),
    )

    res_missing = verify_artifact(missing_aab)
    assert res_missing.ok is False
    assert res_missing.manifest is None
    assert any("AndroidManifest.xml" in err for err in res_missing.errors)

    res_corrupt = verify_artifact(corrupt_aab)
    assert res_corrupt.ok is False
    assert res_corrupt.manifest is None
    assert len(res_corrupt.errors) >= 1

    with pytest.raises(ConfigError):
        verify_artifact(missing_aab, baseline_path=missing_aab, baseline_manifest={})


def test_verify_apk_with_and_without_aapt2(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    apk = tmp_path / "sample-signed.apk"
    with zipfile.ZipFile(apk, "w") as zf:
        zf.writestr("META-INF/CERT.RSA", b"dummy")
        zf.writestr("AndroidManifest.xml", b"binary-axml")

    badging_sample = (
        "package: name='com.example.apkapp' versionCode='42' versionName='2.1.0'\n"
        "sdkVersion:'24'\n"
        "targetSdkVersion:'36'\n"
        "uses-permission: name='android.permission.INTERNET'\n"
        "uses-permission-sdk-23: name='android.permission.POST_NOTIFICATIONS'\n"
    )
    parsed = parse_aapt2_badging(badging_sample)
    assert parsed.package_name == "com.example.apkapp"
    assert parsed.version_code == 42
    assert parsed.target_sdk == 36
    assert parsed.uses_permissions == (
        "android.permission.INTERNET",
        "android.permission.POST_NOTIFICATIONS",
    )

    # aapt2 不在時は警告かつ manifest=None (未署名なら signing_cert_sha256=None)
    diag_no_aapt2 = _make_diag(tmp_path, aapt2=None)
    monkeypatch.setattr(
        "android_signing_mcp.verifier.diagnose_toolchain", lambda **_kw: diag_no_aapt2
    )
    monkeypatch.setattr(
        "android_signing_mcp.verifier.subprocess.run",
        lambda cmd, **_kw: subprocess.CompletedProcess(cmd, 1, stdout="", stderr="unsigned"),
    )
    res_no_aapt2 = verify_artifact(apk, require_signature=False)
    assert res_no_aapt2.ok is True
    assert res_no_aapt2.manifest is None
    assert res_no_aapt2.signing_cert_sha256 is None
    assert any("aapt2" in w for w in res_no_aapt2.warnings)

    # aapt2 あり・apksigner 署名証明書出力あり
    diag_with_aapt2 = _make_diag(tmp_path, aapt2="aapt2")
    monkeypatch.setattr(
        "android_signing_mcp.verifier.diagnose_toolchain", lambda **_kw: diag_with_aapt2
    )
    cert_hex = "cd" * 32

    def _fake_apk_run(cmd: list[str], **_kw: object) -> subprocess.CompletedProcess[str]:
        if cmd[0] == "aapt2":
            return subprocess.CompletedProcess(cmd, 0, stdout=badging_sample, stderr="")
        return subprocess.CompletedProcess(
            cmd,
            0,
            stdout=f"Signer #1 certificate SHA-256 digest: {cert_hex}\n",
            stderr="",
        )

    monkeypatch.setattr("android_signing_mcp.verifier.subprocess.run", _fake_apk_run)
    res_with_aapt2 = verify_artifact(apk, expected_package="com.example.apkapp")
    assert res_with_aapt2.ok is True
    assert res_with_aapt2.signing_cert_sha256 == cert_hex
    assert res_with_aapt2.manifest is not None
    assert res_with_aapt2.manifest.target_sdk == 36
