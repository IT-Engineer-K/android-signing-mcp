"""署名済み `.aab` / `.apk` の署名検証およびリリース品質検査(16KB整列・シンボル・テストID・第4条検査)。"""

from __future__ import annotations

import hashlib
import re
import struct
import subprocess
import zipfile
from collections.abc import Mapping
from pathlib import Path
from typing import Any

from .manifest_parser import (
    compute_manifest_diff,
    extract_aab_manifest,
    extract_apk_manifest,
    load_baseline_manifest,
    manifest_from_mapping,
)
from .models import (
    ArtifactKind,
    CommandExecutionError,
    ConfigError,
    ManifestDiff,
    ManifestMetadata,
    ToolDiagnostics,
    VerificationError,
    VerifyResult,
)
from .toolchain import diagnose_toolchain

ADMOB_TEST_APP_ID = "ca-app-pub-3940256099942544"
ADMOB_TEST_BYTES_UTF8 = ADMOB_TEST_APP_ID.encode("utf-8")
ADMOB_TEST_BYTES_UTF16LE = ADMOB_TEST_APP_ID.encode("utf-16le")
ADMOB_TEST_FULL_RE = re.compile(r"ca-app-pub-3940256099942544(?:/\d+|~\d+)?")

PAGE_SIZE_16KB = 16384
ELF_MAGIC = b"\x7fELF"
PT_LOAD = 1
TARGET_64BIT_ABIS = ("arm64-v8a", "x86_64")
SHA256_CHUNK_SIZE = 65536
CERT_SHA256_RE = re.compile(
    r"SHA-?256(?:\s+digest)?\s*:\s*([0-9A-Fa-f]{2}(?::[0-9A-Fa-f]{2}){31}|[0-9A-Fa-f]{64})",
    re.IGNORECASE,
)


def compute_file_sha256(artifact_path: Path) -> str:
    """対象成果物ファイルの SHA-256 hex digest をチャンク読み込みで算出する。"""
    digest = hashlib.sha256()
    with artifact_path.open("rb") as fh:
        while chunk := fh.read(SHA256_CHUNK_SIZE):
            digest.update(chunk)
    return digest.hexdigest()


def check_elf_16kb_alignment(elf_bytes: bytes) -> bool | None:
    """ELF バイナリの PT_LOAD セグメントが 16KB (`0x4000`) 以上に整列しているか判定する。"""
    if len(elf_bytes) < 64 or elf_bytes[:4] != ELF_MAGIC:
        return None
    ei_class = elf_bytes[4]
    ei_data = elf_bytes[5]
    endian = "<" if ei_data == 1 else ">" if ei_data == 2 else ""
    if not endian:
        return None

    if ei_class == 2:  # ELF64
        e_phoff = struct.unpack_from(f"{endian}Q", elf_bytes, 32)[0]
        e_phentsize, e_phnum = struct.unpack_from(f"{endian}HH", elf_bytes, 54)
        if e_phentsize < 56 or e_phoff == 0 or e_phnum == 0:
            return None
        for idx in range(e_phnum):
            off = e_phoff + idx * e_phentsize
            if off + 56 > len(elf_bytes):
                return None
            p_type = struct.unpack_from(f"{endian}I", elf_bytes, off)[0]
            if p_type == PT_LOAD:
                p_align = struct.unpack_from(f"{endian}Q", elf_bytes, off + 48)[0]
                if p_align < PAGE_SIZE_16KB:
                    return False
        return True

    if ei_class == 1:  # ELF32
        e_phoff = struct.unpack_from(f"{endian}I", elf_bytes, 28)[0]
        e_phentsize, e_phnum = struct.unpack_from(f"{endian}HH", elf_bytes, 42)
        if e_phentsize < 32 or e_phoff == 0 or e_phnum == 0:
            return None
        for idx in range(e_phnum):
            off = e_phoff + idx * e_phentsize
            if off + 32 > len(elf_bytes):
                return None
            p_type = struct.unpack_from(f"{endian}I", elf_bytes, off)[0]
            if p_type == PT_LOAD:
                p_align = struct.unpack_from(f"{endian}I", elf_bytes, off + 28)[0]
                if p_align < PAGE_SIZE_16KB:
                    return False
        return True

    return None


def _is_64bit_so_entry(name: str) -> bool:
    if not name.endswith(".so"):
        return False
    parts = name.split("/")
    return any(abi in parts for abi in TARGET_64BIT_ABIS)


def _scan_admob_test_ids(raw: bytes) -> list[str]:
    found: set[str] = set()
    if ADMOB_TEST_BYTES_UTF8 in raw:
        decoded = raw.decode("utf-8", errors="ignore")
        found.update(ADMOB_TEST_FULL_RE.findall(decoded) or [ADMOB_TEST_APP_ID])
    if ADMOB_TEST_BYTES_UTF16LE in raw:
        decoded_16 = raw.decode("utf-16le", errors="ignore")
        found.update(ADMOB_TEST_FULL_RE.findall(decoded_16) or [ADMOB_TEST_APP_ID])
    return sorted(found)


def inspect_archive_quality(artifact_path: Path, kind: ArtifactKind) -> dict[str, object]:
    """アーカイブ(AAB/APK)内の署名エントリ・シンボル・16KB整列・テストIDを検査する。"""
    has_sig_entries = False
    has_debug_symbols: bool | None = False if kind == "aab" else None
    has_proguard_map: bool | None = False if kind == "aab" else None
    so_checked = 0
    unaligned_so: list[str] = []
    test_ids: set[str] = set()

    with zipfile.ZipFile(artifact_path, "r") as zf:
        names = zf.namelist()
        for name in names:
            upper = name.upper()
            if upper.startswith("META-INF/") and upper.endswith((".SF", ".RSA", ".EC", ".DSA")):
                has_sig_entries = True
            if kind == "aab":
                if "BUNDLE-METADATA/com.android.tools.build.debugsymbols" in name:
                    has_debug_symbols = True
                if name.endswith("proguard.map") and "com.android.tools.build.obfuscation" in name:
                    has_proguard_map = True

            if _is_64bit_so_entry(name):
                so_checked += 1
                aligned = check_elf_16kb_alignment(zf.read(name))
                if aligned is False:
                    unaligned_so.append(name)

            if name.endswith(("AndroidManifest.xml", "resources.arsc")) or (
                name.endswith(".dex") and zf.getinfo(name).file_size <= 25 * 1024 * 1024
            ):
                test_ids.update(_scan_admob_test_ids(zf.read(name)))

    elf_aligned: bool | None = None if so_checked == 0 else (len(unaligned_so) == 0)
    return {
        "has_signature_entries": has_sig_entries,
        "has_debug_symbols": has_debug_symbols,
        "has_proguard_map": has_proguard_map,
        "elf_16kb_aligned": elf_aligned,
        "unaligned_elf_files": tuple(unaligned_so),
        "test_admob_ids_found": tuple(sorted(test_ids)),
    }


def _extract_signing_cert_sha256(
    artifact_path: Path,
    kind: ArtifactKind,
    diag: ToolDiagnostics,
) -> str | None:
    """署名証明書の SHA-256 フィンガープリント(小文字64桁hex)を抽出する。取得不能時は None。"""
    if kind == "aab":
        if not diag.keytool_path:
            return None
        cmd = [diag.keytool_path, "-printcert", "-jarfile", str(artifact_path)]
    else:
        if not diag.apksigner_path:
            return None
        cmd = [diag.apksigner_path, "verify", "--print-certs", str(artifact_path)]

    try:
        proc = subprocess.run(
            cmd,
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=120,
            check=False,
        )
    except (subprocess.TimeoutExpired, OSError) as exc:
        raise CommandExecutionError(f"署名証明書確認コマンドの実行に失敗しました: {exc}") from exc

    if proc.returncode != 0:
        return None

    combined = f"{proc.stdout}\n{proc.stderr}"
    match = CERT_SHA256_RE.search(combined)
    if match is None:
        return None
    normalized = match.group(1).replace(":", "").lower()
    return normalized if len(normalized) == 64 else None


def _verify_signature_external(
    artifact_path: Path,
    kind: ArtifactKind,
    *,
    config_dir: Path | None = None,
    diag: ToolDiagnostics | None = None,
) -> tuple[bool, str | None]:
    resolved_diag = diag if diag is not None else diagnose_toolchain(config_dir=config_dir)
    if kind == "aab":
        if not resolved_diag.jarsigner_path:
            return False, "jarsigner が見つからないため AAB 署名を検証できません。"
        cmd = [resolved_diag.jarsigner_path, "-verify", "-verbose", "-certs", str(artifact_path)]
    else:
        if not resolved_diag.apksigner_path:
            return False, "apksigner が見つからないため APK 署名を検証できません。"
        cmd = [
            resolved_diag.apksigner_path,
            "verify",
            "--verbose",
            "--print-certs",
            str(artifact_path),
        ]

    try:
        proc = subprocess.run(
            cmd,
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=120,
            check=False,
        )
    except (subprocess.TimeoutExpired, OSError) as exc:
        raise CommandExecutionError(f"署名検証コマンドの実行に失敗しました: {exc}") from exc

    if proc.returncode != 0:
        msg = f"{proc.stdout}\n{proc.stderr}".strip()
        tail = "\n".join(msg.splitlines()[-10:])
        return False, f"署名検証コマンドが失敗しました (exit={proc.returncode}): {tail}"
    return True, None


def _extract_manifest_for_artifact(
    path: Path,
    kind: ArtifactKind,
    diag: ToolDiagnostics,
    errors: list[str],
    warnings: list[str],
) -> ManifestMetadata | None:
    if kind == "aab":
        try:
            return extract_aab_manifest(path)
        except VerificationError as exc:
            errors.append(str(exc))
            return None

    if not diag.aapt2_path:
        warnings.append("aapt2 が見つからないため APK の Manifest メタデータを抽出できません。")
        return None
    try:
        return extract_apk_manifest(path, diag.aapt2_path)
    except VerificationError as exc:
        errors.append(str(exc))
        return None


def _resolve_baseline(
    baseline_path: str | Path | None,
    baseline_manifest: Mapping[str, Any] | None,
    diag: ToolDiagnostics,
) -> tuple[ManifestMetadata | None, str | None, str | None]:
    """`(baseline_meta, baseline_source, baseline_error)` を返す。"""
    if baseline_path is not None:
        bpath = Path(baseline_path).expanduser().resolve()
        try:
            return load_baseline_manifest(bpath, aapt2_path=diag.aapt2_path), str(bpath), None
        except VerificationError as exc:
            return None, str(bpath), str(exc)
    if baseline_manifest is not None:
        return manifest_from_mapping(baseline_manifest, context="baseline_manifest"), "inline", None
    return None, None, None


def verify_artifact(
    artifact_path: str | Path,
    *,
    artifact_kind: ArtifactKind | None = None,
    require_signature: bool = True,
    config_dir: Path | None = None,
    baseline_path: str | Path | None = None,
    baseline_manifest: Mapping[str, Any] | None = None,
    expected_package: str | None = None,
    fail_on_manifest_diff: bool = False,
) -> VerifyResult:
    """`.aab` または `.apk` の署名・リリース品質・第4条第3項検査を一括実行する。"""
    if baseline_path is not None and baseline_manifest is not None:
        raise ConfigError("baseline_path と baseline_manifest は同時に指定できません。")

    cleaned_expected_pkg: str | None = None
    if expected_package is not None:
        cleaned_expected_pkg = expected_package.strip()
        if not cleaned_expected_pkg:
            raise ConfigError("expected_package は空文字列にできません。")

    path = Path(artifact_path).expanduser().resolve()
    if not path.is_file():
        raise ConfigError(f"検証対象ファイルが見つかりません: '{path}'")

    if artifact_kind is None:
        suffix = path.suffix.lower()
        if suffix == ".aab":
            kind: ArtifactKind = "aab"
        elif suffix == ".apk":
            kind = "apk"
        else:
            raise ConfigError(f"未対応の拡張子です: '{path.suffix}'")
    else:
        kind = artifact_kind

    artifact_sha256 = compute_file_sha256(path)
    archive = inspect_archive_quality(path, kind)
    diag = diagnose_toolchain(config_dir=config_dir)
    sig_valid, sig_err = _verify_signature_external(path, kind, config_dir=config_dir, diag=diag)
    signing_cert_sha256 = _extract_signing_cert_sha256(path, kind, diag)

    errors: list[str] = []
    warnings: list[str] = []

    if require_signature and not sig_valid:
        errors.append(sig_err or "署名検証に失敗しました。")
    elif not sig_valid and sig_err:
        warnings.append(sig_err)

    unaligned = archive["unaligned_elf_files"]
    assert isinstance(unaligned, tuple)
    if archive["elf_16kb_aligned"] is False:
        errors.append(
            f"16KB ページサイズ未整列の 64-bit .so を検出しました: {', '.join(unaligned)}"
        )

    test_ids = archive["test_admob_ids_found"]
    assert isinstance(test_ids, tuple)
    if test_ids:
        errors.append(f"Google テスト用 AdMob ID が残存しています: {', '.join(test_ids)}")

    has_debug_symbols = archive["has_debug_symbols"]
    has_proguard_map = archive["has_proguard_map"]
    if kind == "aab":
        if archive["elf_16kb_aligned"] is not None and has_debug_symbols is False:
            warnings.append("ネイティブ .so を含みますが debugsymbols メタデータが見つかりません。")
        if has_proguard_map is False:
            warnings.append("AAB 内に proguard.map が見つかりません(難読化未設定または未同梱)。")

    manifest = _extract_manifest_for_artifact(path, kind, diag, errors, warnings)
    manifest_diff: ManifestDiff | None = None
    article4_hold = False

    if cleaned_expected_pkg is not None:
        if manifest is None or manifest.package_name is None:
            errors.append(
                f"Manifest からパッケージ名を取得できないため expected_package ('{cleaned_expected_pkg}') を検証できません。"
            )
            article4_hold = True
        elif manifest.package_name != cleaned_expected_pkg:
            errors.append(
                f"パッケージ名が期待値と一致しません: expected='{cleaned_expected_pkg}', actual='{manifest.package_name}'"
            )
            article4_hold = True

    baseline_meta, baseline_source, baseline_err = _resolve_baseline(
        baseline_path,
        baseline_manifest,
        diag,
    )
    if baseline_err is not None:
        errors.append(baseline_err)
        article4_hold = True
    elif baseline_meta is not None:
        assert baseline_source is not None
        if manifest is None:
            errors.append(
                "対象成果物の Manifest を取得できないためベースライン差分を比較できません。"
            )
            article4_hold = True
        else:
            manifest_diff = compute_manifest_diff(
                manifest,
                baseline_meta,
                baseline_source=baseline_source,
            )
            if manifest_diff.package_changed:
                errors.append(
                    f"パッケージ名がベースラインから変更されています: '{baseline_meta.package_name}' -> '{manifest.package_name}'"
                )
                article4_hold = True
            if manifest_diff.article4_hold_reasons:
                article4_hold = True
                hold_msg = "第4条第3項 HOLD 判定(代表判断が必要): " + "; ".join(
                    manifest_diff.article4_hold_reasons
                )
                if fail_on_manifest_diff:
                    errors.append(hold_msg)
                else:
                    warnings.append(hold_msg)
            if (
                manifest_diff.version_code_delta is not None
                and manifest_diff.version_code_delta <= 0
            ):
                vc_msg = (
                    "versionCode がベースラインから増加していません "
                    f"(baseline={baseline_meta.version_code}, current={manifest.version_code})"
                )
                if fail_on_manifest_diff:
                    errors.append(vc_msg)
                else:
                    warnings.append(vc_msg)

    ok = len(errors) == 0
    summary = (
        f"検証 PASS: {path.name}"
        if ok
        else f"検証 FAIL ({len(errors)}件のエラー): {'; '.join(errors)}"
    )
    return VerifyResult(
        ok=ok,
        artifact_kind=kind,
        artifact_path=str(path),
        signature_valid=sig_valid,
        has_signature_entries=bool(archive["has_signature_entries"]),
        has_debug_symbols=has_debug_symbols if isinstance(has_debug_symbols, bool) else None,
        has_proguard_map=has_proguard_map if isinstance(has_proguard_map, bool) else None,
        elf_16kb_aligned=(
            archive["elf_16kb_aligned"] if isinstance(archive["elf_16kb_aligned"], bool) else None
        ),
        unaligned_elf_files=unaligned,
        test_admob_ids_found=test_ids,
        warnings=tuple(warnings),
        errors=tuple(errors),
        summary=summary,
        artifact_sha256=artifact_sha256,
        signing_cert_sha256=signing_cert_sha256,
        manifest=manifest,
        manifest_diff=manifest_diff,
        article4_hold=article4_hold,
    )
