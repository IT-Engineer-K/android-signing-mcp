"""署名済み `.aab` / `.apk` の署名検証およびリリース品質検査(16KB整列・シンボル・テストID)。"""

from __future__ import annotations

import re
import struct
import subprocess
import zipfile
from pathlib import Path

from .models import ArtifactKind, CommandExecutionError, ConfigError, VerifyResult
from .toolchain import diagnose_toolchain

ADMOB_TEST_APP_ID = "ca-app-pub-3940256099942544"
ADMOB_TEST_BYTES_UTF8 = ADMOB_TEST_APP_ID.encode("utf-8")
ADMOB_TEST_BYTES_UTF16LE = ADMOB_TEST_APP_ID.encode("utf-16le")
ADMOB_TEST_FULL_RE = re.compile(r"ca-app-pub-3940256099942544(?:/\d+|~\d+)?")

PAGE_SIZE_16KB = 16384
ELF_MAGIC = b"\x7fELF"
PT_LOAD = 1
TARGET_64BIT_ABIS = ("arm64-v8a", "x86_64")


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


def _verify_signature_external(
    artifact_path: Path,
    kind: ArtifactKind,
    *,
    config_dir: Path | None = None,
) -> tuple[bool, str | None]:
    diag = diagnose_toolchain(config_dir=config_dir)
    if kind == "aab":
        if not diag.jarsigner_path:
            return False, "jarsigner が見つからないため AAB 署名を検証できません。"
        cmd = [diag.jarsigner_path, "-verify", "-verbose", "-certs", str(artifact_path)]
    else:
        if not diag.apksigner_path:
            return False, "apksigner が見つからないため APK 署名を検証できません。"
        cmd = [diag.apksigner_path, "verify", "--verbose", "--print-certs", str(artifact_path)]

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


def verify_artifact(
    artifact_path: str | Path,
    *,
    artifact_kind: ArtifactKind | None = None,
    require_signature: bool = True,
    config_dir: Path | None = None,
) -> VerifyResult:
    """`.aab` または `.apk` の署名およびリリース品質検証を一括実行する。"""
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

    archive = inspect_archive_quality(path, kind)
    sig_valid, sig_err = _verify_signature_external(path, kind, config_dir=config_dir)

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
    )
