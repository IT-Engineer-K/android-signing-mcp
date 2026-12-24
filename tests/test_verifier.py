"""ELF 16KB 整列チェックおよびアーカイブ品質検証の単体テスト。"""

from __future__ import annotations

import struct
import zipfile
from pathlib import Path

from android_signing_mcp.verifier import check_elf_16kb_alignment, inspect_archive_quality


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
