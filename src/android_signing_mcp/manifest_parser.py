"""AAB (Protobuf XML) / APK (`aapt2`) の AndroidManifest 抽出および差分比較。"""

from __future__ import annotations

import json
import re
import subprocess
import zipfile
from collections.abc import Mapping
from pathlib import Path
from typing import Any

from .models import (
    CommandExecutionError,
    ConfigError,
    ManifestDiff,
    ManifestMetadata,
    VerificationError,
)

AAB_MANIFEST_ENTRY = "base/manifest/AndroidManifest.xml"
ANDROID_NS_SUFFIX = "/apk/res/android"

_AAPT2_PACKAGE_RE = re.compile(r"^package:\s+(.*)$", re.MULTILINE)
_AAPT2_NAME_RE = re.compile(r"\bname='([^']*)'")
_AAPT2_VC_RE = re.compile(r"\bversionCode='(\d+)'")
_AAPT2_VN_RE = re.compile(r"\bversionName='([^']*)'")
_AAPT2_MIN_SDK_RE = re.compile(r"^(?:sdkVersion|minSdkVersion):'(\d+)'", re.MULTILINE)
_AAPT2_TARGET_SDK_RE = re.compile(r"^targetSdkVersion:'(\d+)'", re.MULTILINE)
_AAPT2_PERM_RE = re.compile(r"^uses-permission(?:-sdk-23)?:\s*(?:name=)?'([^']+)'", re.MULTILINE)


def _read_varint(buf: bytes, pos: int) -> tuple[int, int]:
    val = 0
    shift = 0
    while pos < len(buf):
        byte = buf[pos]
        pos += 1
        val |= (byte & 0x7F) << shift
        if not (byte & 0x80):
            return val, pos
        shift += 7
        if shift > 63:
            raise VerificationError("Protobuf varint が上限を超えています。")
    raise VerificationError("Protobuf varint の途中でデータが終了しました。")


def _iter_proto_fields(buf: bytes) -> list[tuple[int, int, int | bytes]]:
    pos = 0
    fields: list[tuple[int, int, int | bytes]] = []
    while pos < len(buf):
        tag, pos = _read_varint(buf, pos)
        field_num = tag >> 3
        wire_type = tag & 0x07
        if field_num <= 0:
            raise VerificationError("Protobuf フィールド番号が不正です。")
        if wire_type == 0:
            val, pos = _read_varint(buf, pos)
            fields.append((field_num, wire_type, val))
        elif wire_type == 1:
            if pos + 8 > len(buf):
                raise VerificationError("Protobuf 64-bit フィールドが途中で終了しました。")
            fields.append((field_num, wire_type, int.from_bytes(buf[pos : pos + 8], "little")))
            pos += 8
        elif wire_type == 2:
            length, pos = _read_varint(buf, pos)
            if pos + length > len(buf):
                raise VerificationError("Protobuf length-delimited フィールドが範囲外です。")
            fields.append((field_num, wire_type, buf[pos : pos + length]))
            pos += length
        elif wire_type == 5:
            if pos + 4 > len(buf):
                raise VerificationError("Protobuf 32-bit フィールドが途中で終了しました。")
            fields.append((field_num, wire_type, int.from_bytes(buf[pos : pos + 4], "little")))
            pos += 4
        else:
            raise VerificationError(f"未対応の Protobuf wire_type です: {wire_type}")
    return fields


def _decode_utf8(raw: bytes) -> str:
    try:
        return raw.decode("utf-8")
    except UnicodeDecodeError as exc:
        raise VerificationError(f"Manifest 文字列の UTF-8 デコードに失敗しました: {exc}") from exc


def _extract_item_value(item_bytes: bytes) -> str | int | None:
    """`aapt.pb.Item` から文字列またはプリミティブ整数を取り出す。"""
    fields = _iter_proto_fields(item_bytes)
    for fn, wt, val in fields:
        # aapt.pb.Item.prim = field 7 (一部簡易エンコードでは field 6)
        if fn in (7, 6) and wt == 2 and isinstance(val, bytes) and val:
            for pfn, pwt, pval in _iter_proto_fields(val):
                if pfn in (6, 7) and pwt == 0 and isinstance(pval, int):
                    return pval
        if fn in (2, 3) and wt == 2 and isinstance(val, bytes):
            for sfn, swt, sval in _iter_proto_fields(val):
                if sfn == 1 and swt == 2 and isinstance(sval, bytes):
                    return _decode_utf8(sval)
    return None


def _parse_xml_attributes(elem_fields: list[tuple[int, int, int | bytes]]) -> dict[str, str | int]:
    """`aapt.pb.XmlElement` の属性リストを `{name: value}` へ変換する。"""
    attrs: dict[str, str | int] = {}
    for fn, wt, val in elem_fields:
        if fn != 4 or wt != 2 or not isinstance(val, bytes):
            continue
        ns_uri = ""
        name = ""
        str_val: str | None = None
        compiled_val: str | int | None = None
        for afn, awt, aval in _iter_proto_fields(val):
            if afn == 1 and awt == 2 and isinstance(aval, bytes):
                ns_uri = _decode_utf8(aval)
            elif afn == 2 and awt == 2 and isinstance(aval, bytes):
                name = _decode_utf8(aval)
            elif afn == 3 and awt == 2 and isinstance(aval, bytes):
                str_val = _decode_utf8(aval)
            elif afn in (6, 5) and awt == 2 and isinstance(aval, bytes):
                compiled_val = _extract_item_value(aval)

        if not name:
            continue
        if ns_uri and not ns_uri.endswith(ANDROID_NS_SUFFIX):
            continue
        if str_val is not None and str_val != "":
            attrs[name] = str_val
        elif compiled_val is not None:
            attrs[name] = compiled_val
    return attrs


def _coerce_int(value: str | int | None) -> int | None:
    if value is None:
        return None
    if isinstance(value, int):
        return value
    text = value.strip()
    if not text:
        return None
    try:
        return int(text, 0)
    except ValueError:
        return None


def _coerce_str(value: str | int | None) -> str | None:
    if value is None:
        return None
    text = str(value).strip()
    return text or None


def parse_aab_manifest_proto(xml_bytes: bytes) -> ManifestMetadata:
    """AAPT2 Protobuf (`aapt.pb.XmlNode`) バイト列から Manifest メタデータを抽出する。"""
    if not xml_bytes:
        raise VerificationError("Manifest Protobuf データが空です。")

    root_fields = _iter_proto_fields(xml_bytes)
    root_elem_bytes = next(
        (val for fn, wt, val in root_fields if fn == 1 and wt == 2 and isinstance(val, bytes)),
        None,
    )
    if root_elem_bytes is None:
        raise VerificationError("Manifest Protobuf にルート XmlElement が含まれていません。")

    root_elem = _iter_proto_fields(root_elem_bytes)
    root_name = next(
        (
            _decode_utf8(val)
            for fn, wt, val in root_elem
            if fn == 3 and wt == 2 and isinstance(val, bytes)
        ),
        "",
    )
    if root_name != "manifest":
        raise VerificationError(
            f"AndroidManifest ルート要素が 'manifest' ではありません: {root_name!r}"
        )

    root_attrs = _parse_xml_attributes(root_elem)
    package_name = _coerce_str(root_attrs.get("package"))
    version_code = _coerce_int(root_attrs.get("versionCode"))
    version_name = _coerce_str(root_attrs.get("versionName"))

    min_sdk: int | None = None
    target_sdk: int | None = None
    permissions: set[str] = set()

    for fn, wt, val in root_elem:
        if fn != 5 or wt != 2 or not isinstance(val, bytes):
            continue
        child_node = _iter_proto_fields(val)
        child_elem_bytes = next(
            (cv for cfn, cwt, cv in child_node if cfn == 1 and cwt == 2 and isinstance(cv, bytes)),
            None,
        )
        if child_elem_bytes is None:
            continue
        child_elem = _iter_proto_fields(child_elem_bytes)
        child_name = next(
            (
                _decode_utf8(cv)
                for cfn, cwt, cv in child_elem
                if cfn == 3 and cwt == 2 and isinstance(cv, bytes)
            ),
            "",
        )
        if child_name == "uses-sdk":
            sdk_attrs = _parse_xml_attributes(child_elem)
            if min_sdk is None:
                min_sdk = _coerce_int(sdk_attrs.get("minSdkVersion"))
            if target_sdk is None:
                target_sdk = _coerce_int(sdk_attrs.get("targetSdkVersion"))
        elif child_name in ("uses-permission", "uses-permission-sdk-23"):
            perm_attrs = _parse_xml_attributes(child_elem)
            perm_name = _coerce_str(perm_attrs.get("name"))
            if perm_name:
                permissions.add(perm_name)

    return ManifestMetadata(
        package_name=package_name,
        version_code=version_code,
        version_name=version_name,
        min_sdk=min_sdk,
        target_sdk=target_sdk,
        uses_permissions=tuple(sorted(permissions)),
    )


def extract_aab_manifest(aab_path: Path) -> ManifestMetadata:
    """`.aab` アーカイブから `base/manifest/AndroidManifest.xml` を解析する。"""
    try:
        with zipfile.ZipFile(aab_path, "r") as zf:
            try:
                raw = zf.read(AAB_MANIFEST_ENTRY)
            except KeyError as exc:
                raise VerificationError(
                    f"AAB 内に '{AAB_MANIFEST_ENTRY}' が見つかりません。"
                ) from exc
    except zipfile.BadZipFile as exc:
        raise VerificationError(f"AAB ファイルが破損しています: {exc}") from exc

    return parse_aab_manifest_proto(raw)


def parse_aapt2_badging(output: str) -> ManifestMetadata:
    """`aapt2 dump badging` の標準出力から Manifest メタデータを抽出する。"""
    pkg_match = _AAPT2_PACKAGE_RE.search(output)
    if pkg_match is None:
        raise VerificationError("aapt2 出力から package 行を解析できませんでした。")

    pkg_line = pkg_match.group(1)
    name_m = _AAPT2_NAME_RE.search(pkg_line)
    vc_m = _AAPT2_VC_RE.search(pkg_line)
    vn_m = _AAPT2_VN_RE.search(pkg_line)
    min_m = _AAPT2_MIN_SDK_RE.search(output)
    target_m = _AAPT2_TARGET_SDK_RE.search(output)
    perms = {m.group(1).strip() for m in _AAPT2_PERM_RE.finditer(output) if m.group(1).strip()}

    return ManifestMetadata(
        package_name=name_m.group(1).strip() if name_m and name_m.group(1).strip() else None,
        version_code=int(vc_m.group(1)) if vc_m else None,
        version_name=vn_m.group(1).strip() if vn_m and vn_m.group(1).strip() else None,
        min_sdk=int(min_m.group(1)) if min_m else None,
        target_sdk=int(target_m.group(1)) if target_m else None,
        uses_permissions=tuple(sorted(perms)),
    )


def extract_apk_manifest(apk_path: Path, aapt2_path: str) -> ManifestMetadata:
    """`aapt2 dump badging` を実行して `.apk` の Manifest メタデータを抽出する。"""
    try:
        proc = subprocess.run(
            [aapt2_path, "dump", "badging", str(apk_path)],
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=60,
            check=False,
        )
    except (subprocess.TimeoutExpired, OSError) as exc:
        raise CommandExecutionError(f"aapt2 の実行に失敗しました: {exc}") from exc

    if proc.returncode != 0:
        msg = f"{proc.stdout}\n{proc.stderr}".strip()
        tail = "\n".join(msg.splitlines()[-10:])
        raise VerificationError(
            f"aapt2 dump badging が失敗しました (exit={proc.returncode}): {tail}"
        )

    return parse_aapt2_badging(proc.stdout)


def manifest_from_mapping(
    data: Mapping[str, Any], *, context: str = "baseline"
) -> ManifestMetadata:
    """辞書(`ManifestMetadata` 互換)から `ManifestMetadata` を構築する。"""
    raw_pkg = data.get("package_name", data.get("package"))
    package_name = str(raw_pkg).strip() if isinstance(raw_pkg, str) and raw_pkg.strip() else None

    def _opt_int(key: str) -> int | None:
        val = data.get(key)
        if val is None or isinstance(val, bool):
            return None
        if isinstance(val, int):
            return val
        if isinstance(val, str) and val.strip():
            try:
                return int(val.strip(), 0)
            except ValueError as exc:
                raise ConfigError(f"{context} の '{key}' が整数ではありません: {val!r}") from exc
        raise ConfigError(f"{context} の '{key}' の型が不正です: {type(val).__name__}")

    raw_vn = data.get("version_name")
    version_name = str(raw_vn).strip() if isinstance(raw_vn, str) and raw_vn.strip() else None

    raw_perms = data.get("uses_permissions", ())
    if raw_perms is None:
        perms: tuple[str, ...] = ()
    elif isinstance(raw_perms, (list, tuple, set, frozenset)):
        perms = tuple(sorted({str(p).strip() for p in raw_perms if str(p).strip()}))
    else:
        raise ConfigError(f"{context} の 'uses_permissions' は配列で指定してください。")

    return ManifestMetadata(
        package_name=package_name,
        version_code=_opt_int("version_code"),
        version_name=version_name,
        min_sdk=_opt_int("min_sdk"),
        target_sdk=_opt_int("target_sdk"),
        uses_permissions=perms,
    )


def load_baseline_manifest(
    baseline_path: Path,
    *,
    aapt2_path: str | None = None,
) -> ManifestMetadata:
    """前回の `.aab` / `.apk` または保存済み `VerifyResult` JSON からベースラインを取得する。"""
    if not baseline_path.is_file():
        raise ConfigError(f"ベースラインファイルが見つかりません: '{baseline_path}'")

    suffix = baseline_path.suffix.lower()
    if suffix == ".aab":
        return extract_aab_manifest(baseline_path)
    if suffix == ".apk":
        if not aapt2_path:
            raise VerificationError(
                "aapt2 が見つからないため APK ベースラインの Manifest を抽出できません。"
            )
        return extract_apk_manifest(baseline_path, aapt2_path)
    if suffix == ".json":
        try:
            loaded = json.loads(baseline_path.read_text(encoding="utf-8"))
        except (OSError, ValueError) as exc:
            raise ConfigError(f"ベースライン JSON の読み込みに失敗しました: {exc}") from exc
        if not isinstance(loaded, dict):
            raise ConfigError("ベースライン JSON はオブジェクトである必要があります。")
        if "manifest" in loaded:
            inner = loaded["manifest"]
            if inner is None or not isinstance(inner, dict):
                raise VerificationError(
                    "ベースライン VerifyResult JSON に有効な 'manifest' 情報が含まれていません。"
                )
            return manifest_from_mapping(inner, context="baseline.manifest")
        return manifest_from_mapping(loaded, context="baseline")

    raise ConfigError(f"未対応のベースライン拡張子です: '{baseline_path.suffix}'")


def compute_manifest_diff(
    current: ManifestMetadata,
    baseline: ManifestMetadata,
    *,
    baseline_source: str,
) -> ManifestDiff:
    """現行とベースラインの `ManifestMetadata` を比較し、差分と第4条 HOLD 理由を返す。"""
    package_changed = (
        baseline.package_name is not None and current.package_name != baseline.package_name
    )
    version_code_delta = (
        current.version_code - baseline.version_code
        if current.version_code is not None and baseline.version_code is not None
        else None
    )
    target_sdk_changed = (
        baseline.target_sdk is not None and current.target_sdk != baseline.target_sdk
    )

    cur_perms = set(current.uses_permissions)
    base_perms = set(baseline.uses_permissions)
    added_permissions = tuple(sorted(cur_perms - base_perms))
    removed_permissions = tuple(sorted(base_perms - cur_perms))

    hold_reasons: list[str] = []
    if target_sdk_changed:
        hold_reasons.append(
            f"targetSdk が変更されました ({baseline.target_sdk} -> {current.target_sdk})"
        )
    if added_permissions:
        hold_reasons.append(f"AndroidManifest 権限が追加されました: {', '.join(added_permissions)}")
    if removed_permissions:
        hold_reasons.append(
            f"AndroidManifest 権限が削除されました: {', '.join(removed_permissions)}"
        )

    return ManifestDiff(
        baseline_source=baseline_source,
        package_changed=package_changed,
        baseline_version_code=baseline.version_code,
        version_code_delta=version_code_delta,
        baseline_target_sdk=baseline.target_sdk,
        target_sdk_changed=target_sdk_changed,
        added_permissions=added_permissions,
        removed_permissions=removed_permissions,
        article4_hold_reasons=tuple(hold_reasons),
    )
