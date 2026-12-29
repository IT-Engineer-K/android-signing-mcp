"""android-signing-mcp 共通データモデルおよび例外定義。"""

from __future__ import annotations

from dataclasses import asdict, dataclass, field
from typing import Any, Literal

ArtifactKind = Literal["aab", "apk"]


class SigningMcpError(Exception):
    """android-signing-mcp の基底例外。"""


class ConfigError(SigningMcpError):
    """プロファイル・設定ファイルに関するエラー。"""


class CredentialError(SigningMcpError):
    """OS 資格情報ストア(keyring)に関するエラー。"""


class ToolchainError(SigningMcpError):
    """JDK / Android SDK ツールチェーン未検出・不備に関するエラー。"""


class CommandExecutionError(SigningMcpError):
    """外部コマンド実行失敗に関するエラー。"""


class VerificationError(SigningMcpError):
    """成果物検証に関するエラー。"""


@dataclass(frozen=True, slots=True)
class SigningProfile:
    """秘密情報を含まない署名プロファイル定義。"""

    name: str
    keystore_path: str
    key_alias: str
    package_name: str | None = None
    store_type: str = "JKS"
    notes: str = ""

    def to_masked_dict(self, *, keystore_exists: bool, secrets_configured: bool) -> dict[str, Any]:
        """秘匿情報を含まない一覧表示用辞書を返す。"""
        return {
            "name": self.name,
            "keystore_path": self.keystore_path,
            "keystore_exists": keystore_exists,
            "key_alias": self.key_alias,
            "package_name": self.package_name,
            "store_type": self.store_type,
            "secrets_configured": secrets_configured,
            "notes": self.notes,
        }


@dataclass(frozen=True, slots=True)
class SigningConfig:
    """プロファイル群および許可パッケージ制限を保持する設定。"""

    version: int
    allowed_packages: tuple[str, ...] = ()
    profiles: dict[str, SigningProfile] = field(default_factory=dict)


@dataclass(frozen=True, slots=True)
class ToolDiagnostics:
    """ローカル JDK / Android SDK / keyring の診断結果。"""

    java_path: str | None
    keytool_path: str | None
    jarsigner_path: str | None
    apksigner_path: str | None
    zipalign_path: str | None
    android_sdk_root: str | None
    build_tools_version: str | None
    keyring_backend: str
    config_path: str
    profiles_count: int
    issues: tuple[str, ...] = ()
    aapt2_path: str | None = None

    @property
    def ready_for_aab(self) -> bool:
        """AAB 署名に必要なツールが揃っているか。"""
        return self.jarsigner_path is not None

    @property
    def ready_for_apk(self) -> bool:
        """APK 署名に必要なツールが揃っているか。"""
        return self.apksigner_path is not None and self.zipalign_path is not None

    def to_dict(self) -> dict[str, Any]:
        """JSON シリアライズ可能な辞書へ変換する。"""
        data = asdict(self)
        data["issues"] = list(self.issues)
        data["ready_for_aab"] = self.ready_for_aab
        data["ready_for_apk"] = self.ready_for_apk
        return data


@dataclass(frozen=True, slots=True)
class BuildResult:
    """未署名ビルドの実行結果。"""

    ok: bool
    dry_run: bool
    project_dir: str
    task: str
    artifact_kind: ArtifactKind
    artifact_path: str | None
    daemon_stopped_retried: bool
    exit_code: int
    summary: str

    def to_dict(self) -> dict[str, Any]:
        """JSON シリアライズ可能な辞書へ変換する。"""
        return asdict(self)


@dataclass(frozen=True, slots=True)
class SignResult:
    """成果物署名の実行結果。"""

    ok: bool
    dry_run: bool
    profile: str
    artifact_kind: ArtifactKind
    input_path: str
    output_path: str
    exit_code: int
    summary: str

    def to_dict(self) -> dict[str, Any]:
        """JSON シリアライズ可能な辞書へ変換する。"""
        return asdict(self)


@dataclass(frozen=True, slots=True)
class ManifestMetadata:
    """AAB / APK から抽出した AndroidManifest メタデータ。"""

    package_name: str | None
    version_code: int | None
    version_name: str | None
    min_sdk: int | None
    target_sdk: int | None
    uses_permissions: tuple[str, ...] = ()

    def to_dict(self) -> dict[str, Any]:
        """JSON シリアライズ可能な辞書へ変換する。"""
        data = asdict(self)
        data["uses_permissions"] = list(self.uses_permissions)
        return data


@dataclass(frozen=True, slots=True)
class ManifestDiff:
    """ベースライン比較による Manifest 差分および第4条第3項 HOLD 判定。"""

    baseline_source: str
    package_changed: bool
    baseline_version_code: int | None
    version_code_delta: int | None
    baseline_target_sdk: int | None
    target_sdk_changed: bool
    added_permissions: tuple[str, ...]
    removed_permissions: tuple[str, ...]
    article4_hold_reasons: tuple[str, ...]

    def to_dict(self) -> dict[str, Any]:
        """JSON シリアライズ可能な辞書へ変換する。"""
        data = asdict(self)
        data["added_permissions"] = list(self.added_permissions)
        data["removed_permissions"] = list(self.removed_permissions)
        data["article4_hold_reasons"] = list(self.article4_hold_reasons)
        return data


@dataclass(frozen=True, slots=True)
class VerifyResult:
    """署名およびリリース品質検証の実行結果。"""

    ok: bool
    artifact_kind: ArtifactKind
    artifact_path: str
    signature_valid: bool
    has_signature_entries: bool
    has_debug_symbols: bool | None
    has_proguard_map: bool | None
    elf_16kb_aligned: bool | None
    unaligned_elf_files: tuple[str, ...]
    test_admob_ids_found: tuple[str, ...]
    warnings: tuple[str, ...]
    errors: tuple[str, ...]
    summary: str
    artifact_sha256: str = ""
    signing_cert_sha256: str | None = None
    manifest: ManifestMetadata | None = None
    manifest_diff: ManifestDiff | None = None
    article4_hold: bool = False

    def to_dict(self) -> dict[str, Any]:
        """JSON シリアライズ可能な辞書へ変換する。"""
        data = asdict(self)
        data["unaligned_elf_files"] = list(self.unaligned_elf_files)
        data["test_admob_ids_found"] = list(self.test_admob_ids_found)
        data["warnings"] = list(self.warnings)
        data["errors"] = list(self.errors)
        if self.manifest is not None:
            data["manifest"] = self.manifest.to_dict()
        if self.manifest_diff is not None:
            data["manifest_diff"] = self.manifest_diff.to_dict()
        return data
