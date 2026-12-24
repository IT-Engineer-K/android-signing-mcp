"""署名プロファイル設定ファイルの読み書きとフェイルクローズ検証。"""

from __future__ import annotations

import json
import os
import re
from pathlib import Path
from typing import Any

from .models import ConfigError, SigningConfig, SigningProfile

CONFIG_DIR_ENV = "ANDROID_SIGNING_MCP_CONFIG_DIR"
PROFILES_FILENAME = "profiles.json"
PROFILE_NAME_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$")
FORBIDDEN_SECRET_KEYS = frozenset(
    {
        "password",
        "storepass",
        "store_password",
        "keypass",
        "key_password",
        "secret",
        "passphrase",
    }
)


def get_config_dir() -> Path:
    """設定ディレクトリのパスを返す(環境変数があれば優先)。"""
    raw = os.environ.get(CONFIG_DIR_ENV, "").strip()
    if raw:
        return Path(raw).expanduser().resolve()
    return (Path.home() / ".android-signing-mcp").resolve()


def get_profiles_path(config_dir: Path | None = None) -> Path:
    """`profiles.json` のフルパスを返す。"""
    base = config_dir if config_dir is not None else get_config_dir()
    return base / PROFILES_FILENAME


def validate_profile_name(name: str) -> str:
    """プロファイル名を検証して正規化する。"""
    cleaned = name.strip()
    if not PROFILE_NAME_RE.match(cleaned):
        raise ConfigError(
            "プロファイル名は英数字で始まり、英数字・`.`・`_`・`-` のみ(最大64文字)で指定してください。"
        )
    return cleaned


def _reject_secret_keys(obj: dict[str, Any], context: str) -> None:
    for key in obj:
        if key.lower() in FORBIDDEN_SECRET_KEYS:
            raise ConfigError(
                f"{context} に秘密情報キー '{key}' が含まれています。"
                "パスワードは設定ファイルに書かず OS 資格情報ストアへ登録してください。"
            )


def load_config(config_dir: Path | None = None) -> SigningConfig:
    """`profiles.json` を読み込み、スキーマと秘密情報非混入を検証する。"""
    path = get_profiles_path(config_dir)
    if not path.exists():
        return SigningConfig(version=1, allowed_packages=(), profiles={})

    try:
        raw_text = path.read_text(encoding="utf-8")
        data = json.loads(raw_text)
    except (OSError, ValueError) as exc:
        raise ConfigError(f"設定ファイル '{path}' の読み込みに失敗しました: {exc}") from exc

    if not isinstance(data, dict):
        raise ConfigError("設定ファイルは JSON オブジェクトである必要があります。")
    _reject_secret_keys(data, "設定ルート")

    version = data.get("version", 1)
    if version != 1:
        raise ConfigError(f"未対応の設定バージョンです: {version!r}")

    raw_allowed = data.get("allowed_packages", [])
    if not isinstance(raw_allowed, list) or not all(
        isinstance(item, str) and item.strip() for item in raw_allowed
    ):
        raise ConfigError("allowed_packages は空でない文字列配列で指定してください。")
    allowed_packages = tuple(item.strip() for item in raw_allowed)

    raw_profiles = data.get("profiles", {})
    if not isinstance(raw_profiles, dict):
        raise ConfigError("profiles は JSON オブジェクトである必要があります。")

    profiles: dict[str, SigningProfile] = {}
    for raw_name, raw_entry in raw_profiles.items():
        if not isinstance(raw_name, str) or not isinstance(raw_entry, dict):
            raise ConfigError(
                "各プロファイル定義は文字列キーとオブジェクト値である必要があります。"
            )
        name = validate_profile_name(raw_name)
        _reject_secret_keys(raw_entry, f"プロファイル '{name}'")

        keystore_path = str(raw_entry.get("keystore_path", "")).strip()
        key_alias = str(raw_entry.get("key_alias", "")).strip()
        if not keystore_path or not key_alias:
            raise ConfigError(f"プロファイル '{name}' には keystore_path と key_alias が必須です。")
        raw_pkg = raw_entry.get("package_name")
        package_name = (
            str(raw_pkg).strip() if isinstance(raw_pkg, str) and raw_pkg.strip() else None
        )
        store_type = str(raw_entry.get("store_type", "JKS")).strip() or "JKS"
        notes = str(raw_entry.get("notes", "")).strip()

        profiles[name] = SigningProfile(
            name=name,
            keystore_path=str(Path(keystore_path).expanduser()),
            key_alias=key_alias,
            package_name=package_name,
            store_type=store_type,
            notes=notes,
        )

    return SigningConfig(
        version=1,
        allowed_packages=allowed_packages,
        profiles=profiles,
    )


def save_config(config: SigningConfig, config_dir: Path | None = None) -> Path:
    """`profiles.json` を UTF-8 で安全に保存する(秘密情報は保存しない)。"""
    path = get_profiles_path(config_dir)
    path.parent.mkdir(parents=True, exist_ok=True)
    payload = {
        "version": config.version,
        "allowed_packages": list(config.allowed_packages),
        "profiles": {
            name: {
                "keystore_path": profile.keystore_path,
                "key_alias": profile.key_alias,
                "package_name": profile.package_name,
                "store_type": profile.store_type,
                "notes": profile.notes,
            }
            for name, profile in sorted(config.profiles.items())
        },
    }
    path.write_text(json.dumps(payload, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    return path


def upsert_profile(
    profile: SigningProfile,
    *,
    config_dir: Path | None = None,
) -> Path:
    """プロファイルを追加または更新する。"""
    validate_profile_name(profile.name)
    config = load_config(config_dir)
    updated = dict(config.profiles)
    updated[profile.name] = profile
    new_cfg = SigningConfig(
        version=config.version,
        allowed_packages=config.allowed_packages,
        profiles=updated,
    )
    return save_config(new_cfg, config_dir)


def get_profile(
    name: str,
    *,
    config_dir: Path | None = None,
    package_name_override: str | None = None,
) -> SigningProfile:
    """指定プロファイルを取得し、allowlist 制約を検査する。"""
    validated = validate_profile_name(name)
    config = load_config(config_dir)
    profile = config.profiles.get(validated)
    if profile is None:
        raise ConfigError(
            f"プロファイル '{validated}' が見つかりません。"
            "CLI (`android-signing-mcp profile add ...`) で先に登録してください。"
        )
    effective_pkg = package_name_override.strip() if package_name_override else profile.package_name
    if config.allowed_packages:
        if not effective_pkg:
            raise ConfigError(
                "allowed_packages が有効ですが、対象パッケージ名が未設定のため許可判定できません。"
            )
        if effective_pkg not in config.allowed_packages:
            raise ConfigError(
                f"パッケージ '{effective_pkg}' は設定の allowed_packages に含まれていません。"
            )
    return profile
