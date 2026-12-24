"""プロファイル設定・allowlist・keyring 資格情報管理の単体テスト。"""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from android_signing_mcp.config import (
    get_profile,
    load_config,
    save_config,
    upsert_profile,
    validate_profile_name,
)
from android_signing_mcp.credentials import (
    delete_profile_secrets,
    get_profile_secrets,
    has_profile_secrets,
    set_profile_secrets,
)
from android_signing_mcp.models import ConfigError, CredentialError, SigningConfig, SigningProfile


class MemoryKeyring:
    """テスト用のインメモリ keyring 実装。"""

    def __init__(self) -> None:
        self._store: dict[tuple[str, str], str] = {}

    def get_password(self, service_name: str, username: str) -> str | None:
        return self._store.get((service_name, username))

    def set_password(self, service_name: str, username: str, password: str) -> None:
        self._store[(service_name, username)] = password

    def delete_password(self, service_name: str, username: str) -> None:
        from keyring.errors import PasswordDeleteError

        key = (service_name, username)
        if key not in self._store:
            raise PasswordDeleteError("not found")
        del self._store[key]


def test_profile_roundtrip_and_allowlist(tmp_path: Path) -> None:
    profile = SigningProfile(
        name="release-main",
        keystore_path=str(tmp_path / "release.jks"),
        key_alias="release",
        package_name="com.example.app",
    )
    upsert_profile(profile, config_dir=tmp_path)
    cfg = load_config(tmp_path)
    assert "release-main" in cfg.profiles
    assert cfg.profiles["release-main"].key_alias == "release"

    save_config(
        SigningConfig(
            version=1,
            allowed_packages=("com.example.allowed",),
            profiles=cfg.profiles,
        ),
        config_dir=tmp_path,
    )
    with pytest.raises(ConfigError):
        get_profile("release-main", config_dir=tmp_path)

    allowed = get_profile(
        "release-main",
        config_dir=tmp_path,
        package_name_override="com.example.allowed",
    )
    assert allowed.name == "release-main"


def test_reject_plaintext_secrets_in_profiles_json(tmp_path: Path) -> None:
    profiles_file = tmp_path / "profiles.json"
    profiles_file.write_text(
        json.dumps(
            {
                "version": 1,
                "profiles": {
                    "bad": {
                        "keystore_path": "/tmp/a.jks",
                        "key_alias": "k",
                        "storepass": "secret123",
                    }
                },
            }
        ),
        encoding="utf-8",
    )
    with pytest.raises(ConfigError, match="秘密情報キー"):
        load_config(tmp_path)


def test_validate_profile_name_rejects_invalid() -> None:
    assert validate_profile_name("app_1.prod-key") == "app_1.prod-key"
    with pytest.raises(ConfigError):
        validate_profile_name("../evil")
    with pytest.raises(ConfigError):
        validate_profile_name("")


def test_credentials_memory_keyring_lifecycle() -> None:
    kr = MemoryKeyring()
    assert not has_profile_secrets("default", backend=kr)
    with pytest.raises(CredentialError):
        get_profile_secrets("default", backend=kr)

    set_profile_secrets("default", "store-secret", None, backend=kr)
    assert has_profile_secrets("default", backend=kr)
    assert get_profile_secrets("default", backend=kr) == ("store-secret", "store-secret")

    set_profile_secrets("default", "store-secret", "key-secret", backend=kr)
    assert get_profile_secrets("default", backend=kr) == ("store-secret", "key-secret")

    assert delete_profile_secrets("default", backend=kr) is True
    assert not has_profile_secrets("default", backend=kr)
    assert delete_profile_secrets("default", backend=kr) is False
