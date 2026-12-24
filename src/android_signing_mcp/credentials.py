"""OS 資格情報ストア(keyring)を用いた署名パスワード管理。"""

from __future__ import annotations

from typing import Protocol

import keyring
from keyring.errors import KeyringError, PasswordDeleteError

from .config import validate_profile_name
from .models import CredentialError

KEYRING_SERVICE_NAME = "android-signing-mcp"


class KeyringBackend(Protocol):
    """テスト差し替え用の最小 keyring プロトコル。"""

    def get_password(self, service_name: str, username: str) -> str | None:
        """パスワードを取得する。"""

    def set_password(self, service_name: str, username: str, password: str) -> None:
        """パスワードを保存する。"""

    def delete_password(self, service_name: str, username: str) -> None:
        """パスワードを削除する。"""


def _storepass_key(profile: str) -> str:
    return f"{profile}:storepass"


def _keypass_key(profile: str) -> str:
    return f"{profile}:keypass"


def describe_keyring_backend() -> str:
    """現在有効な keyring バックエンドクラス名を返す(秘密情報は含まない)。"""
    try:
        kr = keyring.get_keyring()
        return f"{type(kr).__module__}.{type(kr).__name__}"
    except KeyringError as exc:
        return f"unavailable ({exc})"


def set_profile_secrets(
    profile: str,
    storepass: str,
    keypass: str | None = None,
    *,
    backend: KeyringBackend | None = None,
) -> None:
    """キーストアおよび鍵パスワードを OS 資格情報ストアへ登録する。"""
    name = validate_profile_name(profile)
    if not storepass:
        raise CredentialError("キーストアパスワードは空にできません。")
    effective_keypass = keypass if keypass else storepass
    kr = backend if backend is not None else keyring
    try:
        kr.set_password(KEYRING_SERVICE_NAME, _storepass_key(name), storepass)
        kr.set_password(KEYRING_SERVICE_NAME, _keypass_key(name), effective_keypass)
    except KeyringError as exc:
        raise CredentialError(f"OS 資格情報ストアへの保存に失敗しました: {exc}") from exc


def get_profile_secrets(
    profile: str,
    *,
    backend: KeyringBackend | None = None,
) -> tuple[str, str]:
    """OS 資格情報ストアから `(storepass, keypass)` を取得する。"""
    name = validate_profile_name(profile)
    kr = backend if backend is not None else keyring
    try:
        storepass = kr.get_password(KEYRING_SERVICE_NAME, _storepass_key(name))
        keypass = kr.get_password(KEYRING_SERVICE_NAME, _keypass_key(name))
    except KeyringError as exc:
        raise CredentialError(f"OS 資格情報ストアからの取得に失敗しました: {exc}") from exc

    if not storepass:
        raise CredentialError(
            f"プロファイル '{name}' のキーストアパスワードが OS 資格情報ストアに未登録です。"
            f"ローカルターミナルで `android-signing-mcp set-secret --profile {name}` を実行してください。"
        )
    return storepass, (keypass if keypass else storepass)


def has_profile_secrets(
    profile: str,
    *,
    backend: KeyringBackend | None = None,
) -> bool:
    """資格情報が登録済みかのみを真偽値で返す(パスワード値は返さない)。"""
    name = validate_profile_name(profile)
    kr = backend if backend is not None else keyring
    try:
        return bool(kr.get_password(KEYRING_SERVICE_NAME, _storepass_key(name)))
    except KeyringError:
        return False


def delete_profile_secrets(
    profile: str,
    *,
    backend: KeyringBackend | None = None,
) -> bool:
    """登録済みパスワードを OS 資格情報ストアから削除する。"""
    name = validate_profile_name(profile)
    kr = backend if backend is not None else keyring
    removed = False
    for key in (_storepass_key(name), _keypass_key(name)):
        try:
            kr.delete_password(KEYRING_SERVICE_NAME, key)
            removed = True
        except PasswordDeleteError:
            continue
        except KeyringError as exc:
            raise CredentialError(f"OS 資格情報ストアからの削除に失敗しました: {exc}") from exc
    return removed
