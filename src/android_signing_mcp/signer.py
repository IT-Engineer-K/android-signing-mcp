"""OS 資格情報ストア連携による `.aab` / `.apk` 安全署名処理。"""

from __future__ import annotations

import os
import subprocess
import tempfile
from pathlib import Path

from .config import get_profile
from .credentials import KeyringBackend, get_profile_secrets
from .models import (
    ArtifactKind,
    CommandExecutionError,
    ConfigError,
    SigningProfile,
    SignResult,
    ToolchainError,
)
from .toolchain import diagnose_toolchain

ENV_KS_PASS = "ANDROID_SIGNING_MCP_KS_PASS"
ENV_KEY_PASS = "ANDROID_SIGNING_MCP_KEY_PASS"


def _scrub_secrets(text: str, *secrets: str) -> str:
    cleaned = text
    for secret in secrets:
        if secret:
            cleaned = cleaned.replace(secret, "***")
    return cleaned


def _infer_artifact_kind(input_path: Path, explicit_kind: ArtifactKind | None) -> ArtifactKind:
    if explicit_kind is not None:
        return explicit_kind
    suffix = input_path.suffix.lower()
    if suffix == ".aab":
        return "aab"
    if suffix == ".apk":
        return "apk"
    raise ConfigError(
        f"拡張子 '{input_path.suffix}' から成果物種別を判定できません(.aab または .apk を指定してください)。"
    )


def _default_output_path(input_path: Path) -> Path:
    stem = input_path.stem
    if stem.endswith("-unsigned"):
        new_stem = stem[: -len("-unsigned")] + "-signed"
    elif stem.endswith("-signed"):
        new_stem = stem
    else:
        new_stem = f"{stem}-signed"
    return input_path.with_name(f"{new_stem}{input_path.suffix}")


def _validate_profile_keystore(profile: SigningProfile) -> Path:
    ks_path = Path(profile.keystore_path).expanduser()
    if not ks_path.is_file():
        raise ConfigError(
            f"プロファイル '{profile.name}' のキーストアファイルが見つかりません: '{ks_path}'"
        )
    return ks_path


def sign_artifact(
    input_path: str | Path,
    *,
    profile_name: str,
    output_path: str | Path | None = None,
    artifact_kind: ArtifactKind | None = None,
    package_name_override: str | None = None,
    config_dir: Path | None = None,
    keyring_backend: KeyringBackend | None = None,
    dry_run: bool = False,
) -> SignResult:
    """`.aab`(jarsigner)または `.apk`(zipalign + apksigner)を安全に署名する。"""
    src_path = Path(input_path).expanduser().resolve()
    if not src_path.is_file():
        raise ConfigError(f"署名対象の成果物が見つかりません: '{src_path}'")

    kind = _infer_artifact_kind(src_path, artifact_kind)
    dst_path = (
        Path(output_path).expanduser().resolve()
        if output_path is not None
        else _default_output_path(src_path)
    )

    profile = get_profile(
        profile_name,
        config_dir=config_dir,
        package_name_override=package_name_override,
    )
    ks_path = _validate_profile_keystore(profile)
    diag = diagnose_toolchain(config_dir=config_dir)

    if kind == "aab" and not diag.jarsigner_path:
        raise ToolchainError("AAB 署名に必要な jarsigner が見つかりません。")
    if kind == "apk" and (not diag.apksigner_path or not diag.zipalign_path):
        raise ToolchainError("APK 署名に必要な zipalign または apksigner が見つかりません。")

    if dry_run:
        return SignResult(
            ok=True,
            dry_run=True,
            profile=profile.name,
            artifact_kind=kind,
            input_path=str(src_path),
            output_path=str(dst_path),
            exit_code=0,
            summary=(
                f"[dry_run] プロファイル '{profile.name}' (alias={profile.key_alias}) で "
                f"{kind.upper()} を署名予定: {dst_path}"
            ),
        )

    storepass, keypass = get_profile_secrets(profile.name, backend=keyring_backend)
    dst_path.parent.mkdir(parents=True, exist_ok=True)

    if kind == "aab":
        assert diag.jarsigner_path is not None
        return _sign_aab(
            jarsigner_path=diag.jarsigner_path,
            src_path=src_path,
            dst_path=dst_path,
            ks_path=ks_path,
            profile=profile,
            storepass=storepass,
            keypass=keypass,
        )

    assert diag.zipalign_path is not None and diag.apksigner_path is not None
    return _sign_apk(
        zipalign_path=diag.zipalign_path,
        apksigner_path=diag.apksigner_path,
        src_path=src_path,
        dst_path=dst_path,
        ks_path=ks_path,
        profile=profile,
        storepass=storepass,
        keypass=keypass,
    )


def _sign_aab(
    *,
    jarsigner_path: str,
    src_path: Path,
    dst_path: Path,
    ks_path: Path,
    profile: SigningProfile,
    storepass: str,
    keypass: str,
) -> SignResult:
    cmd = [
        jarsigner_path,
        "-keystore",
        str(ks_path),
        "-storetype",
        profile.store_type,
        "-digestalg",
        "SHA-256",
        "-signedjar",
        str(dst_path),
        str(src_path),
        profile.key_alias,
    ]
    # パスワードをコマンドライン引数へ露出させないため標準入力から供給する
    stdin_payload = f"{storepass}\n" if keypass == storepass else f"{storepass}\n{keypass}\n"
    try:
        proc = subprocess.run(
            cmd,
            input=stdin_payload,
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=180,
            check=False,
        )
    except (subprocess.TimeoutExpired, OSError) as exc:
        raise CommandExecutionError(f"jarsigner 実行に失敗しました: {exc}") from exc

    if proc.returncode != 0:
        msg = _scrub_secrets(f"{proc.stdout}\n{proc.stderr}".strip(), storepass, keypass)
        return SignResult(
            ok=False,
            dry_run=False,
            profile=profile.name,
            artifact_kind="aab",
            input_path=str(src_path),
            output_path=str(dst_path),
            exit_code=proc.returncode,
            summary=f"jarsigner 署名失敗 (exit={proc.returncode}): {msg}",
        )

    return SignResult(
        ok=True,
        dry_run=False,
        profile=profile.name,
        artifact_kind="aab",
        input_path=str(src_path),
        output_path=str(dst_path),
        exit_code=0,
        summary=f"AAB 署名完了: {dst_path.name}",
    )


def _sign_apk(
    *,
    zipalign_path: str,
    apksigner_path: str,
    src_path: Path,
    dst_path: Path,
    ks_path: Path,
    profile: SigningProfile,
    storepass: str,
    keypass: str,
) -> SignResult:
    with tempfile.TemporaryDirectory(prefix="android_signing_mcp_") as tmp_dir:
        aligned_path = Path(tmp_dir) / "aligned.apk"
        align_cmd = [zipalign_path, "-f", "-p", "4", str(src_path), str(aligned_path)]
        try:
            align_proc = subprocess.run(
                align_cmd,
                capture_output=True,
                text=True,
                encoding="utf-8",
                errors="replace",
                timeout=120,
                check=False,
            )
        except (subprocess.TimeoutExpired, OSError) as exc:
            raise CommandExecutionError(f"zipalign 実行に失敗しました: {exc}") from exc

        if align_proc.returncode != 0:
            msg = f"{align_proc.stdout}\n{align_proc.stderr}".strip()
            return SignResult(
                ok=False,
                dry_run=False,
                profile=profile.name,
                artifact_kind="apk",
                input_path=str(src_path),
                output_path=str(dst_path),
                exit_code=align_proc.returncode,
                summary=f"zipalign 失敗 (exit={align_proc.returncode}): {msg}",
            )

        child_env = dict(os.environ)
        child_env[ENV_KS_PASS] = storepass
        child_env[ENV_KEY_PASS] = keypass
        sign_cmd = [
            apksigner_path,
            "sign",
            "--ks",
            str(ks_path),
            "--ks-type",
            profile.store_type,
            "--ks-key-alias",
            profile.key_alias,
            "--ks-pass",
            f"env:{ENV_KS_PASS}",
            "--key-pass",
            f"env:{ENV_KEY_PASS}",
            "--out",
            str(dst_path),
            str(aligned_path),
        ]
        try:
            sign_proc = subprocess.run(
                sign_cmd,
                env=child_env,
                capture_output=True,
                text=True,
                encoding="utf-8",
                errors="replace",
                timeout=180,
                check=False,
            )
        except (subprocess.TimeoutExpired, OSError) as exc:
            raise CommandExecutionError(f"apksigner 実行に失敗しました: {exc}") from exc

        if sign_proc.returncode != 0:
            msg = _scrub_secrets(
                f"{sign_proc.stdout}\n{sign_proc.stderr}".strip(),
                storepass,
                keypass,
            )
            return SignResult(
                ok=False,
                dry_run=False,
                profile=profile.name,
                artifact_kind="apk",
                input_path=str(src_path),
                output_path=str(dst_path),
                exit_code=sign_proc.returncode,
                summary=f"apksigner 署名失敗 (exit={sign_proc.returncode}): {msg}",
            )

    return SignResult(
        ok=True,
        dry_run=False,
        profile=profile.name,
        artifact_kind="apk",
        input_path=str(src_path),
        output_path=str(dst_path),
        exit_code=0,
        summary=f"APK 署名完了: {dst_path.name}",
    )
