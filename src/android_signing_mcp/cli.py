"""android-signing-mcp の CLI エントリポイント(プロファイル登録・OS資格情報設定・診断・検証・MCP起動)。"""

from __future__ import annotations

import argparse
import getpass
import json
import sys
from collections.abc import Sequence
from pathlib import Path

from .config import get_profiles_path, load_config, upsert_profile, validate_profile_name
from .credentials import delete_profile_secrets, has_profile_secrets, set_profile_secrets
from .models import SigningMcpError, SigningProfile
from .server import main as serve_mcp
from .toolchain import diagnose_toolchain
from .verifier import verify_artifact


def build_parser() -> argparse.ArgumentParser:
    """CLI パーサを構築する。"""
    parser = argparse.ArgumentParser(
        prog="android-signing-mcp",
        description="Android 署名付きビルド・事前検証 MCP サーバーおよびローカル設定 CLI。",
    )
    sub = parser.add_subparsers(dest="command")

    sub.add_parser("serve", help="FastMCP stdio サーバーを起動する")
    sub.add_parser("doctor", help="JDK / Android SDK / OS資格情報ストアの利用可否を診断する")

    prof = sub.add_parser("profile", help="署名プロファイルを管理する(パスワードは含めない)")
    prof_sub = prof.add_subparsers(dest="profile_command")

    prof_add = prof_sub.add_parser("add", help="署名プロファイルを追加・更新する")
    prof_add.add_argument("--name", default="default", help="プロファイル名(既定: default)")
    prof_add.add_argument("--keystore", required=True, help="`.jks` / `.keystore` ファイルパス")
    prof_add.add_argument("--alias", required=True, help="キーストア内の鍵エイリアス名")
    prof_add.add_argument("--package", default=None, help="任意のパッケージ名(allowlist照合用)")
    prof_add.add_argument("--store-type", default="JKS", help="キーストア種別(既定: JKS)")
    prof_add.add_argument("--notes", default="", help="任意の管理メモ")

    prof_sub.add_parser("list", help="登録済みプロファイル一覧を表示する(秘密情報マスク)")

    sec = sub.add_parser(
        "set-secret",
        help="OS 資格情報ストア(keyring)へパスワードを対話入力で登録する(シェル履歴非残存)",
    )
    sec.add_argument("--profile", default="default", help="対象プロファイル名(既定: default)")

    del_sec = sub.add_parser("delete-secret", help="OS 資格情報ストアからパスワードを削除する")
    del_sec.add_argument("--profile", default="default", help="対象プロファイル名(既定: default)")

    ver = sub.add_parser("verify", help="`.aab` / `.apk` の署名およびリリース品質を検証する")
    ver.add_argument("artifact_path", help="検証対象の `.aab` または `.apk` パス")
    ver.add_argument(
        "--allow-unsigned",
        action="store_true",
        help="未署名成果物の品質検査のみ行い署名失敗をエラーにしない",
    )
    ver.add_argument(
        "--baseline",
        default=None,
        help="比較元の前回 `.aab` / `.apk` または保存済み VerifyResult JSON パス",
    )
    ver.add_argument(
        "--expected-package",
        default=None,
        help="期待する Android パッケージ名",
    )
    ver.add_argument(
        "--fail-on-manifest-diff",
        action="store_true",
        help="targetSdk / 権限差分 (article4_hold) または versionCode 非増加時に検証失敗とする",
    )

    return parser


def _print_json(data: object) -> None:
    print(json.dumps(data, ensure_ascii=False, indent=2))


def _cmd_doctor() -> int:
    diag = diagnose_toolchain()
    _print_json({"ok": len(diag.issues) == 0, **diag.to_dict()})
    return 0 if len(diag.issues) == 0 else 1


def _cmd_profile_add(args: argparse.Namespace) -> int:
    name = validate_profile_name(args.name)
    ks_path = str(Path(args.keystore).expanduser())
    profile = SigningProfile(
        name=name,
        keystore_path=ks_path,
        key_alias=args.alias.strip(),
        package_name=args.package.strip() if args.package else None,
        store_type=args.store_type.strip() or "JKS",
        notes=args.notes.strip(),
    )
    path = upsert_profile(profile)
    _print_json(
        {
            "ok": True,
            "config_path": str(path),
            "profile": name,
            "keystore_exists": Path(ks_path).is_file(),
        }
    )
    return 0


def _cmd_profile_list() -> int:
    cfg = load_config()
    items = [
        p.to_masked_dict(
            keystore_exists=Path(p.keystore_path).expanduser().is_file(),
            secrets_configured=has_profile_secrets(p.name),
        )
        for _, p in sorted(cfg.profiles.items())
    ]
    _print_json(
        {
            "ok": True,
            "config_path": str(get_profiles_path()),
            "allowed_packages": list(cfg.allowed_packages),
            "profiles": items,
        }
    )
    return 0


def _cmd_set_secret(profile_name: str) -> int:
    name = validate_profile_name(profile_name)
    storepass = getpass.getpass(f"プロファイル '{name}' のキーストアパスワード: ")
    if not storepass:
        print("エラー: キーストアパスワードは空にできません。", file=sys.stderr)
        return 1
    keypass = getpass.getpass(f"プロファイル '{name}' の鍵パスワード(同一なら空のまま Enter): ")
    set_profile_secrets(name, storepass, keypass or None)
    _print_json({"ok": True, "profile": name, "secrets_configured": True})
    return 0


def _cmd_delete_secret(profile_name: str) -> int:
    name = validate_profile_name(profile_name)
    removed = delete_profile_secrets(name)
    _print_json({"ok": True, "profile": name, "removed": removed})
    return 0


def _cmd_verify(
    artifact_path: str,
    allow_unsigned: bool,
    *,
    baseline_path: str | None = None,
    expected_package: str | None = None,
    fail_on_manifest_diff: bool = False,
) -> int:
    res = verify_artifact(
        artifact_path,
        require_signature=not allow_unsigned,
        baseline_path=baseline_path,
        expected_package=expected_package,
        fail_on_manifest_diff=fail_on_manifest_diff,
    )
    _print_json(res.to_dict())
    return 0 if res.ok else 1


def main(argv: Sequence[str] | None = None) -> int:
    """CLI メインエントリポイント。"""
    parser = build_parser()
    arg_list = list(argv) if argv is not None else sys.argv[1:]
    if not arg_list:
        parser.print_help()
        return 0

    args = parser.parse_args(arg_list)
    try:
        if args.command == "serve":
            serve_mcp()
            return 0
        if args.command == "doctor":
            return _cmd_doctor()
        if args.command == "profile":
            if args.profile_command == "add":
                return _cmd_profile_add(args)
            if args.profile_command == "list":
                return _cmd_profile_list()
            parser.parse_args(["profile", "--help"])
            return 0
        if args.command == "set-secret":
            return _cmd_set_secret(args.profile)
        if args.command == "delete-secret":
            return _cmd_delete_secret(args.profile)
        if args.command == "verify":
            return _cmd_verify(
                args.artifact_path,
                bool(args.allow_unsigned),
                baseline_path=args.baseline,
                expected_package=args.expected_package,
                fail_on_manifest_diff=bool(args.fail_on_manifest_diff),
            )
        parser.print_help()
        return 0
    except SigningMcpError as exc:
        print(f"エラー: {exc}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
