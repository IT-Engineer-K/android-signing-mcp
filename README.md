# android-signing-mcp

[English README](./README.en.md)

Antigravity などの MCP クライアントから、**秘密鍵パスワードをプロンプト・Git・設定ファイルに一切残さず**、Android の未署名リリースビルド（`.aab` / `.apk`）、署名、および事前品質検証を安全に自動化するためのローカル MCP サーバーです。

---

## 主な特徴

- **OS 資格情報ストア連携（`keyring`）**: キーストア / 鍵パスワードは Windows 資格情報マネージャ（WinVaultKeyring）等の OS 資格情報ストアのみに保存し、設定ファイル（`profiles.json`）へのパスワード記載を禁止（記載時はフェイルクローズで拒否）します。
- **プロジェクト無改変**: 各 Android プロジェクトの `build.gradle` に `signingConfigs` を書かなくても、`gradlew` で未署名ビルドを生成し、ツール側で `jarsigner`（AAB）または `zipalign` + `apksigner`（APK）署名を完結させます。
- **パスワードの非露出**: `jarsigner` へは `stdin`、`apksigner` へは子プロセス限定環境変数経由でパスワードを渡し、コマンドライン引数やログに秘密情報を残しません。
- **リリース品質の一括検証**: 署名検証に加え、64-bit `.so` の 16KB ページサイズ整列チェック、`debugsymbols` / `proguard.map` 有無、Google テスト用 AdMob ID 残存チェックを一括実行します。
- **Gradle ロック自動切り分け**: ロック競合エラー検知時に `--stop` を行ってから再試行するオプションを備えています。

---

## 提供 MCP ツール（6本）

| ツール名 | 役割 |
| :--- | :--- |
| `android_signing_doctor` | JDK（`java` / `keytool` / `jarsigner`）、Android SDK（`apksigner` / `zipalign`）、`keyring`、プロファイル設定を診断（パスワード自体は返しません） |
| `android_list_profiles` | 登録済みプロファイル一覧（キーストア存在有無・資格情報登録有無のみ、秘密情報マスク）を取得 |
| `android_build_unsigned` | Gradle Wrapper で未署名 `.aab`（`bundleRelease`）または `.apk`（`assembleRelease`）を生成（`dry_run` 対応） |
| `android_sign_artifact` | 未署名 `.aab` / `.apk` を指定プロファイルで署名（`dry_run` 対応） |
| `android_verify_artifact` | 署名検証・16KB ELF 整列・`debugsymbols` / `proguard.map`・テスト用 AdMob ID 混入を一括検査 |
| `android_build_signed` | 未署名ビルド → 署名 → 一括検証を 1 コールで完結（`dry_run` 対応） |

---

## クイックスタート

### 1. インストール

```bash
pip install -e .
```

### 2. プロファイル登録とパスワード保存（初回のみ・ローカル端末）

```bash
# プロファイル登録（パスワードは含めない）
android-signing-mcp profile add --name default --keystore /path/to/release.jks --alias release --package com.example.app

# OS 資格情報ストアへ対話入力でパスワード保存（AI チャットやシェル履歴に残らない）
android-signing-mcp set-secret --profile default

# ツールチェーン診断
android-signing-mcp doctor
```

### 3. MCP クライアント（Antigravity `mcp_config.json`）設定例

```json
{
  "mcpServers": {
    "android-signing": {
      "command": "python",
      "args": ["-m", "android_signing_mcp.server"]
    }
  }
}
```

---

## 開発・テスト

```bash
pip install -e ".[dev]"
ruff format --check src tests
ruff check src tests
mypy src
pytest -q
```

## ライセンス

MIT License（[LICENSE](./LICENSE)）
