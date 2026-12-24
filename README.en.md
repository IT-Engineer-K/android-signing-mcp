# android-signing-mcp

[日本語版 README](./README.md)

A local MCP server for Antigravity and other MCP clients that safely automates Android unsigned release builds (`.aab` / `.apk`), artifact signing, and pre-release quality verification **without ever storing keystore passwords in prompts, Git, or plain-text config files**.

---

## Key Features

- **OS Credential Store Integration (`keyring`)**: Keystore and key passwords are stored exclusively in the OS credential manager (e.g., Windows Credential Manager). Plain-text secret keys in `profiles.json` are rejected fail-closed.
- **Zero Gradle Modification Required**: Builds unsigned artifacts via `gradlew` without modifying project `build.gradle` files, then signs `.aab` via `jarsigner` or `.apk` via `zipalign` + `apksigner`.
- **No Password Exposure**: Supplies passphrases to `jarsigner` via `stdin` and to `apksigner` via child-process environment variables so secrets never appear in process arguments or logs.
- **Integrated Release Verification**: Verifies signatures alongside 16KB ELF `.so` page alignment, `debugsymbols` / `proguard.map` presence, and accidental Google AdMob test ID inclusion.
- **Gradle Lock Recovery**: Optionally runs `gradlew --stop` and retries when Gradle daemon lock contention is detected.

---

## MCP Tools (6)

| Tool | Description |
| :--- | :--- |
| `android_signing_doctor` | Checks JDK (`java`, `keytool`, `jarsigner`), Android SDK (`apksigner`, `zipalign`), `keyring` backend, and profile config without exposing secrets |
| `android_list_profiles` | Lists configured profiles (keystore existence and credential status only; secrets masked) |
| `android_build_unsigned` | Runs Gradle Wrapper to build an unsigned `.aab` (`bundleRelease`) or `.apk` (`assembleRelease`), supporting `dry_run` |
| `android_sign_artifact` | Signs an unsigned `.aab` or `.apk` using a configured profile, supporting `dry_run` |
| `android_verify_artifact` | Runs signature verification, 16KB ELF alignment check, `debugsymbols` / `proguard.map` check, and test AdMob ID scan |
| `android_build_signed` | End-to-end build, sign, and verify in a single MCP call (supports `dry_run`) |

---

## Quick Start

### 1. Install

```bash
pip install -e .
```

### 2. Register a Profile & Store Credentials Locally (One-Time Setup)

```bash
android-signing-mcp profile add --name default --keystore /path/to/release.jks --alias release --package com.example.app
android-signing-mcp set-secret --profile default
android-signing-mcp doctor
```

### 3. MCP Client Configuration Example (`mcp_config.json`)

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

## Development & Testing

```bash
pip install -e ".[dev]"
ruff format --check src tests
ruff check src tests
mypy src
pytest -q
```

## License

MIT License ([LICENSE](./LICENSE))
