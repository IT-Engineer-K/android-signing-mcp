"""Gradle 未署名リリースビルド実行および成果物検出。"""

from __future__ import annotations

import logging
import subprocess
import sys
from pathlib import Path

from .models import ArtifactKind, BuildResult, CommandExecutionError, ConfigError

logger = logging.getLogger(__name__)

DEFAULT_GRADLE_TIMEOUT_SEC = 600
GRADLE_LOCK_PATTERNS = (
    "lock file",
    "could not lock",
    "another gradle process",
    "timeout waiting to lock",
    "daemon disappeared",
)


def resolve_gradlew(project_dir: Path) -> Path:
    """プロジェクトルートから Gradle Wrapper を解決する。"""
    if not project_dir.is_dir():
        raise ConfigError(f"プロジェクトディレクトリが存在しません: '{project_dir}'")
    candidates = ["gradlew.bat", "gradlew"] if sys.platform == "win32" else ["gradlew"]
    for name in candidates:
        wrapper = project_dir / name
        if wrapper.is_file():
            return wrapper
    raise ConfigError(
        f"'{project_dir}' 直下に Gradle Wrapper(gradlew / gradlew.bat)が見つかりません。"
    )


def _is_gradle_lock_error(output: str) -> bool:
    lowered = output.lower()
    return any(pat in lowered for pat in GRADLE_LOCK_PATTERNS)


def find_unsigned_artifact(
    project_dir: Path,
    *,
    artifact_kind: ArtifactKind,
    module: str = "app",
    variant: str = "release",
) -> Path | None:
    """ビルド出力ディレクトリから最新の `.aab` または `.apk` を検出する。"""
    module_dir = project_dir / module / "build" / "outputs"
    if artifact_kind == "aab":
        search_dir = module_dir / "bundle" / variant
        pattern = "*.aab"
    else:
        search_dir = module_dir / "apk" / variant
        pattern = "*.apk"

    if not search_dir.is_dir():
        return None
    matches = [p for p in search_dir.rglob(pattern) if p.is_file()]
    if not matches:
        return None
    return max(matches, key=lambda p: p.stat().st_mtime)


def build_unsigned_artifact(
    project_dir: str | Path,
    *,
    artifact_kind: ArtifactKind = "aab",
    module: str = "app",
    variant: str = "release",
    retry_on_lock: bool = True,
    no_daemon: bool = False,
    timeout_sec: int = DEFAULT_GRADLE_TIMEOUT_SEC,
    dry_run: bool = False,
) -> BuildResult:
    """Gradle Wrapper を用いて未署名リリース成果物(`.aab` / `.apk`)をビルドする。"""
    resolved_dir = Path(project_dir).expanduser().resolve()
    wrapper = resolve_gradlew(resolved_dir)

    variant_cap = variant[:1].upper() + variant[1:]
    gradle_verb = f"bundle{variant_cap}" if artifact_kind == "aab" else f"assemble{variant_cap}"
    task = f":{module}:{gradle_verb}" if module else gradle_verb

    cmd = [str(wrapper), task]
    if no_daemon:
        cmd.append("--no-daemon")

    if dry_run:
        return BuildResult(
            ok=True,
            dry_run=True,
            project_dir=str(resolved_dir),
            task=task,
            artifact_kind=artifact_kind,
            artifact_path=None,
            daemon_stopped_retried=False,
            exit_code=0,
            summary=f"[dry_run] 実行予定コマンド: {' '.join(cmd)}",
        )

    daemon_retried = False
    logger.info("Gradle ビルド開始: %s (%s)", task, resolved_dir)
    proc = _run_gradle_command(cmd, cwd=resolved_dir, timeout_sec=timeout_sec)

    combined = f"{proc.stdout}\n{proc.stderr}"
    if proc.returncode != 0 and retry_on_lock and _is_gradle_lock_error(combined):
        logger.warning("Gradle ロック競合を検知したため `--stop` 後に再試行します。")
        _run_gradle_command([str(wrapper), "--stop"], cwd=resolved_dir, timeout_sec=60)
        daemon_retried = True
        proc = _run_gradle_command(cmd, cwd=resolved_dir, timeout_sec=timeout_sec)
        combined = f"{proc.stdout}\n{proc.stderr}"

    if proc.returncode != 0:
        tail = "\n".join(combined.strip().splitlines()[-15:])
        return BuildResult(
            ok=False,
            dry_run=False,
            project_dir=str(resolved_dir),
            task=task,
            artifact_kind=artifact_kind,
            artifact_path=None,
            daemon_stopped_retried=daemon_retried,
            exit_code=proc.returncode,
            summary=f"Gradle ビルド失敗 (exit={proc.returncode}): {tail}",
        )

    artifact = find_unsigned_artifact(
        resolved_dir,
        artifact_kind=artifact_kind,
        module=module,
        variant=variant,
    )
    if artifact is None:
        return BuildResult(
            ok=False,
            dry_run=False,
            project_dir=str(resolved_dir),
            task=task,
            artifact_kind=artifact_kind,
            artifact_path=None,
            daemon_stopped_retried=daemon_retried,
            exit_code=1,
            summary=f"ビルドは終了しましたが '{module}/build/outputs' 配下に {artifact_kind} が見つかりませんでした。",
        )

    return BuildResult(
        ok=True,
        dry_run=False,
        project_dir=str(resolved_dir),
        task=task,
        artifact_kind=artifact_kind,
        artifact_path=str(artifact),
        daemon_stopped_retried=daemon_retried,
        exit_code=0,
        summary=f"未署名 {artifact_kind.upper()} の生成に成功しました: {artifact.name}",
    )


def _run_gradle_command(
    cmd: list[str],
    *,
    cwd: Path,
    timeout_sec: int,
) -> subprocess.CompletedProcess[str]:
    try:
        return subprocess.run(
            cmd,
            cwd=str(cwd),
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=timeout_sec,
            check=False,
        )
    except subprocess.TimeoutExpired as exc:
        raise CommandExecutionError(
            f"Gradle 実行がタイムアウトしました({timeout_sec}秒)。"
        ) from exc
    except OSError as exc:
        raise CommandExecutionError(f"Gradle 実行に失敗しました: {exc}") from exc
