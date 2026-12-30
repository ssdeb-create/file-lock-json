"""End-to-end backup runner coordinating OS guard, settings sync, collection, MCP toggle, Drive upload, and run reporting."""

from __future__ import annotations

import logging
import os
import shutil
import time
from contextlib import contextmanager
from pathlib import Path
from typing import Any, Callable, Iterator

from .api_client import FileLockApiClient
from .collector import (
    collect_daily_files,
    copy_files_to_staging,
    get_target_dates,
    write_manifest,
)
from .config import (
    BackupConfig,
    get_app_data_dir,
    load_config,
    load_session,
    load_state,
    save_config,
    save_state,
)
from .gdrive import DriveEmailMismatchError, GoogleDriveClient, verify_same_email
from .mcp_sorter import organize_staging
from .platform_guard import PlatformInfo, require_supported_platform


@contextmanager
def _single_instance_lock(lock_path: Path) -> Iterator[bool]:
    """Cross-platform best-effort single-instance lock file."""
    lock_path.parent.mkdir(parents=True, exist_ok=True)
    fh = lock_path.open("a+", encoding="utf-8")
    acquired = False
    try:
        if os.name == "nt":
            import msvcrt

            try:
                fh.seek(0)
                msvcrt.locking(fh.fileno(), msvcrt.LK_NBLCK, 1)
                acquired = True
            except OSError:
                acquired = False
        else:
            import fcntl

            try:
                fcntl.flock(fh.fileno(), fcntl.LOCK_EX | fcntl.LOCK_NB)
                acquired = True
            except OSError:
                acquired = False
        yield acquired
    finally:
        if acquired:
            try:
                if os.name == "nt":
                    import msvcrt

                    fh.seek(0)
                    msvcrt.locking(fh.fileno(), msvcrt.LK_UNLCK, 1)
                else:
                    import fcntl

                    fcntl.flock(fh.fileno(), fcntl.LOCK_UN)
            except OSError:
                pass
        fh.close()


def _configure_logger(log_dir: Path) -> logging.Logger:
    log_dir.mkdir(parents=True, exist_ok=True)
    logger = logging.getLogger("filelock_backup")
    logger.setLevel(logging.INFO)
    if not logger.handlers:
        handler = logging.FileHandler(log_dir / "backup.log", encoding="utf-8")
        handler.setFormatter(logging.Formatter("[%(asctime)s] [%(levelname)s] %(message)s"))
        logger.addHandler(handler)
    return logger


def sync_settings_from_backend(
    api_client: FileLockApiClient,
    cfg: BackupConfig,
    *,
    data_dir: Path | None = None,
) -> BackupConfig:
    """Pull authoritative settings and expectedEmail from GET /api/backup/settings."""
    remote = api_client.get_settings()
    if isinstance(remote.get("expectedEmail"), str) and remote["expectedEmail"].strip():
        cfg.expectedEmail = remote["expectedEmail"].strip()
    cfg.apply_remote_settings(remote)
    save_config(cfg, data_dir=data_dir)
    return cfg


def run_backup(
    *,
    explicit_date: str = "",
    auto_catch_up: bool = False,
    dry_run: bool = False,
    keep_staging: bool = False,
    sync_remote: bool = True,
    date_match_mode_override: str = "",
    max_file_size_mb_override: int | None = None,
    use_mcp_override: bool | None = None,
    data_dir: Path | None = None,
    platform_info: PlatformInfo | None = None,
    api_client: FileLockApiClient | None = None,
    drive_client_factory: Callable[[str, str], GoogleDriveClient] | None = None,
    mcp_sort_fn: Callable[..., dict[str, Any]] | None = None,
) -> dict[str, Any]:
    """Execute one backup cycle (or dry-run preview) enforcing all security invariants."""
    info = platform_info or require_supported_platform()
    base_dir = data_dir or get_app_data_dir()
    cfg = load_config(base_dir)
    session = load_session(base_dir)
    token = session.get("token", "")
    logger = _configure_logger(Path(cfg.logDir))

    with _single_instance_lock(base_dir / "backup.lock") as acquired:
        if not acquired:
            logger.warning("Another backup instance is already running; skipping.")
            return {"ok": True, "status": "already-running", "deviceType": info.device_type}

        client = api_client
        if client is None and token:
            client = FileLockApiClient(cfg.apiBaseUrl, token=token)

        started_at = time.time()
        run_id = ""
        total_staged = 0
        total_skipped = 0
        effective_use_mcp = cfg.useMcp if use_mcp_override is None else bool(use_mcp_override)
        summaries: list[str] = []

        try:
            if sync_remote and client is not None and token:
                cfg = sync_settings_from_backend(client, cfg, data_dir=base_dir)
                if use_mcp_override is None:
                    effective_use_mcp = cfg.useMcp

            if not cfg.enabled and not explicit_date and not dry_run:
                logger.info("Auto Backup is disabled in settings; exiting cleanly.")
                return {"ok": True, "status": "disabled", "deviceType": info.device_type, "useMcp": effective_use_mcp}

            expected_email = (cfg.expectedEmail or session.get("email") or "").strip()
            effective_mode = date_match_mode_override or cfg.dateMatchMode
            effective_max_mb = cfg.maxFileSizeMB if max_file_size_mb_override is None else max_file_size_mb_override
            folder_layout = "domain/date" if effective_use_mcp else "date"

            if client is not None and token and not dry_run:
                try:
                    start_resp = client.report_run(
                        {
                            "deviceType": info.device_type,
                            "platform": info.description,
                            "status": "running",
                            "fileCount": 0,
                            "skippedCount": 0,
                            "useMcp": effective_use_mcp,
                            "folderLayout": folder_layout,
                            "remoteSummary": f"{cfg.remoteRootFolder} ({folder_layout})",
                            "errorMessage": "",
                            "startedAt": started_at,
                        }
                    )
                    run_obj = start_resp.get("run") or {}
                    run_id = str(run_obj.get("id") or "")
                except Exception as exc:
                    logger.warning("Could not report run start to backend: %s", exc)

            # Obtain short-lived Google Drive access token and enforce same-email binding BEFORE upload.
            drive_client: GoogleDriveClient | None = None
            if not dry_run:
                if client is None or not token:
                    raise RuntimeError("Not signed in/paired with File Lock. Run 'filelock-backup login' first.")
                token_info = client.get_drive_token()
                drive_email = str(token_info.get("driveEmail") or "")
                api_expected = str(token_info.get("expectedEmail") or expected_email)
                verify_same_email(drive_email, api_expected)
                expected_email = api_expected
                access_token = str(token_info.get("accessToken") or "")
                factory = drive_client_factory or (
                    lambda tok, exp: GoogleDriveClient(tok, expected_email=exp)
                )
                drive_client = factory(access_token, expected_email)
                drive_client.verify_account()

            state = load_state(base_dir)
            target_dates = get_target_dates(
                explicit_date=explicit_date,
                auto_catch_up=auto_catch_up,
                last_completed_date=str(state.get("lastCompletedDate") or ""),
                max_catch_up_days=cfg.maxCatchUpDays,
            )

            staging_root = Path(cfg.stagingRoot)
            never_descend = [str(staging_root), str(cfg.logDir), str(base_dir)]

            last_date_str = ""
            had_copy_errors = False
            for day in target_dates:
                date_str = day.strftime("%Y-%m-%d")
                last_date_str = date_str
                staging_dir = staging_root / date_str
                logger.info("Scanning %s (mode=%s, maxMB=%s, useMcp=%s)", date_str, effective_mode, effective_max_mb, effective_use_mcp)

                collection = collect_daily_files(
                    cfg.sourceFolders,
                    day,
                    date_match_mode=effective_mode,
                    exclude_dirs=cfg.excludeDirs,
                    exclude_file_patterns=cfg.excludeFilePatterns,
                    max_file_size_mb=effective_max_mb,
                    never_descend_paths=never_descend,
                )
                total_skipped += len(collection.skipped_oversized)

                if not collection.matched:
                    summaries.append(f"{date_str}: 0 files")
                    if not dry_run:
                        save_state(
                            completed_date=date_str,
                            status="ok-empty",
                            file_count=0,
                            skipped_count=len(collection.skipped_oversized),
                            use_mcp=effective_use_mcp,
                            remote_target=f"{cfg.remoteRootFolder}/{folder_layout}/{date_str}",
                            data_dir=base_dir,
                        )
                    continue

                staging = copy_files_to_staging(collection.matched, staging_dir)
                total_staged += len(staging.staged)
                total_skipped += len(staging.deduped)
                if staging.errors:
                    had_copy_errors = True

                if not staging.staged:
                    if not (keep_staging or cfg.keepStaging) and staging_dir.exists():
                        shutil.rmtree(staging_dir, ignore_errors=True)
                    summaries.append(f"{date_str}: 0 staged")
                    continue

                classify_cb = client.classify_file if (client is not None and token and effective_use_mcp) else None
                org = organize_staging(
                    staging_dir,
                    date_str,
                    use_mcp=effective_use_mcp,
                    mcp_server_script=cfg.mcpServerScript,
                    use_ai=cfg.mcpSortUseAi,
                    ocr=cfg.mcpSortUseOcr,
                    dry_run=dry_run,
                    mcp_sort_fn=mcp_sort_fn,
                    backend_classify_fn=classify_cb,
                )

                remote_folders = [f"{cfg.remoteRootFolder}/{rel}" for rel in org["relativeFolders"]]
                write_manifest(
                    staging_dir,
                    manifest_folder=cfg.manifestFolder,
                    date_str=date_str,
                    target_account=expected_email,
                    folder_layout=org["folderLayout"],
                    use_mcp=effective_use_mcp,
                    remote_root=cfg.remoteRootFolder,
                    remote_folders=remote_folders,
                    date_match_mode=effective_mode,
                    dry_run=dry_run,
                    collection=collection,
                    staging=staging,
                    sort_items=org["items"],
                    sort_engine=org["engine"],
                )

                if not dry_run and drive_client is not None:
                    upload_res = drive_client.upload_directory(staging_dir, cfg.remoteRootFolder)
                    summaries.append(
                        f"{date_str}: uploaded {upload_res['uploadedCount']} file(s) via {org['engine']} ({org['folderLayout']})"
                    )
                    save_state(
                        completed_date=date_str,
                        status="partial" if had_copy_errors else "ok",
                        file_count=len(staging.staged),
                        skipped_count=len(collection.skipped_oversized) + len(staging.deduped),
                        use_mcp=effective_use_mcp,
                        remote_target=f"{cfg.remoteRootFolder}/{org['folderLayout']}",
                        data_dir=base_dir,
                    )
                else:
                    summaries.append(
                        f"{date_str} [dry-run]: {len(staging.staged)} staged via {org['engine']} ({org['folderLayout']})"
                    )

                if not (keep_staging or cfg.keepStaging) and staging_dir.exists():
                    shutil.rmtree(staging_dir, ignore_errors=True)

            if total_staged == 0:
                final_status = "ok-empty"
            elif had_copy_errors:
                final_status = "partial"
            else:
                final_status = "ok"

            remote_summary = "; ".join(summaries) or f"{cfg.remoteRootFolder} ({folder_layout})"
            if client is not None and token and not dry_run:
                run_body: dict[str, Any] = {
                    "deviceType": info.device_type,
                    "platform": info.description,
                    "status": final_status,
                    "fileCount": total_staged,
                    "skippedCount": total_skipped,
                    "useMcp": effective_use_mcp,
                    "folderLayout": folder_layout,
                    "remoteSummary": remote_summary,
                    "errorMessage": "",
                    "startedAt": started_at,
                    "finishedAt": time.time(),
                }
                if run_id:
                    run_body["id"] = run_id
                client.report_run(run_body)

            return {
                "ok": True,
                "status": final_status,
                "dryRun": dry_run,
                "deviceType": info.device_type,
                "useMcp": effective_use_mcp,
                "folderLayout": folder_layout,
                "fileCount": total_staged,
                "skippedCount": total_skipped,
                "lastDate": last_date_str,
                "summary": remote_summary,
            }
        except DriveEmailMismatchError as exc:
            logger.error("Email mismatch blocked upload: %s", exc)
            _report_error_safe(client, token, run_id, info, started_at, total_staged, total_skipped, effective_use_mcp, str(exc), dry_run)
            prev_date = str(load_state(base_dir).get("lastCompletedDate") or "")
            save_state(
                completed_date=prev_date,
                status="error",
                file_count=total_staged,
                skipped_count=total_skipped,
                use_mcp=effective_use_mcp,
                error=str(exc),
                data_dir=base_dir,
            )
            raise
        except Exception as exc:
            logger.exception("Backup run failed: %s", exc)
            _report_error_safe(client, token, run_id, info, started_at, total_staged, total_skipped, effective_use_mcp, str(exc), dry_run)
            prev_date = str(load_state(base_dir).get("lastCompletedDate") or "")
            save_state(
                completed_date=prev_date,
                status="error",
                file_count=total_staged,
                skipped_count=total_skipped,
                use_mcp=effective_use_mcp,
                error=str(exc),
                data_dir=base_dir,
            )
            raise


def _report_error_safe(
    client: FileLockApiClient | None,
    token: str,
    run_id: str,
    info: PlatformInfo,
    started_at: float,
    file_count: int,
    skipped_count: int,
    use_mcp: bool,
    error_message: str,
    dry_run: bool,
) -> None:
    if client is None or not token or dry_run:
        return
    try:
        payload: dict[str, Any] = {
            "deviceType": info.device_type,
            "platform": info.description,
            "status": "error",
            "fileCount": file_count,
            "skippedCount": skipped_count,
            "useMcp": use_mcp,
            "folderLayout": "domain/date" if use_mcp else "date",
            "remoteSummary": "failed",
            "errorMessage": error_message[:1000],
            "startedAt": started_at,
            "finishedAt": time.time(),
        }
        if run_id:
            payload["id"] = run_id
        client.report_run(payload)
    except Exception:
        pass
