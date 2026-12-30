"""Comprehensive unit tests for File Lock Desktop Auto Backup (Windows 11 & Linux only)."""

from __future__ import annotations

import json
import os
import sys
import urllib.request
from datetime import date, datetime, timedelta
from pathlib import Path
from typing import Any

import pytest

DESKTOP_DIR = Path(__file__).resolve().parents[1]
if str(DESKTOP_DIR) not in sys.path:
    sys.path.insert(0, str(DESKTOP_DIR))

from filelock_backup.api_client import BackendApiError, FileLockApiClient, REQUESTED_WITH_HEADER
from filelock_backup.bridge import create_bridge_server
from filelock_backup.collector import (
    collect_daily_files,
    copy_files_to_staging,
    get_target_dates,
    split_compound_filename,
)
from filelock_backup.config import BackupConfig, load_config, load_session, save_config, save_session
from filelock_backup.gdrive import (
    DriveEmailMismatchError,
    GoogleDriveClient,
    verify_same_email,
)
from filelock_backup.launcher import build_linux_desktop_entry
from filelock_backup.mcp_sorter import organize_staging, select_mcp_server_command
from filelock_backup.platform_guard import (
    UnsupportedPlatformError,
    check_platform_supported,
    parse_windows_build,
)
from filelock_backup.runner import run_backup, sync_settings_from_backend
from filelock_backup.scheduler import (
    build_cron_line,
    build_systemd_units,
    build_windows_task_script,
    build_windows_uninstall_script,
)


# ---------------- 1. OS Gating ----------------

class TestPlatformGuard:
    def test_windows_11_passes(self) -> None:
        info = check_platform_supported(system="Windows", windows_build=22631, arch="AMD64")
        assert info.os_name == "windows"
        assert info.device_type == "pc-win11"
        assert info.download_target == "windows-11"
        assert info.windows_build == 22631

    def test_windows_11_exact_min_build_passes(self) -> None:
        info = check_platform_supported(system="Windows", windows_build=22000, arch="x86_64")
        assert info.device_type == "pc-win11"

    def test_windows_10_rejected(self) -> None:
        with pytest.raises(UnsupportedPlatformError, match="Windows 10|22000"):
            check_platform_supported(system="Windows", windows_build=19045, arch="AMD64")

    def test_linux_passes(self) -> None:
        info = check_platform_supported(system="Linux", arch="x86_64")
        assert info.os_name == "linux"
        assert info.device_type == "pc-linux"
        assert info.download_target == "linux"
        assert info.windows_build is None

    @pytest.mark.parametrize("bad_os", ["Darwin", "macOS", "osx", "FreeBSD", "SunOS", "unknown"])
    def test_unsupported_oses_rejected(self, bad_os: str) -> None:
        with pytest.raises(UnsupportedPlatformError):
            check_platform_supported(system=bad_os, arch="arm64")

    def test_env_override_win11_and_win10(self) -> None:
        ok = check_platform_supported(env={"FILELOCK_BACKUP_TEST_OS": "windows", "FILELOCK_BACKUP_TEST_WIN_BUILD": "10.0.26100"})
        assert ok.windows_build == 26100
        with pytest.raises(UnsupportedPlatformError):
            check_platform_supported(env={"FILELOCK_BACKUP_TEST_OS": "windows", "FILELOCK_BACKUP_TEST_WIN_BUILD": "10.0.19044"})

    def test_parse_windows_build(self) -> None:
        assert parse_windows_build("10.0.22631") == 22631
        assert parse_windows_build("10.0.19045.4529") == 19045
        assert parse_windows_build("26100") == 26100
        assert parse_windows_build("") is None


# ---------------- 2. Collector, Dedup, Exclusions, Size Cap ----------------

class TestCollector:
    def _touch_with_mtime(self, path: Path, content: bytes, dt: datetime) -> None:
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(content)
        ts = dt.timestamp()
        os.utime(path, (ts, ts))

    def test_collect_excludes_dirs_patterns_oversized_and_dedups(self, tmp_path: Path) -> None:
        src = tmp_path / "source"
        staging = tmp_path / "staging"
        today = date.today()
        today_dt = datetime(today.year, today.month, today.day, 12, 0, 0)
        yesterday_dt = today_dt - timedelta(days=1)

        # Kept files (including duplicate across subfolders and collision with different content).
        self._touch_with_mtime(src / "a" / "report.pdf", b"PDF-CONTENT-A", today_dt)
        self._touch_with_mtime(src / "b" / "report_dup.pdf", b"PDF-CONTENT-A", today_dt)  # identical bytes -> deduped
        self._touch_with_mtime(src / "b" / "report.pdf", b"PDF-CONTENT-DIFFERENT-LENGTH", today_dt)  # same name, diff bytes -> _2

        # Excluded by dir, pattern, dotfile, date, or size.
        self._touch_with_mtime(src / "node_modules" / "pkg.js", b"ignored", today_dt)
        self._touch_with_mtime(src / "temp.tmp", b"ignored", today_dt)
        self._touch_with_mtime(src / "Thumbs.db", b"ignored", today_dt)
        self._touch_with_mtime(src / ".secret", b"ignored", today_dt)
        self._touch_with_mtime(src / "old.txt", b"old", yesterday_dt)
        self._touch_with_mtime(src / "huge.bin", b"x" * (2 * 1024 * 1024), today_dt)  # 2 MB > 1 MB cap

        res = collect_daily_files(
            [str(src)],
            today,
            date_match_mode="Modified",
            exclude_dirs=["node_modules"],
            exclude_file_patterns=["*.tmp", "Thumbs.db", ".*"],
            max_file_size_mb=1,
        )
        matched_names = sorted(f.name for f in res.matched)
        assert matched_names == ["report.pdf", "report.pdf", "report_dup.pdf"]
        assert len(res.skipped_oversized) == 1
        assert res.skipped_oversized[0]["path"].endswith("huge.bin")

        staged = copy_files_to_staging(res.matched, staging)
        assert len(staged.staged) == 2
        assert len(staged.deduped) == 1
        assert sorted(f.stagedName for f in staged.staged) == ["report.pdf", "report_2.pdf"]
        # Copy-never-move invariant: originals must still exist.
        assert (src / "a" / "report.pdf").is_file()
        assert (src / "b" / "report.pdf").is_file()
        assert (src / "b" / "report_dup.pdf").is_file()

    def test_compound_extensions_preserved(self) -> None:
        assert split_compound_filename("invoice.pdf.locked") == ("invoice", ".pdf.locked")
        assert split_compound_filename("reads_R1.fastq.gz") == ("reads_R1", ".fastq.gz")
        assert split_compound_filename("notes.txt") == ("notes", ".txt")

    def test_catch_up_dates_morning_vs_night(self) -> None:
        morning = datetime(2026, 12, 30, 8, 30)
        dates = get_target_dates(auto_catch_up=True, last_completed_date="2026-12-27", max_catch_up_days=3, now=morning)
        assert [d.isoformat() for d in dates] == ["2026-12-28", "2026-12-29"]

        night = datetime(2026, 12, 30, 23, 45)
        dates_n = get_target_dates(auto_catch_up=True, last_completed_date="2026-12-29", max_catch_up_days=3, now=night)
        assert [d.isoformat() for d in dates_n] == ["2026-12-30"]


# ---------------- 3. MCP ON vs MCP OFF ----------------

class TestMcpToggle:
    def test_mcp_on_inverts_to_domain_date_layout(self, tmp_path: Path) -> None:
        staging = tmp_path / "staging"
        staging.mkdir()
        (staging / "invoice.pdf").write_bytes(b"inv")
        (staging / "dna.fastq.gz").write_bytes(b"seq")
        called = {"mcp": 0}

        def fake_mcp(folder: Path, **kwargs: Any) -> dict[str, Any]:
            called["mcp"] += 1
            assert folder == staging
            assert kwargs["dry_run"] is False
            (folder / "Finance").mkdir()
            (folder / "Bioinformatics").mkdir()
            (folder / "invoice.pdf").rename(folder / "Finance" / "invoice.pdf")
            (folder / "dna.fastq.gz").rename(folder / "Bioinformatics" / "dna.fastq.gz")
            return {
                "ok": True,
                "items": [
                    {"file": "invoice.pdf", "folder": "Finance", "reason": "invoice"},
                    {"file": "dna.fastq.gz", "folder": "Bioinformatics", "reason": "fastq"},
                ],
            }

        out = organize_staging(staging, "2026-12-30", use_mcp=True, mcp_sort_fn=fake_mcp)
        assert called["mcp"] == 1
        assert out["folderLayout"] == "domain/date"
        assert out["engine"] == "local-mcp"
        assert out["relativeFolders"] == ["Bioinformatics/2026-12-30", "Finance/2026-12-30"]
        assert (staging / "Finance" / "2026-12-30" / "invoice.pdf").is_file()
        assert (staging / "Bioinformatics" / "2026-12-30" / "dna.fastq.gz").is_file()

    def test_mcp_on_falls_back_to_backend_classify(self, tmp_path: Path) -> None:
        staging = tmp_path / "staging"
        staging.mkdir()
        (staging / "receipt.pdf").write_bytes(b"rcpt")
        seen_payloads: list[dict[str, Any]] = []

        def broken_mcp(_folder: Path, **_kwargs: Any) -> dict[str, Any]:
            raise RuntimeError("local MCP unavailable")

        def fake_classify(payload: dict[str, Any]) -> dict[str, Any]:
            seen_payloads.append(payload)
            assert payload["fileName"] == "receipt.pdf"
            assert payload["useMcp"] is True
            return {"folder": "Finance", "reason": "receipt keyword", "confidence": 0.9, "engine": "local-rules"}

        out = organize_staging(
            staging,
            "2026-12-30",
            use_mcp=True,
            mcp_sort_fn=broken_mcp,
            backend_classify_fn=fake_classify,
        )
        assert out["fallbackUsed"] is True
        assert out["engine"] == "backend-classify"
        assert out["folderLayout"] == "domain/date"
        assert len(seen_payloads) == 1
        assert (staging / "Finance" / "2026-12-30" / "receipt.pdf").is_file()

    def test_mcp_off_skips_mcp_completely_and_uses_date_layout(self, tmp_path: Path) -> None:
        staging = tmp_path / "staging"
        staging.mkdir()
        (staging / "invoice.pdf").write_bytes(b"inv")
        (staging / "photo.png").write_bytes(b"png")

        def should_not_be_called(*_args: Any, **_kwargs: Any) -> dict[str, Any]:
            raise AssertionError("MCP or backend classify MUST NOT run when useMcp=False!")

        out = organize_staging(
            staging,
            "2026-12-30",
            use_mcp=False,
            mcp_sort_fn=should_not_be_called,
            backend_classify_fn=should_not_be_called,
        )
        assert out["folderLayout"] == "date"
        assert out["engine"] == "direct"
        assert out["relativeFolders"] == ["2026-12-30"]
        assert (staging / "2026-12-30" / "invoice.pdf").is_file()
        assert (staging / "2026-12-30" / "photo.png").is_file()


# ---------------- 4. Same-Email Google Drive Verification ----------------

class TestGoogleDriveSameEmail:
    def test_verify_same_email_case_insensitive_and_mismatch(self) -> None:
        verify_same_email("User@Example.COM", "user@example.com")
        with pytest.raises(DriveEmailMismatchError, match="mismatch"):
            verify_same_email("other@gmail.com", "owner@gmail.com")
        with pytest.raises(DriveEmailMismatchError):
            verify_same_email("", "owner@gmail.com")

    def test_drive_client_blocks_upload_on_mismatched_email(self, tmp_path: Path) -> None:
        f = tmp_path / "secret.pdf"
        f.write_bytes(b"data")
        requests_seen: list[str] = []

        def fake_transport(req: urllib.request.Request, _timeout: float) -> tuple[int, dict[str, str], bytes]:
            requests_seen.append(f"{req.get_method()} {req.full_url}")
            if "/about" in req.full_url:
                return 200, {}, json.dumps({"user": {"emailAddress": "wrong@example.com"}}).encode("utf-8")
            raise AssertionError(f"Should never upload or create folders after email mismatch: {req.full_url}")

        client = GoogleDriveClient("tok", expected_email="right@example.com", transport=fake_transport)
        with pytest.raises(DriveEmailMismatchError):
            client.upload_directory(tmp_path, "DailyBackup")
        assert len(requests_seen) == 1
        assert "/about" in requests_seen[0]


# ---------------- 5. Scheduler Generation ----------------

class TestScheduler:
    def test_windows_daily_and_interval_scripts(self) -> None:
        daily = build_windows_task_script(
            task_name="FileLock-AutoBackup",
            agent_command=[r"C:\Apps\FileLockBackup\filelock-backup.exe", "run", "--auto-catch-up"],
            working_dir=r"C:\Apps\FileLockBackup",
            schedule_mode="daily",
            schedule_time="23:45",
            days_of_week=[0, 1, 2, 3, 4, 5, 6],
        )
        assert "New-ScheduledTaskTrigger -Daily -At '23:45'" in daily
        assert "Register-ScheduledTask -TaskName 'FileLock-AutoBackup'" in daily
        assert "StartWhenAvailable" in daily

        weekly = build_windows_task_script(
            task_name="FileLock-AutoBackup",
            agent_command=[r"C:\Apps\filelock-backup.exe", "run"],
            working_dir=r"C:\Apps",
            schedule_mode="daily",
            schedule_time="06:30",
            days_of_week=[1, 3, 5],
        )
        assert "-Weekly -DaysOfWeek Monday,Wednesday,Friday -At '06:30'" in weekly

        interval = build_windows_task_script(
            task_name="FileLock-AutoBackup",
            agent_command=[r"C:\Apps\filelock-backup.exe", "run"],
            working_dir=r"C:\Apps",
            schedule_mode="interval",
            schedule_time="09:00",
            interval_hours=6,
        )
        assert "-RepetitionInterval (New-TimeSpan -Hours 6)" in interval

        uninst = build_windows_uninstall_script("FileLock-AutoBackup")
        assert "Unregister-ScheduledTask -TaskName 'FileLock-AutoBackup'" in uninst

    def test_windows_task_name_and_quoting_safe(self) -> None:
        script = build_windows_task_script(
            task_name="bad;name$(calc)",
            agent_command=[r"C:\User's Dir\filelock-backup.exe", "run"],
            working_dir=r"C:\User's Dir",
        )
        assert "bad-name-calc" in script
        assert "C:\\User''s Dir\\filelock-backup.exe" in script

    def test_linux_systemd_and_cron_generation(self) -> None:
        svc, timer = build_systemd_units(
            unit_name="filelock-backup",
            agent_command=["/home/alice/.local/bin/filelock-backup", "run", "--auto-catch-up"],
            working_dir="/home/alice",
            schedule_mode="daily",
            schedule_time="22:15",
            days_of_week=[1, 2, 3, 4, 5],
        )
        assert "Type=oneshot" in svc
        assert "ExecStart=/home/alice/.local/bin/filelock-backup run --auto-catch-up" in svc
        assert "OnCalendar=Mon,Tue,Wed,Thu,Fri *-*-* 22:15:00" in timer
        assert "Persistent=true" in timer

        _svc2, timer_int = build_systemd_units(
            agent_command=["/usr/local/bin/filelock-backup", "run"],
            working_dir="/tmp",
            schedule_mode="interval",
            interval_hours=4,
        )
        assert "OnUnitActiveSec=4h" in timer_int

        cron_daily = build_cron_line(
            agent_command=["/home/alice/.local/bin/filelock-backup", "run"],
            schedule_mode="daily",
            schedule_time="23:45",
        )
        assert cron_daily.startswith("45 23 * * * ")
        assert cron_daily.endswith("# filelock-backup")

        cron_int = build_cron_line(
            agent_command=["/home/alice/.local/bin/filelock-backup", "run"],
            schedule_mode="interval",
            schedule_time="09:10",
            interval_hours=6,
        )
        assert cron_int.startswith("10 */6 * * * ")

    def test_linux_desktop_entry(self) -> None:
        entry = build_linux_desktop_entry(
            exec_path="/home/alice/.local/bin/filelock-backup",
            web_url="https://file-lock-json.vercel.app",
        )
        assert "[Desktop Entry]" in entry
        assert 'Exec="/home/alice/.local/bin/filelock-backup" open-ui' in entry


# ---------------- 6. Backend API Sync & Full Runner ----------------

class TestBackendSyncAndRunner:
    def test_api_client_headers_and_settings_sync(self, tmp_path: Path) -> None:
        calls: list[tuple[str, str, dict[str, str], dict[str, Any] | None]] = []

        def fake_transport(req: urllib.request.Request, _timeout: float) -> tuple[int, dict[str, str], bytes]:
            hdrs = {k.lower(): v for k, v in req.headers.items()}
            body = json.loads(req.data.decode("utf-8")) if req.data else None
            calls.append((req.get_method(), req.full_url, hdrs, body))
            if req.full_url.endswith("/api/backup/settings") and req.get_method() == "GET":
                return 200, {}, json.dumps({
                    "expectedEmail": "alice@example.com",
                    "settings": {
                        "enabled": True,
                        "scheduleMode": "interval",
                        "scheduleTime": "08:00",
                        "intervalHours": 6,
                        "daysOfWeek": [1, 2, 3, 4, 5],
                        "useMcp": False,
                        "mcpSortUseOcr": False,
                        "mcpSortUseAi": True,
                        "remoteRootFolder": "WorkBackup",
                        "dateMatchMode": "Modified",
                        "maxFileSizeMB": 250,
                        "sourceFolders": ["AUTO_DOCUMENTS"],
                    },
                }).encode("utf-8")
            if req.full_url.endswith("/api/backup/downloads"):
                return 200, {}, json.dumps({"supportedPlatforms": ["windows-11", "linux", "android"]}).encode("utf-8")
            return 200, {}, json.dumps({"ok": True}).encode("utf-8")

        client = FileLockApiClient("https://file-lock-json-sg.onrender.com", token="lfc_bak_test123", transport=fake_transport)
        cfg = BackupConfig(stagingRoot=str(tmp_path / "staging"), logDir=str(tmp_path / "logs"))
        updated = sync_settings_from_backend(client, cfg, data_dir=tmp_path)

        assert updated.expectedEmail == "alice@example.com"
        assert updated.useMcp is False
        assert updated.folder_layout == "date"
        assert updated.scheduleMode == "interval"
        assert updated.intervalHours == 6
        assert updated.remoteRootFolder == "WorkBackup"
        assert updated.maxFileSizeMB == 250

        reloaded = load_config(tmp_path)
        assert reloaded.useMcp is False
        assert reloaded.expectedEmail == "alice@example.com"

        method, url, hdrs, _ = calls[0]
        assert method == "GET"
        assert url == "https://file-lock-json-sg.onrender.com/api/backup/settings"
        assert hdrs["authorization"] == "Bearer lfc_bak_test123"
        assert hdrs["x-requested-with"] == REQUESTED_WITH_HEADER

        dl = client.get_downloads()
        assert dl["supportedPlatforms"] == ["windows-11", "linux", "android"]
        assert "authorization" not in calls[1][2]

    def test_api_client_error_parsing(self) -> None:
        def err_transport(_req: urllib.request.Request, _timeout: float) -> tuple[int, dict[str, str], bytes]:
            return 403, {}, json.dumps({"error": "Drive email mismatch", "code": "email_mismatch"}).encode("utf-8")

        client = FileLockApiClient("https://example.com", token="lfc_bak_x", transport=err_transport)
        with pytest.raises(BackendApiError) as exc_info:
            client.get_drive_token()
        assert exc_info.value.status == 403
        assert exc_info.value.code == "email_mismatch"

    def test_full_runner_mcp_off_and_run_reporting(self, tmp_path: Path) -> None:
        src = tmp_path / "docs"
        src.mkdir()
        (src / "notes.txt").write_text("hello world", encoding="utf-8")
        today_str = date.today().isoformat()

        data_dir = tmp_path / "appdata"
        save_config(
            BackupConfig(
                sourceFolders=[str(src)],
                stagingRoot=str(tmp_path / "staging"),
                logDir=str(tmp_path / "logs"),
                remoteRootFolder="DailyBackup",
                useMcp=False,
                enabled=True,
                expectedEmail="alice@example.com",
            ),
            data_dir=data_dir,
        )
        save_session("lfc_bak_tok", email="alice@example.com", data_dir=data_dir)

        reported_runs: list[dict[str, Any]] = []
        uploaded_files: list[str] = []

        def api_transport(req: urllib.request.Request, _timeout: float) -> tuple[int, dict[str, str], bytes]:
            body = json.loads(req.data.decode("utf-8")) if req.data else None
            if req.full_url.endswith("/api/backup/settings"):
                return 200, {}, json.dumps({
                    "expectedEmail": "alice@example.com",
                    "settings": {"enabled": True, "useMcp": False, "sourceFolders": [str(src)], "remoteRootFolder": "DailyBackup"},
                }).encode("utf-8")
            if req.full_url.endswith("/api/backup/drive/token"):
                return 200, {}, json.dumps({
                    "accessToken": "ya29.fake",
                    "tokenType": "Bearer",
                    "driveEmail": "alice@example.com",
                    "expectedEmail": "alice@example.com",
                    "emailMatches": True,
                }).encode("utf-8")
            if req.full_url.endswith("/api/backup/runs"):
                reported_runs.append(body)
                return 200, {}, json.dumps({"run": {"id": "run-123"}}).encode("utf-8")
            raise AssertionError(f"Unexpected backend call: {req.full_url}")

        class FakeDrive(GoogleDriveClient):
            def __init__(self, access_token: str, expected_email: str) -> None:
                self.expected = expected_email

            def verify_account(self) -> str:
                return self.expected

            def upload_directory(self, staging_dir: Path, remote_root: str) -> dict[str, Any]:
                for p in sorted(x for x in staging_dir.rglob("*") if x.is_file()):
                    uploaded_files.append(f"{remote_root}/{p.relative_to(staging_dir).as_posix()}")
                return {"uploadedCount": len(uploaded_files), "driveEmail": self.expected}

        info = check_platform_supported(system="Linux", arch="x86_64")
        result = run_backup(
            explicit_date=today_str,
            data_dir=data_dir,
            platform_info=info,
            api_client=FileLockApiClient("https://example.com", token="lfc_bak_tok", transport=api_transport),
            drive_client_factory=FakeDrive,
            mcp_sort_fn=lambda *a, **k: (_ for _ in ()).throw(AssertionError("MCP must be skipped when useMcp=False")),
        )
        assert result["ok"] is True
        assert result["status"] == "ok"
        assert result["useMcp"] is False
        assert result["folderLayout"] == "date"
        assert f"DailyBackup/{today_str}/notes.txt" in uploaded_files
        assert f"DailyBackup/_manifests/_manifest_{today_str}.json" in uploaded_files
        assert len(reported_runs) == 2
        assert reported_runs[0]["status"] == "running"
        assert reported_runs[1]["status"] == "ok"
        assert reported_runs[1]["id"] == "run-123"
        assert reported_runs[1]["deviceType"] == "pc-linux"
        assert reported_runs[1]["useMcp"] is False


# ---------------- 7. Loopback Bridge Auth Separation ----------------

class TestLoopbackBridgeSecurity:
    def test_bridge_requires_dedicated_bridge_token_not_pairing_token(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        import threading
        import urllib.error

        monkeypatch.setenv("FILELOCK_BACKUP_HOME", str(tmp_path))
        save_config(BackupConfig(useMcp=True), data_dir=tmp_path)
        save_session("lfc_bak_pairing_only", email="alice@example.com", data_dir=tmp_path)
        sess = load_session(tmp_path)
        bridge_tok = sess["bridgeToken"]
        assert bridge_tok and bridge_tok != "lfc_bak_pairing_only"

        info = check_platform_supported(system="Linux", arch="x86_64")
        server = create_bridge_server(port=0, platform_info=info)
        port = server.server_address[1]
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        try:
            def post_toggle(tok: str) -> int:
                req = urllib.request.Request(
                    f"http://127.0.0.1:{port}/toggle-mcp",
                    data=json.dumps({"useMcp": False}).encode("utf-8"),
                    headers={
                        "Content-Type": "application/json",
                        "Host": f"127.0.0.1:{port}",
                        "X-Requested-With": "LocalFileStudio",
                        "X-FileLock-Bridge-Token": tok,
                    },
                    method="POST",
                )
                try:
                    with urllib.request.urlopen(req, timeout=5) as resp:
                        return resp.status
                except urllib.error.HTTPError as exc:
                    return exc.code

            # Backend pairing token MUST be rejected by the loopback bridge.
            assert post_toggle("lfc_bak_pairing_only") == 401
            # Empty token MUST be rejected.
            assert post_toggle("") == 401
            # Dedicated bridgeToken MUST succeed.
            assert post_toggle(bridge_tok) == 200
            assert load_config(tmp_path).useMcp is False
        finally:
            server.shutdown()
            server.server_close()
            thread.join(timeout=2)


# ---------------- 8. Frozen Entrypoint & Direct Execution ----------------

class TestEntrypointAndFrozenMcp:
    def test_entrypoint_and_dunder_main_run_directly(self) -> None:
        import subprocess

        env = os.environ.copy()
        env.pop("PYTHONPATH", None)
        env["FILELOCK_BACKUP_TEST_OS"] = "Linux"
        env["FILELOCK_BACKUP_TEST_WIN_BUILD"] = ""

        r_help = subprocess.run(
            [sys.executable, str(DESKTOP_DIR / "entrypoint.py"), "--help"],
            capture_output=True,
            text=True,
            env=env,
            timeout=15,
            check=False,
        )
        assert r_help.returncode == 0, r_help.stderr
        assert "check-platform" in r_help.stdout

        r_entry = subprocess.run(
            [sys.executable, str(DESKTOP_DIR / "entrypoint.py"), "check-platform"],
            capture_output=True,
            text=True,
            env=env,
            timeout=15,
            check=False,
        )
        assert r_entry.returncode == 0, r_entry.stderr
        assert json.loads(r_entry.stdout)["deviceType"] == "pc-linux"

        r_main = subprocess.run(
            [sys.executable, str(DESKTOP_DIR / "filelock_backup" / "__main__.py"), "check-platform"],
            capture_output=True,
            text=True,
            env=env,
            timeout=15,
            check=False,
        )
        assert r_main.returncode == 0, r_main.stderr
        assert json.loads(r_main.stdout)["deviceType"] == "pc-linux"

    def test_frozen_mcp_command_uses_internal_flag_even_when_bundled_script_exists(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        bundled = tmp_path / "mcp_server.py"
        bundled.write_text("# bundled", encoding="utf-8")
        monkeypatch.setattr(sys, "frozen", True, raising=False)

        cmd, args = select_mcp_server_command(server_script=bundled, python_exe=sys.executable, explicit_script=False)
        assert cmd == sys.executable
        assert args == ["--run-mcp-server"]

        # Explicit external override still invokes that script via python_exe.
        cmd2, args2 = select_mcp_server_command(server_script=bundled, python_exe="python3", explicit_script=True)
        assert cmd2 == "python3"
        assert args2 == [str(bundled.resolve()), "--transport", "stdio"]
