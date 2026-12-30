"""Command-line entry point for the File Lock Auto Backup desktop agent."""

from __future__ import annotations

import argparse
import getpass
import json
import sys
from typing import Any

from . import DEFAULT_BRIDGE_PORT, __version__
from .api_client import FileLockApiClient
from .bridge import serve_bridge
from .config import load_config, load_session, load_state, save_config, save_session
from .launcher import open_filelock_ui
from .platform_guard import UnsupportedPlatformError, require_supported_platform
from .runner import run_backup, sync_settings_from_backend
from .scheduler import install_schedule, uninstall_schedule


def _print_json(data: dict[str, Any]) -> None:
    print(json.dumps(data, indent=2, ensure_ascii=False))


def _cmd_check_platform(_: argparse.Namespace) -> int:
    info = require_supported_platform()
    _print_json(
        {
            "ok": True,
            "version": __version__,
            "os": info.os_name,
            "deviceType": info.device_type,
            "downloadTarget": info.download_target,
            "windowsBuild": info.windows_build,
            "arch": info.arch,
            "description": info.description,
        }
    )
    return 0


def _cmd_status(_: argparse.Namespace) -> int:
    info = require_supported_platform()
    cfg = load_config()
    sess = load_session()
    state = load_state()
    out: dict[str, Any] = {
        "ok": True,
        "version": __version__,
        "platform": info.description,
        "deviceType": info.device_type,
        "paired": bool(sess.get("token")),
        "expectedEmail": cfg.expectedEmail or sess.get("email") or "",
        "apiBaseUrl": cfg.apiBaseUrl,
        "webUrl": cfg.webUrl,
        "enabled": cfg.enabled,
        "useMcp": cfg.useMcp,
        "folderLayout": cfg.folder_layout,
        "scheduleMode": cfg.scheduleMode,
        "scheduleTime": cfg.scheduleTime,
        "intervalHours": cfg.intervalHours,
        "daysOfWeek": cfg.daysOfWeek,
        "remoteRootFolder": cfg.remoteRootFolder,
        "lastState": state,
    }
    if sess.get("token"):
        try:
            client = FileLockApiClient(cfg.apiBaseUrl, token=sess["token"])
            out["remoteStatus"] = client.get_status()
        except Exception as exc:
            out["remoteStatusError"] = str(exc)
    _print_json(out)
    return 0


def _cmd_login(args: argparse.Namespace) -> int:
    info = require_supported_platform()
    cfg = load_config()
    if args.api_url:
        cfg.apiBaseUrl = args.api_url.rstrip("/")
    if args.web_url:
        cfg.webUrl = args.web_url.rstrip("/")
    token = (args.token or "").strip()
    if not token:
        if sys.stdin.isatty():
            token = getpass.getpass("Paste File Lock pairing token (lfc_bak_...): ").strip()
        else:
            token = sys.stdin.read().strip()
    if not token:
        raise ValueError("Pairing token is required. Generate one inside File Lock -> Auto Backup.")

    client = FileLockApiClient(cfg.apiBaseUrl, token=token)
    remote = client.get_settings()
    expected_email = str(remote.get("expectedEmail") or "").strip()
    if not expected_email:
        raise RuntimeError("Backend did not return a verified account email for this token.")

    cfg.expectedEmail = expected_email
    cfg.apply_remote_settings(remote)
    save_config(cfg)
    save_session(token, email=expected_email)
    _print_json(
        {
            "ok": True,
            "paired": True,
            "deviceType": info.device_type,
            "expectedEmail": expected_email,
            "apiBaseUrl": cfg.apiBaseUrl,
            "useMcp": cfg.useMcp,
            "scheduleMode": cfg.scheduleMode,
            "scheduleTime": cfg.scheduleTime,
        }
    )
    return 0


def _cmd_sync_settings(_: argparse.Namespace) -> int:
    require_supported_platform()
    cfg = load_config()
    sess = load_session()
    if not sess.get("token"):
        raise RuntimeError("Not paired. Run 'filelock-backup login' first.")
    client = FileLockApiClient(cfg.apiBaseUrl, token=sess["token"])
    updated = sync_settings_from_backend(client, cfg)
    _print_json({"ok": True, "settings": updated.to_dict()})
    return 0


def _cmd_toggle_mcp(args: argparse.Namespace) -> int:
    require_supported_platform()
    cfg = load_config()
    if args.state == "on":
        new_value = True
    elif args.state == "off":
        new_value = False
    else:
        new_value = not cfg.useMcp

    cfg.useMcp = new_value
    save_config(cfg)
    sess = load_session()
    synced_remote = False
    if sess.get("token") and not args.local_only:
        client = FileLockApiClient(cfg.apiBaseUrl, token=sess["token"])
        client.update_settings({"useMcp": new_value})
        synced_remote = True

    _print_json(
        {
            "ok": True,
            "useMcp": cfg.useMcp,
            "folderLayout": cfg.folder_layout,
            "syncedRemote": synced_remote,
        }
    )
    return 0


def _cmd_run(args: argparse.Namespace) -> int:
    require_supported_platform()
    mcp_override: bool | None = None
    if args.no_mcp:
        mcp_override = False
    elif args.use_mcp:
        mcp_override = True

    result = run_backup(
        explicit_date=args.date,
        auto_catch_up=args.auto_catch_up,
        dry_run=args.dry_run,
        keep_staging=args.keep_staging,
        sync_remote=not args.no_sync,
        date_match_mode_override=args.date_match_mode,
        max_file_size_mb_override=args.max_file_size_mb,
        use_mcp_override=mcp_override,
    )
    _print_json(result)
    return 0


def _cmd_install_schedule(args: argparse.Namespace) -> int:
    info = require_supported_platform()
    cfg = load_config()
    mode = args.mode or cfg.scheduleMode
    time_str = args.time or cfg.scheduleTime
    interval = args.interval_hours if args.interval_hours is not None else cfg.intervalHours
    res = install_schedule(
        task_name=cfg.taskName,
        schedule_mode=mode,
        schedule_time=time_str,
        interval_hours=interval,
        days_of_week=cfg.daysOfWeek,
        platform_info=info,
    )
    _print_json({"ok": True, **res})
    return 0


def _cmd_uninstall_schedule(_: argparse.Namespace) -> int:
    info = require_supported_platform()
    cfg = load_config()
    res = uninstall_schedule(task_name=cfg.taskName, platform_info=info)
    _print_json({"ok": True, **res})
    return 0


def _cmd_open_ui(args: argparse.Namespace) -> int:
    info = require_supported_platform()
    cfg = load_config()
    url = args.web_url or cfg.webUrl
    res = open_filelock_ui(url, section=args.section, platform_info=info)
    _print_json(res)
    return 0


def _cmd_serve_bridge(args: argparse.Namespace) -> int:
    require_supported_platform()
    serve_bridge(port=args.port)
    return 0


def _run_bundled_mcp_server() -> int:
    """Internal entry point allowing the frozen desktop executable to serve MCP stdio without system Python."""
    import mcp_server  # type: ignore[import-not-found]

    mcp_server.main(["--transport", "stdio"])
    return 0


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="filelock-backup",
        description="File Lock Auto Backup desktop agent (Windows 11 and Linux only).",
    )
    parser.add_argument("--version", action="version", version=f"%(prog)s {__version__}")
    parser.add_argument("--run-mcp-server", action="store_true", help=argparse.SUPPRESS)

    sub = parser.add_subparsers(dest="command")

    p_check = sub.add_parser("check-platform", help="Verify OS is Windows 11 (build >= 22000) or Linux.")
    p_check.set_defaults(func=_cmd_check_platform)

    p_status = sub.add_parser("status", help="Show local and remote backup status.")
    p_status.set_defaults(func=_cmd_status)

    p_login = sub.add_parser("login", help="Pair this device using a File Lock backup pairing token.")
    p_login.add_argument("--token", default="", help="Pairing token (lfc_bak_...). Prefer interactive prompt/stdin.")
    p_login.add_argument("--api-url", default="", help="Override File Lock backend API URL.")
    p_login.add_argument("--web-url", default="", help="Override File Lock web UI URL.")
    p_login.set_defaults(func=_cmd_login)

    p_sync = sub.add_parser("sync-settings", help="Pull latest backup settings from File Lock backend.")
    p_sync.set_defaults(func=_cmd_sync_settings)

    p_mcp = sub.add_parser("toggle-mcp", help="Turn File Lock MCP sorting on, off, or toggle it.")
    p_mcp.add_argument("state", nargs="?", choices=["on", "off", "toggle"], default="toggle")
    p_mcp.add_argument("--local-only", action="store_true", help="Do not push change to backend.")
    p_mcp.set_defaults(func=_cmd_toggle_mcp)

    p_run = sub.add_parser("run", help="Run a backup now (or preview with --dry-run).")
    p_run.add_argument("--date", default="", help="Target YYYY-MM-DD (defaults to today).")
    p_run.add_argument("--auto-catch-up", action="store_true", help="Catch up missed days up to maxCatchUpDays.")
    p_run.add_argument("--dry-run", action="store_true", help="Collect, sort/preview, and write manifest without uploading.")
    p_run.add_argument("--keep-staging", action="store_true", help="Keep local staging directory after run.")
    p_run.add_argument("--no-sync", action="store_true", help="Skip pulling remote settings before running.")
    p_run.add_argument("--date-match-mode", choices=["", "Both", "Created", "Modified"], default="")
    p_run.add_argument("--max-file-size-mb", type=int, default=None)
    mcp_grp = p_run.add_mutually_exclusive_group()
    mcp_grp.add_argument("--use-mcp", action="store_true", help="Force MCP sorting ON for this run.")
    mcp_grp.add_argument("--no-mcp", action="store_true", help="Force MCP sorting OFF for this run.")
    p_run.set_defaults(func=_cmd_run)

    p_sched = sub.add_parser("install-schedule", help="Register native periodic backup schedule (Task Scheduler / systemd / cron).")
    p_sched.add_argument("--mode", choices=["", "daily", "interval", "manual"], default="")
    p_sched.add_argument("--time", default="", help="Daily start time HH:MM (24h).")
    p_sched.add_argument("--interval-hours", type=int, default=None, help="Repeat interval in hours (1..168).")
    p_sched.set_defaults(func=_cmd_install_schedule)

    p_unsched = sub.add_parser("uninstall-schedule", help="Remove native periodic backup schedule.")
    p_unsched.set_defaults(func=_cmd_uninstall_schedule)

    p_ui = sub.add_parser("open-ui", help="Open the File Lock web app in app-mode (Edge/Chrome/Chromium).")
    p_ui.add_argument("--web-url", default="", help="Override File Lock web UI URL.")
    p_ui.add_argument("--section", default="backup", help="Hash section to open (default: backup).")
    p_ui.set_defaults(func=_cmd_open_ui)

    p_bridge = sub.add_parser("serve-bridge", help="Run loopback-only control bridge on 127.0.0.1.")
    p_bridge.add_argument("--port", type=int, default=DEFAULT_BRIDGE_PORT)
    p_bridge.set_defaults(func=_cmd_serve_bridge)

    return parser


def main(argv: list[str] | None = None) -> int:
    for stream in (sys.stdout, sys.stderr):
        try:
            if hasattr(stream, "reconfigure"):
                stream.reconfigure(encoding="utf-8", errors="replace")
        except Exception:
            pass

    parser = build_parser()
    args = parser.parse_args(argv)

    if getattr(args, "run_mcp_server", False):
        return _run_bundled_mcp_server()

    if not getattr(args, "command", None):
        parser.print_help()
        return 0

    try:
        return int(args.func(args))
    except UnsupportedPlatformError as exc:
        print(json.dumps({"ok": False, "error": str(exc), "code": "unsupported_platform"}), file=sys.stderr)
        return 2
    except Exception as exc:
        print(json.dumps({"ok": False, "error": f"{type(exc).__name__}: {exc}"}), file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
