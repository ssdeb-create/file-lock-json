"""Native periodic scheduling for Windows 11 (Task Scheduler) and Linux (systemd --user / cron)."""

from __future__ import annotations

import os
import re
import shlex
import shutil
import subprocess
import sys
from pathlib import Path
from typing import Any

from .platform_guard import PlatformInfo, require_supported_platform

_TIME_RE = re.compile(r"^([01]\d|2[0-3]):([0-5]\d)$")
_DAY_NAMES_WIN = ("Sunday", "Monday", "Tuesday", "Wednesday", "Thursday", "Friday", "Saturday")
_DAY_NAMES_SYSTEMD = ("Sun", "Mon", "Tue", "Wed", "Thu", "Fri", "Sat")
_SAFE_NAME_RE = re.compile(r"[^A-Za-z0-9._-]+")


def validate_schedule_time(schedule_time: str) -> tuple[int, int]:
    m = _TIME_RE.match((schedule_time or "").strip())
    if not m:
        raise ValueError(f"Invalid scheduleTime '{schedule_time}'. Expected 24-hour HH:MM (e.g. '23:45').")
    return int(m.group(1)), int(m.group(2))


def sanitize_task_name(task_name: str) -> str:
    cleaned = _SAFE_NAME_RE.sub("-", (task_name or "FileLock-AutoBackup").strip()).strip("-.")
    return cleaned or "FileLock-AutoBackup"


def normalize_days_of_week(days: list[int] | None) -> list[int]:
    if not days:
        return [0, 1, 2, 3, 4, 5, 6]
    cleaned = sorted({int(d) for d in days if 0 <= int(d) <= 6})
    return cleaned or [0, 1, 2, 3, 4, 5, 6]


def default_agent_command() -> list[str]:
    if getattr(sys, "frozen", False):
        return [sys.executable, "run", "--auto-catch-up"]
    return [sys.executable, "-m", "filelock_backup", "run", "--auto-catch-up"]


def _ps_single_quote(value: str) -> str:
    """Safely quote a string literal for Windows PowerShell (single quotes, doubled internal apostrophes)."""
    return "'" + value.replace("'", "''") + "'"


def build_windows_task_script(
    *,
    task_name: str,
    agent_command: list[str],
    working_dir: str,
    schedule_mode: str = "daily",
    schedule_time: str = "23:45",
    interval_hours: int = 24,
    days_of_week: list[int] | None = None,
) -> str:
    """Generate a safe PowerShell script using parameterized cmdlets (no cmd.exe shell interpolation)."""
    safe_name = sanitize_task_name(task_name)
    exe = agent_command[0]
    arg_str = subprocess.list2cmdline(agent_command[1:])
    hour, minute = validate_schedule_time(schedule_time)
    hhmm = f"{hour:02d}:{minute:02d}"
    days = normalize_days_of_week(days_of_week)

    if schedule_mode == "interval":
        hours = max(1, min(168, int(interval_hours)))
        trigger_block = (
            f"$trigger = New-ScheduledTaskTrigger -Once -At { _ps_single_quote(hhmm) } "
            f"-RepetitionInterval (New-TimeSpan -Hours {hours}) "
            f"-RepetitionDuration (New-TimeSpan -Days 3650)"
        )
    elif len(days) == 7:
        trigger_block = f"$trigger = New-ScheduledTaskTrigger -Daily -At { _ps_single_quote(hhmm) }"
    else:
        ps_days = ",".join(_DAY_NAMES_WIN[d] for d in days)
        trigger_block = f"$trigger = New-ScheduledTaskTrigger -Weekly -DaysOfWeek {ps_days} -At { _ps_single_quote(hhmm) }"

    return "\n".join(
        [
            "$ErrorActionPreference = 'Stop'",
            f"$action = New-ScheduledTaskAction -Execute {_ps_single_quote(exe)} -Argument {_ps_single_quote(arg_str)} -WorkingDirectory {_ps_single_quote(working_dir)}",
            trigger_block,
            "$settings = New-ScheduledTaskSettingsSet -StartWhenAvailable -WakeToRun -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries -ExecutionTimeLimit (New-TimeSpan -Hours 2) -MultipleInstances IgnoreNew",
            "$principal = New-ScheduledTaskPrincipal -UserId \"$env:USERDOMAIN\\$env:USERNAME\" -LogonType Interactive -RunLevel Limited",
            f"Register-ScheduledTask -TaskName {_ps_single_quote(safe_name)} -Action $action -Trigger $trigger -Settings $settings -Principal $principal -Description 'File Lock Auto Backup (Windows 11)' -Force | Out-Null",
        ]
    )


def build_windows_uninstall_script(task_name: str) -> str:
    safe_name = sanitize_task_name(task_name)
    return (
        "$ErrorActionPreference = 'Stop'; "
        f"Unregister-ScheduledTask -TaskName {_ps_single_quote(safe_name)} -Confirm:$false -ErrorAction Stop"
    )


def build_systemd_units(
    *,
    unit_name: str = "filelock-backup",
    agent_command: list[str],
    working_dir: str,
    schedule_mode: str = "daily",
    schedule_time: str = "23:45",
    interval_hours: int = 24,
    days_of_week: list[int] | None = None,
) -> tuple[str, str]:
    """Generate systemd --user .service and .timer contents for Linux."""
    safe_unit = sanitize_task_name(unit_name).lower()
    hour, minute = validate_schedule_time(schedule_time)
    days = normalize_days_of_week(days_of_week)
    exec_start = " ".join(shlex.quote(part) for part in agent_command)
    # systemd requires literal % escaping if any appear.
    safe_workdir = working_dir.replace("%", "%%")

    service_unit = "\n".join(
        [
            "[Unit]",
            "Description=File Lock Auto Backup Agent",
            "After=network-online.target",
            "Wants=network-online.target",
            "",
            "[Service]",
            "Type=oneshot",
            f"WorkingDirectory={safe_workdir}",
            f"ExecStart={exec_start}",
            "Nice=10",
            "",
        ]
    )

    if schedule_mode == "interval":
        hours = max(1, min(168, int(interval_hours)))
        timer_rules = [
            "OnBootSec=10min",
            f"OnUnitActiveSec={hours}h",
            "Persistent=true",
        ]
    else:
        if len(days) == 7:
            on_cal = f"*-*-* {hour:02d}:{minute:02d}:00"
        else:
            dow = ",".join(_DAY_NAMES_SYSTEMD[d] for d in days)
            on_cal = f"{dow} *-*-* {hour:02d}:{minute:02d}:00"
        timer_rules = [
            f"OnCalendar={on_cal}",
            "Persistent=true",
            "RandomizedDelaySec=2min",
        ]

    timer_unit = "\n".join(
        [
            "[Unit]",
            "Description=Periodic schedule for File Lock Auto Backup",
            "",
            "[Timer]",
            *timer_rules,
            f"Unit={safe_unit}.service",
            "",
            "[Install]",
            "WantedBy=timers.target",
            "",
        ]
    )
    return service_unit, timer_unit


def build_cron_line(
    *,
    agent_command: list[str],
    schedule_mode: str = "daily",
    schedule_time: str = "23:45",
    interval_hours: int = 24,
    days_of_week: list[int] | None = None,
    marker: str = "# filelock-backup",
) -> str:
    """Generate a single crontab entry for Linux systems without systemd --user."""
    hour, minute = validate_schedule_time(schedule_time)
    days = normalize_days_of_week(days_of_week)
    cmd = " ".join(shlex.quote(part) for part in agent_command)
    if schedule_mode == "interval":
        hours = max(1, min(168, int(interval_hours)))
        if hours < 24:
            expr = f"{minute} */{hours} * * *"
        else:
            step_days = max(1, hours // 24)
            expr = f"{minute} {hour} */{step_days} * *"
    else:
        dow = "*" if len(days) == 7 else ",".join(str(d) for d in days)
        expr = f"{minute} {hour} * * {dow}"
    return f"{expr} {cmd} {marker}"


def _systemd_user_available() -> bool:
    if not shutil.which("systemctl"):
        return False
    try:
        proc = subprocess.run(
            ["systemctl", "--user", "show-environment"],
            capture_output=True,
            text=True,
            timeout=5,
            check=False,
        )
        return proc.returncode == 0
    except (OSError, subprocess.SubprocessError):
        return False


def _systemd_user_dir() -> Path:
    xdg = os.environ.get("XDG_CONFIG_HOME", "").strip()
    base = Path(xdg).expanduser() if xdg else (Path.home() / ".config")
    return base / "systemd" / "user"


def install_schedule(
    *,
    task_name: str = "FileLock-AutoBackup",
    schedule_mode: str = "daily",
    schedule_time: str = "23:45",
    interval_hours: int = 24,
    days_of_week: list[int] | None = None,
    agent_command: list[str] | None = None,
    working_dir: str | None = None,
    platform_info: PlatformInfo | None = None,
) -> dict[str, Any]:
    """Install (or remove if schedule_mode=='manual') native periodic schedule."""
    info = platform_info or require_supported_platform()
    if schedule_mode == "manual":
        return uninstall_schedule(task_name=task_name, platform_info=info)

    cmd = agent_command or default_agent_command()
    workdir = working_dir or str(Path.home())

    if info.os_name == "windows":
        script = build_windows_task_script(
            task_name=task_name,
            agent_command=cmd,
            working_dir=workdir,
            schedule_mode=schedule_mode,
            schedule_time=schedule_time,
            interval_hours=interval_hours,
            days_of_week=days_of_week,
        )
        ps_exe = shutil.which("powershell.exe") or shutil.which("powershell") or "powershell.exe"
        proc = subprocess.run(
            [ps_exe, "-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass", "-Command", script],
            capture_output=True,
            text=True,
            timeout=30,
            check=False,
        )
        if proc.returncode != 0:
            raise RuntimeError(f"Failed to register Windows Task Scheduler job: {proc.stderr.strip() or proc.stdout.strip()}")
        return {"installed": True, "backend": "windows-task-scheduler", "taskName": sanitize_task_name(task_name)}

    # Linux: prefer systemd --user timer; fall back to crontab.
    unit_base = sanitize_task_name(task_name).lower()
    if _systemd_user_available():
        service_txt, timer_txt = build_systemd_units(
            unit_name=unit_base,
            agent_command=cmd,
            working_dir=workdir,
            schedule_mode=schedule_mode,
            schedule_time=schedule_time,
            interval_hours=interval_hours,
            days_of_week=days_of_week,
        )
        unit_dir = _systemd_user_dir()
        unit_dir.mkdir(parents=True, exist_ok=True)
        (unit_dir / f"{unit_base}.service").write_text(service_txt, encoding="utf-8")
        (unit_dir / f"{unit_base}.timer").write_text(timer_txt, encoding="utf-8")
        subprocess.run(["systemctl", "--user", "daemon-reload"], check=True, timeout=15)
        subprocess.run(["systemctl", "--user", "enable", "--now", f"{unit_base}.timer"], check=True, timeout=15)
        return {"installed": True, "backend": "systemd-user", "unit": f"{unit_base}.timer"}

    if not shutil.which("crontab"):
        raise RuntimeError("Neither systemd --user nor crontab is available on this Linux host.")

    marker = f"# {unit_base}"
    line = build_cron_line(
        agent_command=cmd,
        schedule_mode=schedule_mode,
        schedule_time=schedule_time,
        interval_hours=interval_hours,
        days_of_week=days_of_week,
        marker=marker,
    )
    existing = subprocess.run(["crontab", "-l"], capture_output=True, text=True, timeout=10, check=False)
    lines = [ln for ln in (existing.stdout.splitlines() if existing.returncode == 0 else []) if marker not in ln]
    lines.append(line)
    subprocess.run(["crontab", "-"], input="\n".join(lines) + "\n", text=True, check=True, timeout=10)
    return {"installed": True, "backend": "cron", "entry": line}


def uninstall_schedule(
    *,
    task_name: str = "FileLock-AutoBackup",
    platform_info: PlatformInfo | None = None,
) -> dict[str, Any]:
    info = platform_info or require_supported_platform()
    if info.os_name == "windows":
        script = build_windows_uninstall_script(task_name)
        ps_exe = shutil.which("powershell.exe") or shutil.which("powershell") or "powershell.exe"
        subprocess.run(
            [ps_exe, "-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass", "-Command", script],
            capture_output=True,
            text=True,
            timeout=30,
            check=False,
        )
        return {"installed": False, "backend": "windows-task-scheduler", "taskName": sanitize_task_name(task_name)}

    unit_base = sanitize_task_name(task_name).lower()
    if _systemd_user_available():
        subprocess.run(
            ["systemctl", "--user", "disable", "--now", f"{unit_base}.timer"],
            capture_output=True,
            text=True,
            timeout=15,
            check=False,
        )
        unit_dir = _systemd_user_dir()
        for suffix in (".timer", ".service"):
            (unit_dir / f"{unit_base}{suffix}").unlink(missing_ok=True)
        subprocess.run(["systemctl", "--user", "daemon-reload"], capture_output=True, timeout=15, check=False)

    if shutil.which("crontab"):
        marker = f"# {unit_base}"
        existing = subprocess.run(["crontab", "-l"], capture_output=True, text=True, timeout=10, check=False)
        if existing.returncode == 0:
            kept = [ln for ln in existing.stdout.splitlines() if marker not in ln]
            subprocess.run(["crontab", "-"], input="\n".join(kept) + ("\n" if kept else ""), text=True, check=False, timeout=10)
    return {"installed": False, "backend": "linux-schedule", "unit": f"{unit_base}.timer"}
