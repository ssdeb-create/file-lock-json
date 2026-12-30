"""Strict OS gating: File Lock Desktop Auto Backup supports Windows 11 and Linux only."""

from __future__ import annotations

import os
import platform
import re
import sys
from dataclasses import dataclass
from typing import Mapping

WIN11_MIN_BUILD = 22000
TEST_OVERRIDE_OS_ENV = "FILELOCK_BACKUP_TEST_OS"
TEST_OVERRIDE_BUILD_ENV = "FILELOCK_BACKUP_TEST_WIN_BUILD"


class UnsupportedPlatformError(RuntimeError):
    """Raised when running on an unsupported operating system (e.g. Windows 10, macOS, FreeBSD)."""


@dataclass(frozen=True)
class PlatformInfo:
    os_name: str           # "windows" | "linux" | other lowercase
    device_type: str       # "pc-win11" | "pc-linux"
    download_target: str   # "windows-11" | "linux"
    windows_build: int | None
    arch: str
    description: str


def parse_windows_build(version_str: str) -> int | None:
    """Extract the Windows NT build number from strings like '10.0.22631' or '10.0.19045.4529'."""
    if not version_str:
        return None
    m = re.search(r"^\s*\d+\.\d+\.(\d+)", version_str)
    if m:
        return int(m.group(1))
    # Fallback for raw numeric build strings (e.g. from test overrides or registry CurrentBuildNumber).
    m2 = re.search(r"(\d{4,6})", version_str)
    return int(m2.group(1)) if m2 else None


def detect_windows_build(env: Mapping[str, str] | None = None) -> int | None:
    """Detect the Windows NT build number using env override, sys.getwindowsversion, or platform.version."""
    environ = env if env is not None else os.environ
    override = (environ.get(TEST_OVERRIDE_BUILD_ENV) or "").strip()
    if override:
        return parse_windows_build(override)

    get_win_ver = getattr(sys, "getwindowsversion", None)
    if callable(get_win_ver):
        try:
            ver = get_win_ver()
            if getattr(ver, "build", None):
                return int(ver.build)
        except Exception:
            pass

    return parse_windows_build(platform.version())


def check_platform_supported(
    *,
    system: str | None = None,
    windows_build: int | None = None,
    arch: str | None = None,
    env: Mapping[str, str] | None = None,
) -> PlatformInfo:
    """Validate that the host is Windows 11 (NT build >= 22000) or Linux.

    Explicitly refuses Windows 10/older, macOS/Darwin, FreeBSD, and all other OSes.
    In unit tests, callers may pass explicit arguments or set FILELOCK_BACKUP_TEST_OS
    and FILELOCK_BACKUP_TEST_WIN_BUILD.
    """
    environ = env if env is not None else os.environ

    if system is not None:
        raw_sys = system.strip().lower()
    else:
        override_os = (environ.get(TEST_OVERRIDE_OS_ENV) or "").strip().lower()
        raw_sys = override_os if override_os else platform.system().strip().lower()

    machine = (arch if arch is not None else platform.machine()).strip().lower() or "unknown"

    if raw_sys in ("windows", "win32", "nt", "win11", "windows-11", "windows11"):
        build = windows_build if windows_build is not None else detect_windows_build(environ)
        if raw_sys in ("win11", "windows-11", "windows11") and build is None:
            build = WIN11_MIN_BUILD
        if build is None:
            raise UnsupportedPlatformError(
                "Could not determine Windows build number. "
                f"File Lock Auto Backup requires Windows 11 (build >= {WIN11_MIN_BUILD}) or Linux."
            )
        if build < WIN11_MIN_BUILD:
            raise UnsupportedPlatformError(
                f"Unsupported Windows version (NT build {build}). "
                f"File Lock Desktop Auto Backup requires Windows 11 (build >= {WIN11_MIN_BUILD}) "
                "or Linux. Windows 10 and older releases are not supported."
            )
        return PlatformInfo(
            os_name="windows",
            device_type="pc-win11",
            download_target="windows-11",
            windows_build=build,
            arch=machine,
            description=f"Windows 11 (build {build}, {machine})",
        )

    if raw_sys == "linux":
        return PlatformInfo(
            os_name="linux",
            device_type="pc-linux",
            download_target="linux",
            windows_build=None,
            arch=machine,
            description=f"Linux ({machine})",
        )

    if raw_sys in ("darwin", "macos", "osx", "mac"):
        raise UnsupportedPlatformError(
            "macOS / Darwin is not supported. File Lock Desktop Auto Backup supports Windows 11 and Linux only."
        )

    raise UnsupportedPlatformError(
        f"Unsupported operating system '{raw_sys or 'unknown'}'. "
        "File Lock Desktop Auto Backup supports Windows 11 (build >= 22000) and Linux only."
    )


def require_supported_platform() -> PlatformInfo:
    """Runtime guard returning PlatformInfo or raising UnsupportedPlatformError."""
    return check_platform_supported()
