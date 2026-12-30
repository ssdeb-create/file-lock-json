"""Safe copy-never-move file collector mirroring DailyDriveSync.ps1 semantics."""

from __future__ import annotations

import fnmatch
import hashlib
import json
import os
import shutil
import stat
from dataclasses import asdict, dataclass
from datetime import date, datetime, timedelta, timezone
from pathlib import Path
from typing import Any

COMPOUND_EXTS = (".fastq.gz", ".fq.gz", ".tar.gz", ".tar.bz2", ".tar.xz")


@dataclass
class CollectedFile:
    fullPath: str
    name: str
    size: int
    creationTime: str
    lastWriteTime: str
    sourceRoot: str


@dataclass
class StagedFile:
    source: str
    stagedName: str
    stagedPath: str
    size: int
    created: str
    modified: str


@dataclass
class CollectionResult:
    matched: list[CollectedFile]
    skipped_oversized: list[dict[str, Any]]
    resolved_roots: list[str]


@dataclass
class StagingResult:
    staged: list[StagedFile]
    deduped: list[dict[str, Any]]
    errors: list[dict[str, Any]]


def resolve_source_folder(token: str) -> Path:
    """Expand logical tokens (AUTO_DOCUMENTS, AUTO_PICTURES, AUTO_DOWNLOADS) and env vars."""
    cleaned = os.path.expandvars((token or "").strip())
    upper = cleaned.upper()
    home = Path.home()

    if upper == "AUTO_DOCUMENTS":
        if os.name == "nt":
            win_path = _resolve_win_shell_folder("Personal")
            if win_path:
                return win_path
        else:
            xdg = _resolve_xdg_user_dir("DOCUMENTS")
            if xdg:
                return xdg
        return home / "Documents"

    if upper == "AUTO_PICTURES":
        if os.name == "nt":
            win_path = _resolve_win_shell_folder("My Pictures")
            if win_path:
                return win_path
        else:
            xdg = _resolve_xdg_user_dir("PICTURES")
            if xdg:
                return xdg
        return home / "Pictures"

    if upper == "AUTO_DOWNLOADS":
        if os.name == "nt":
            win_path = _resolve_win_shell_folder("{374DE290-123F-4565-9164-39C4925E467B}")
            if win_path:
                return win_path
        else:
            xdg = _resolve_xdg_user_dir("DOWNLOAD")
            if xdg:
                return xdg
        return home / "Downloads"

    return Path(cleaned).expanduser()


def _resolve_win_shell_folder(value_name: str) -> Path | None:
    try:
        import winreg  # type: ignore[import-not-found]

        subkey = r"Software\Microsoft\Windows\CurrentVersion\Explorer\User Shell Folders"
        with winreg.OpenKey(winreg.HKEY_CURRENT_USER, subkey) as key:
            raw, _ = winreg.QueryValueEx(key, value_name)
            if raw:
                return Path(os.path.expandvars(str(raw)))
    except Exception:
        return None
    return None


def _resolve_xdg_user_dir(key_name: str) -> Path | None:
    cfg = Path(os.environ.get("XDG_CONFIG_HOME", Path.home() / ".config")) / "user-dirs.dirs"
    if not cfg.is_file():
        return None
    prefix = f"XDG_{key_name}_DIR="
    try:
        for line in cfg.read_text(encoding="utf-8", errors="ignore").splitlines():
            s = line.strip()
            if s.startswith(prefix):
                val = s[len(prefix):].strip().strip('"').replace("$HOME", str(Path.home()))
                if val:
                    return Path(val)
    except OSError:
        return None
    return None


def split_compound_filename(filename: str) -> tuple[str, str]:
    """Split filename preserving compound suffixes like .pdf.locked and .fastq.gz."""
    low = filename.lower()
    if low.endswith(".locked"):
        without_locked = filename[:-7]
        inner_stem, inner_ext = os.path.splitext(without_locked)
        if inner_ext:
            return inner_stem, inner_ext + ".locked"
        return without_locked, ".locked"
    for suffix in COMPOUND_EXTS:
        if low.endswith(suffix):
            return filename[: -len(suffix)], filename[-len(suffix) :]
    return os.path.splitext(filename)


def is_excluded_filename(filename: str, patterns: list[str]) -> bool:
    """Case-insensitive glob match matching PowerShell -like semantics."""
    low = filename.lower()
    for pat in patterns:
        if pat and fnmatch.fnmatchcase(low, pat.lower()):
            return True
    return False


def _is_hidden_or_system(entry_name: str, st: os.stat_result) -> bool:
    if entry_name.startswith("."):
        return True
    attrs = getattr(st, "st_file_attributes", 0)
    if attrs:
        hidden_flag = getattr(stat, "FILE_ATTRIBUTE_HIDDEN", 0x2)
        system_flag = getattr(stat, "FILE_ATTRIBUTE_SYSTEM", 0x4)
        if attrs & (hidden_flag | system_flag):
            return True
    return False


def _is_reparse_or_link(path: Path, st: os.stat_result | None = None) -> bool:
    if path.is_symlink():
        return True
    if getattr(path, "is_junction", lambda: False)():
        return True
    if st is not None:
        attrs = getattr(st, "st_file_attributes", 0)
        reparse_flag = getattr(stat, "FILE_ATTRIBUTE_REPARSE_POINT", 0x400)
        if attrs and (attrs & reparse_flag):
            return True
    return False


def _file_created_dt(st: os.stat_result) -> datetime:
    # On Windows st_ctime is creation time; on Linux st_birthtime is preferred when available.
    birth = getattr(st, "st_birthtime", None)
    if birth is not None:
        return datetime.fromtimestamp(birth)
    if os.name == "nt":
        return datetime.fromtimestamp(st.st_ctime)
    return datetime.fromtimestamp(st.st_mtime)


def _sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as fh:
        while True:
            chunk = fh.read(1024 * 1024)
            if not chunk:
                break
            h.update(chunk)
    return h.hexdigest().upper()


def get_unique_staging_path(staging_dir: Path, filename: str) -> Path:
    cand = staging_dir / filename
    if not cand.exists():
        return cand
    stem, ext = split_compound_filename(filename)
    for idx in range(2, 10000):
        nxt = staging_dir / f"{stem}_{idx}{ext}"
        if not nxt.exists():
            return nxt
    raise RuntimeError(f"Could not allocate unique staging filename for '{filename}'.")


def _normalize_case(p: str) -> str:
    norm = os.path.normpath(os.path.abspath(p))
    return norm.lower() if os.name == "nt" else norm


def collect_daily_files(
    source_roots: list[str],
    target_date: date,
    *,
    date_match_mode: str = "Both",
    exclude_dirs: list[str] | None = None,
    exclude_file_patterns: list[str] | None = None,
    max_file_size_mb: int = 500,
    never_descend_paths: list[str] | None = None,
) -> CollectionResult:
    """Recursively scan source_roots for files matching target_date without modifying sources."""
    day_start = datetime(target_date.year, target_date.month, target_date.day)
    day_end = day_start + timedelta(days=1)
    max_bytes = max(0, int(max_file_size_mb)) * 1024 * 1024

    excluded_dir_lookup = {d.lower() for d in (exclude_dirs or []) if d}
    patterns = list(exclude_file_patterns or [])
    never_norms = [_normalize_case(p).rstrip("\\/") for p in (never_descend_paths or []) if p]

    resolved_roots: list[str] = []
    seen_roots: set[str] = set()
    for token in source_roots:
        p = resolve_source_folder(token)
        key = _normalize_case(str(p))
        if key not in seen_roots:
            seen_roots.add(key)
            resolved_roots.append(str(p))

    seen_files: set[str] = set()
    matched: list[CollectedFile] = []
    skipped: list[dict[str, Any]] = []

    for root_str in resolved_roots:
        root_path = Path(root_str)
        if not root_path.is_dir():
            continue

        stack: list[Path] = [root_path.resolve()]
        while stack:
            current = stack.pop()
            cur_norm = _normalize_case(str(current)).rstrip("\\/")
            if any(cur_norm == np or cur_norm.startswith(np + os.sep) for np in never_norms):
                continue

            try:
                entries = list(os.scandir(current))
            except OSError:
                continue

            for entry in entries:
                entry_path = Path(entry.path)
                try:
                    st = entry.stat(follow_symlinks=False)
                except OSError:
                    continue

                if entry.is_dir(follow_symlinks=False):
                    if entry.name.lower() in excluded_dir_lookup:
                        continue
                    if entry.name.startswith("."):
                        continue
                    if _is_reparse_or_link(entry_path, st):
                        continue
                    attrs = getattr(st, "st_file_attributes", 0)
                    if attrs and (attrs & getattr(stat, "FILE_ATTRIBUTE_SYSTEM", 0x4)):
                        continue
                    stack.append(entry_path)
                    continue

                if not entry.is_file(follow_symlinks=False):
                    continue
                if _is_reparse_or_link(entry_path, st):
                    continue

                norm_file = _normalize_case(str(entry_path))
                if norm_file in seen_files:
                    continue
                seen_files.add(norm_file)

                if _is_hidden_or_system(entry.name, st):
                    continue
                if is_excluded_filename(entry.name, patterns):
                    continue

                created_dt = _file_created_dt(st)
                modified_dt = datetime.fromtimestamp(st.st_mtime)
                is_created = day_start <= created_dt < day_end
                is_modified = day_start <= modified_dt < day_end

                if date_match_mode == "Created":
                    date_ok = is_created
                elif date_match_mode == "Modified":
                    date_ok = is_modified
                else:
                    date_ok = is_created or is_modified
                if not date_ok:
                    continue

                if max_bytes > 0 and st.st_size > max_bytes:
                    skipped.append(
                        {
                            "path": str(entry_path),
                            "size": st.st_size,
                            "reason": f"exceeds maxFileSizeMB ({round(st.st_size / (1024 * 1024), 2)} MB)",
                        }
                    )
                    continue

                matched.append(
                    CollectedFile(
                        fullPath=str(entry_path),
                        name=entry.name,
                        size=int(st.st_size),
                        creationTime=created_dt.isoformat(),
                        lastWriteTime=modified_dt.isoformat(),
                        sourceRoot=root_str,
                    )
                )

    matched.sort(key=lambda item: item.fullPath.lower())
    return CollectionResult(matched=matched, skipped_oversized=skipped, resolved_roots=resolved_roots)


def copy_files_to_staging(files: list[CollectedFile], staging_dir: Path) -> StagingResult:
    """Copy matched files into staging_dir (never moving/modifying sources) with size+SHA256 dedup."""
    if staging_dir.exists():
        shutil.rmtree(staging_dir)
    staging_dir.mkdir(parents=True, exist_ok=True)

    size_to_hashes: dict[int, dict[str, str]] = {}
    staged: list[StagedFile] = []
    deduped: list[dict[str, Any]] = []
    errors: list[dict[str, Any]] = []

    for item in files:
        src = Path(item.fullPath)
        src_hash: str | None = None

        if item.size in size_to_hashes:
            try:
                src_hash = _sha256_file(src)
                bucket = size_to_hashes[item.size]
                if "__pending__" in bucket:
                    pending_path = bucket.pop("__pending__")
                    bucket[_sha256_file(Path(pending_path))] = pending_path
                if src_hash in bucket:
                    deduped.append(
                        {
                            "path": item.fullPath,
                            "duplicateOf": bucket[src_hash],
                            "sha256": src_hash,
                        }
                    )
                    continue
            except OSError:
                # If hashing fails, proceed and let copy handle/report any lock error.
                src_hash = None

        dest = get_unique_staging_path(staging_dir, item.name)
        try:
            shutil.copy2(src, dest)
        except OSError as exc:
            errors.append({"path": item.fullPath, "error": str(exc)})
            continue

        bucket = size_to_hashes.setdefault(item.size, {})
        if not bucket:
            bucket["__pending__"] = str(dest)
        elif src_hash:
            bucket[src_hash] = str(dest)
        else:
            bucket[f"__unhashed_{len(bucket)}__"] = str(dest)

        staged.append(
            StagedFile(
                source=item.fullPath,
                stagedName=dest.name,
                stagedPath=str(dest),
                size=item.size,
                created=item.creationTime,
                modified=item.lastWriteTime,
            )
        )

    return StagingResult(staged=staged, deduped=deduped, errors=errors)


def get_target_dates(
    *,
    explicit_date: str = "",
    auto_catch_up: bool = False,
    last_completed_date: str = "",
    max_catch_up_days: int = 3,
    now: datetime | None = None,
) -> list[date]:
    """Compute target backup dates, matching DailyDriveSync.ps1 catch-up logic."""
    if explicit_date:
        return [datetime.strptime(explicit_date.strip(), "%Y-%m-%d").date()]
    current = now or datetime.now()
    if not auto_catch_up:
        return [current.date()]

    end_date = current.date() - timedelta(days=1) if current.hour < 12 else current.date()
    start_date = end_date

    if last_completed_date:
        try:
            last_done = datetime.strptime(last_completed_date.strip(), "%Y-%m-%d").date()
            cand_start = last_done + timedelta(days=1)
            earliest = end_date - timedelta(days=max(1, max_catch_up_days) - 1)
            if cand_start < earliest:
                cand_start = earliest
            if cand_start <= end_date:
                start_date = cand_start
        except ValueError:
            pass

    out: list[date] = []
    cursor = start_date
    while cursor <= end_date:
        out.append(cursor)
        cursor += timedelta(days=1)
    return out


def organize_direct_date_layout(staging_dir: Path, date_str: str) -> list[str]:
    """When useMcp=False, place all staged files directly under <staging>/<YYYY-MM-DD>/."""
    date_dir = staging_dir / date_str
    date_dir.mkdir(parents=True, exist_ok=True)
    moved_any = False
    for child in list(staging_dir.iterdir()):
        if child.resolve() == date_dir.resolve():
            continue
        dest = get_unique_staging_path(date_dir, child.name)
        shutil.move(str(child), str(dest))
        moved_any = True
    if not moved_any and not any(date_dir.iterdir()):
        return []
    return [date_str]


def write_manifest(
    staging_dir: Path,
    *,
    manifest_folder: str,
    date_str: str,
    target_account: str,
    folder_layout: str,
    use_mcp: bool,
    remote_root: str,
    remote_folders: list[str],
    date_match_mode: str,
    dry_run: bool,
    collection: CollectionResult,
    staging: StagingResult,
    sort_items: list[dict[str, Any]],
    sort_engine: str,
) -> Path:
    """Write _manifests/_manifest_<YYYY-MM-DD>.json inside staging_dir."""
    manifest_dir = staging_dir / manifest_folder
    manifest_dir.mkdir(parents=True, exist_ok=True)
    manifest_path = manifest_dir / f"_manifest_{date_str}.json"
    remote_manifest = f"{remote_root}/{manifest_folder}/_manifest_{date_str}.json"
    remote_target = f"{remote_root}/<domain>/{date_str}" if use_mcp else f"{remote_root}/{date_str}"
    payload = {
        "date": date_str,
        "targetAccount": target_account,
        "folderLayout": folder_layout,
        "useMcp": use_mcp,
        "sortEngine": sort_engine,
        "remoteBase": remote_root,
        "remoteTarget": remote_target,
        "remoteManifest": remote_manifest,
        "remoteFolders": remote_folders,
        "dateMatchMode": date_match_mode,
        "dryRun": dry_run,
        "generatedAt": datetime.now(timezone.utc).isoformat(),
        "sourceRoots": collection.resolved_roots,
        "counts": {
            "matched": len(collection.matched),
            "staged": len(staging.staged),
            "deduped": len(staging.deduped),
            "oversized": len(collection.skipped_oversized),
            "copyError": len(staging.errors),
        },
        "sorted": sort_items,
        "stagedFiles": [asdict(f) for f in staging.staged],
        "dedupedFiles": staging.deduped,
        "oversized": collection.skipped_oversized,
        "copyErrors": staging.errors,
    }
    manifest_path.write_text(json.dumps(payload, indent=2, ensure_ascii=False), encoding="utf-8")
    return manifest_path
