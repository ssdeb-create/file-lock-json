#!/usr/bin/env python3
"""Optional local scanner bridge for File Studio (Scan to PDF).

Pure Python 3 standard-library HTTP server bound strictly to 127.0.0.1:8766.
Lets File Studio (both https://file-lock-json.vercel.app and http://127.0.0.1:8765)
recognize and import pages directly from USB, Bluetooth-paired, or network scanners
exposed by the user's operating system:
  - Windows: WIA (Windows Image Acquisition) — built into Windows
  - Linux / macOS: SANE (scanimage), when installed
  - Network / IPP-USB: eSCL / AirScan (HTTP/HTTPS scanner URL)

Security:
  - Binds strictly to loopback (127.0.0.1 / localhost).
  - Enforces Host header check, strict Origin allowlist, Private Network Access
    preflight only for allowed origins, and X-Requested-With: LocalFileStudio.
  - Zero shell interpolation; temporary scan files are immediately cleaned up.
"""

from __future__ import annotations

import argparse
import base64
import http.server
import ipaddress
import json
import os
import re
import shutil
import socketserver
import ssl
import subprocess
import sys
import tempfile
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
import xml.etree.ElementTree as ET
from pathlib import Path
from typing import Any

BRIDGE_VERSION = "1.0.0"
DEFAULT_PORT = 8766
MAX_JSON_BODY_BYTES = 64 * 1024
MAX_PAGE_BYTES = 25 * 1024 * 1024
MAX_BATCH_BYTES = 50 * 1024 * 1024
MAX_SCAN_PAGES = 25

DEFAULT_ALLOWED_ORIGINS = {
    "https://file-lock-json.vercel.app",
    "http://127.0.0.1:8765",
    "http://localhost:8765",
    "http://[::1]:8765",
    "http://127.0.0.1:8766",
    "http://localhost:8766",
}
DEFAULT_ORIGIN_PATTERNS = [
    re.compile(r"^https://file-lock-json(?:-[a-z0-9-]+)?\.vercel\.app$", re.IGNORECASE),
]

_ESCL_LOCK = threading.Lock()
_REGISTERED_ESCL: dict[str, dict[str, Any]] = {}


def _strip_ns(tag: str) -> str:
    if "}" in tag:
        return tag.split("}", 1)[1]
    return tag


def _find_first_text(root: ET.Element, target: str) -> str:
    for elem in root.iter():
        if _strip_ns(elem.tag) == target and elem.text and elem.text.strip():
            return elem.text.strip()
    return ""


def _find_all_elements(root: ET.Element, target: str) -> list[ET.Element]:
    return [elem for elem in root.iter() if _strip_ns(elem.tag) == target]


def _secure_unlink(path: Path) -> None:
    try:
        if path.exists() and path.is_file():
            size = path.stat().st_size
            with open(path, "r+b") as f:
                if size > 0:
                    f.write(b"\x00" * min(size, 1024 * 1024))
                    f.flush()
            path.unlink()
    except OSError:
        try:
            path.unlink(missing_ok=True)
        except OSError:
            pass


def normalize_escl_base_url(raw_url: str) -> str:
    """Validates and normalizes a user-supplied eSCL/AirScan scanner base URL."""
    cleaned = (raw_url or "").strip()
    if not cleaned:
        raise ValueError("Enter the scanner's IP or URL (for example http://192.168.1.50).")
    if "://" not in cleaned:
        cleaned = f"http://{cleaned}"
    parsed = urllib.parse.urlparse(cleaned)
    if parsed.scheme.lower() not in ("http", "https"):
        raise ValueError("Scanner URL must start with http:// or https://.")
    if not parsed.hostname:
        raise ValueError("Scanner URL is missing a hostname or IP address.")
    if parsed.username or parsed.password:
        raise ValueError("Credentials inside scanner URLs are not supported.")
    path = parsed.path or ""
    # Strip trailing /eSCL or /eSCL/ScannerCapabilities if pasted directly
    path = re.sub(r"/eSCL(?:/ScannerCapabilities|/ScanJobs)?/?$", "", path, flags=re.IGNORECASE)
    path = path.rstrip("/")
    netloc = parsed.netloc
    return urllib.parse.urlunparse((parsed.scheme.lower(), netloc, path, "", "", ""))


def _make_ssl_context(allow_insecure_tls: bool) -> ssl.SSLContext | None:
    if not allow_insecure_tls:
        return None
    ctx = ssl.create_default_context()
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE
    return ctx


class _NoRedirectHandler(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        parsed = urllib.parse.urlparse(newurl)
        if parsed.scheme.lower() not in ("http", "https"):
            raise urllib.error.URLError("Blocked redirect to unsupported scheme.")
        return super().redirect_request(req, fp, code, msg, headers, newurl)


def _open_escl_request(
    url: str,
    method: str = "GET",
    body: bytes | None = None,
    headers: dict[str, str] | None = None,
    timeout: float = 15.0,
    allow_insecure_tls: bool = False,
):
    handlers: list[Any] = [_NoRedirectHandler()]
    ssl_ctx = _make_ssl_context(allow_insecure_tls)
    if ssl_ctx is not None:
        handlers.append(urllib.request.HTTPSHandler(context=ssl_ctx))
    opener = urllib.request.build_opener(*handlers)
    req = urllib.request.Request(url, data=body, headers=headers or {}, method=method)
    return opener.open(req, timeout=timeout)


def _read_bounded(resp: Any, max_bytes: int) -> bytes:
    chunks: list[bytes] = []
    total = 0
    while True:
        chunk = resp.read(65536)
        if not chunk:
            break
        total += len(chunk)
        if total > max_bytes:
            raise ValueError("Scanner response exceeded the safety size limit.")
        chunks.append(chunk)
    return b"".join(chunks)


def has_wia() -> bool:
    return sys.platform == "win32" and shutil.which("powershell.exe") is not None


def has_sane() -> bool:
    return shutil.which("scanimage") is not None


def _run_powershell(script: str, env_extra: dict[str, str] | None = None, timeout: int = 25) -> subprocess.CompletedProcess[str]:
    env = os.environ.copy()
    if env_extra:
        env.update(env_extra)
    return subprocess.run(
        [
            "powershell.exe",
            "-NoProfile",
            "-NonInteractive",
            "-ExecutionPolicy",
            "Bypass",
            "-Command",
            script,
        ],
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        timeout=timeout,
        env=env,
        shell=False,
    )


def list_wia_devices() -> list[dict[str, Any]]:
    if not has_wia():
        return []
    ps = r"""
[Console]::OutputEncoding = [System.Text.Encoding]::UTF8
$ErrorActionPreference = 'Stop'
$dm = New-Object -ComObject WIA.DeviceManager
$out = @()
foreach ($info in $dm.DeviceInfos) {
  if ([int]$info.Type -ne 1) { continue }
  $name = ''
  $mfr = ''
  $desc = ''
  $port = ''
  try { $name = [string]$info.Properties.Item('Name').Value } catch {}
  try { $mfr = [string]$info.Properties.Item('Manufacturer').Value } catch {}
  try { $desc = [string]$info.Properties.Item('Description').Value } catch {}
  try { $port = [string]$info.Properties.Item('Port').Value } catch {}
  $sources = @('flatbed')
  try {
    $dev = $info.Connect()
    $caps = [int]$dev.Properties.Item('Document Handling Capabilities').Value
    $s = @()
    if (($caps -band 2) -ne 0) { $s += 'flatbed' }
    if (($caps -band 1) -ne 0) { $s += 'adf' }
    if ($s.Count -gt 0) { $sources = $s }
  } catch {}
  $out += [pscustomobject]@{
    id = [string]$info.DeviceID
    name = if ($name) { $name } else { 'Windows Scanner' }
    manufacturer = $mfr
    description = $desc
    port = $port
    backend = 'wia'
    type = 'scanner'
    sources = $sources
    color_modes = @('color', 'grayscale', 'bw')
    resolutions = @(150, 200, 300, 600)
  }
}
if ($out.Count -eq 0) { '[]' } else { @($out) | ConvertTo-Json -Depth 4 -Compress }
"""
    proc = _run_powershell(ps, timeout=25)
    if proc.returncode != 0:
        raise RuntimeError(proc.stderr.strip() or "Failed to query Windows Image Acquisition (WIA) scanners.")
    raw = (proc.stdout or "").strip()
    if not raw:
        return []
    parsed = json.loads(raw)
    if isinstance(parsed, dict):
        return [parsed]
    return parsed if isinstance(parsed, list) else []


def scan_wia_pages(
    device_id: str,
    dpi: int = 200,
    color_mode: str = "color",
    source: str = "flatbed",
    max_pages: int = 1,
) -> list[dict[str, Any]]:
    if not has_wia():
        raise RuntimeError("Windows WIA scanning is only available on Windows.")
    if not device_id or len(device_id) > 512:
        raise ValueError("Invalid scanner device ID.")

    dpi = max(75, min(600, int(dpi)))
    color_intent = {"color": 1, "grayscale": 2, "bw": 4}.get(color_mode, 1)
    want_adf = source == "adf"
    page_limit = max(1, min(MAX_SCAN_PAGES, int(max_pages if want_adf else 1)))

    with tempfile.TemporaryDirectory(prefix="lfc_wia_") as tmp:
        ps = r"""
[Console]::OutputEncoding = [System.Text.Encoding]::UTF8
$ErrorActionPreference = 'Stop'
$targetId = $env:LFC_WIA_DEVICE_ID
$dpi = [int]$env:LFC_WIA_DPI
$intent = [int]$env:LFC_WIA_INTENT
$wantAdf = ($env:LFC_WIA_ADF -eq '1')
$maxPages = [int]$env:LFC_WIA_MAX_PAGES
$outDir = $env:LFC_WIA_OUT_DIR

$dm = New-Object -ComObject WIA.DeviceManager
$devInfo = $null
foreach ($info in $dm.DeviceInfos) {
  if ([int]$info.Type -eq 1 -and [string]$info.DeviceID -eq $targetId) {
    $devInfo = $info
    break
  }
}
if ($null -eq $devInfo) {
  throw 'Selected scanner is no longer connected.'
}

$dev = $devInfo.Connect()
if ($wantAdf) {
  try { $dev.Properties.Item('Document Handling Select').Value = 1 } catch {}
} else {
  try { $dev.Properties.Item('Document Handling Select').Value = 2 } catch {}
}

$pngGuid = '{B96B3CAF-0728-11D3-9D7B-0000F81EF32E}'
$bmpGuid = '{B96B3CAB-0728-11D3-9D7B-0000F81EF32E}'
$files = @()

for ($i = 1; $i -le $maxPages; $i++) {
  try {
    $item = $dev.Items.Item(1)
    try { $item.Properties.Item('6146').Value = $intent } catch {}
    try { $item.Properties.Item('6147').Value = $dpi } catch {}
    try { $item.Properties.Item('6148').Value = $dpi } catch {}
    $img = $null
    $ext = '.png'
    try {
      $img = $item.Transfer($pngGuid)
    } catch {
      $ext = '.bmp'
      $img = $item.Transfer($bmpGuid)
    }
    $outPath = Join-Path $outDir ("scan_page_{0:D3}{1}" -f $i, $ext)
    if (Test-Path $outPath) { Remove-Item -Force $outPath }
    $img.SaveFile($outPath)
    $files += [pscustomobject]@{
      filename = Split-Path -Leaf $outPath
      path = $outPath
      mime = if ($ext -eq '.png') { 'image/png' } else { 'image/bmp' }
    }
  } catch {
    $msg = $_.Exception.Message
    if ($i -gt 1 -and ($msg -match '0x80210003' -or $msg -match 'no documents' -or $msg -match 'empty' -or $msg -match 'paper')) {
      break
    }
    throw
  }
  if (-not $wantAdf) { break }
}

if ($files.Count -eq 0) { '[]' } else { @($files) | ConvertTo-Json -Depth 3 -Compress }
"""
        proc = _run_powershell(
            ps,
            env_extra={
                "LFC_WIA_DEVICE_ID": device_id,
                "LFC_WIA_DPI": str(dpi),
                "LFC_WIA_INTENT": str(color_intent),
                "LFC_WIA_ADF": "1" if want_adf else "0",
                "LFC_WIA_MAX_PAGES": str(page_limit),
                "LFC_WIA_OUT_DIR": tmp,
            },
            timeout=180,
        )
        if proc.returncode != 0:
            raise RuntimeError(proc.stderr.strip() or "Hardware scan failed. Check that the scanner is powered on and ready.")
        raw = (proc.stdout or "").strip()
        items = json.loads(raw) if raw else []
        if isinstance(items, dict):
            items = [items]
        pages: list[dict[str, Any]] = []
        total = 0
        for item in items:
            fpath = Path(item["path"])
            if not fpath.exists():
                continue
            try:
                data = fpath.read_bytes()
            finally:
                _secure_unlink(fpath)
            if len(data) > MAX_PAGE_BYTES:
                raise ValueError("Scanned page exceeded the 25 MB per-page safety limit.")
            total += len(data)
            if total > MAX_BATCH_BYTES:
                raise ValueError("Scanned batch exceeded the 50 MB safety limit.")
            pages.append(
                {
                    "filename": item["filename"],
                    "mime": item.get("mime", "image/png"),
                    "data_base64": base64.b64encode(data).decode("ascii"),
                }
            )
        return pages


def list_sane_devices() -> list[dict[str, Any]]:
    if not has_sane():
        return []
    proc = subprocess.run(
        ["scanimage", "-f", "%d|||%v|||%m|||%t%n"],
        capture_output=True,
        text=True,
        timeout=20,
        shell=False,
    )
    if proc.returncode != 0:
        raise RuntimeError(proc.stderr.strip() or "Failed to query SANE scanners.")
    devices: list[dict[str, Any]] = []
    for line in (proc.stdout or "").splitlines():
        parts = line.strip().split("|||")
        if len(parts) < 3 or not parts[0].strip():
            continue
        dev_id, vendor, model = parts[0].strip(), parts[1].strip(), parts[2].strip()
        dev_type = parts[3].strip() if len(parts) >= 4 else "scanner"
        display = f"{vendor} {model}".strip() or dev_id
        devices.append(
            {
                "id": dev_id,
                "name": display,
                "manufacturer": vendor,
                "description": dev_type,
                "backend": "sane",
                "type": "scanner",
                "sources": ["flatbed", "adf"],
                "color_modes": ["color", "grayscale", "bw"],
                "resolutions": [150, 200, 300, 600],
            }
        )
    return devices


def scan_sane_pages(
    device_id: str,
    dpi: int = 200,
    color_mode: str = "color",
    source: str = "flatbed",
    max_pages: int = 1,
) -> list[dict[str, Any]]:
    if not has_sane():
        raise RuntimeError("SANE (scanimage) is not installed on this computer.")
    if not device_id or len(device_id) > 512 or device_id.startswith("-"):
        raise ValueError("Invalid SANE scanner device ID.")

    dpi = max(75, min(600, int(dpi)))
    sane_mode = {"color": "Color", "grayscale": "Gray", "bw": "Lineart"}.get(color_mode, "Color")
    want_adf = source == "adf"
    page_limit = max(1, min(MAX_SCAN_PAGES, int(max_pages if want_adf else 1)))

    with tempfile.TemporaryDirectory(prefix="lfc_sane_") as tmp:
        out_pattern = str(Path(tmp) / "scan_page_%03d.png")
        cmd = [
            "scanimage",
            "--device-name",
            device_id,
            "--resolution",
            str(dpi),
            "--mode",
            sane_mode,
            "--format=png",
        ]
        if want_adf:
            cmd.extend(["--batch=" + out_pattern, "--batch-count=" + str(page_limit)])
            proc = subprocess.run(cmd, capture_output=True, timeout=180, shell=False)
            files = sorted(Path(tmp).glob("scan_page_*.png"))
            if proc.returncode != 0 and not files:
                raise RuntimeError((proc.stderr or b"").decode("utf-8", errors="replace").strip() or "SANE scan failed.")
        else:
            out_file = Path(tmp) / "scan_page_001.png"
            proc = subprocess.run(cmd, capture_output=True, timeout=120, shell=False)
            if proc.returncode != 0 or not proc.stdout:
                raise RuntimeError((proc.stderr or b"").decode("utf-8", errors="replace").strip() or "SANE scan failed.")
            out_file.write_bytes(proc.stdout)
            files = [out_file]

        pages: list[dict[str, Any]] = []
        total = 0
        for fp in files:
            try:
                data = fp.read_bytes()
            finally:
                _secure_unlink(fp)
            if not data:
                continue
            if len(data) > MAX_PAGE_BYTES:
                raise ValueError("Scanned page exceeded the 25 MB per-page safety limit.")
            total += len(data)
            if total > MAX_BATCH_BYTES:
                raise ValueError("Scanned batch exceeded the 50 MB safety limit.")
            pages.append(
                {
                    "filename": fp.name,
                    "mime": "image/png",
                    "data_base64": base64.b64encode(data).decode("ascii"),
                }
            )
        return pages


def probe_escl(raw_url: str, allow_insecure_tls: bool = False, register: bool = True) -> dict[str, Any]:
    base_url = normalize_escl_base_url(raw_url)
    cap_url = f"{base_url}/eSCL/ScannerCapabilities"
    try:
        with _open_escl_request(cap_url, timeout=15.0, allow_insecure_tls=allow_insecure_tls) as resp:
            xml_bytes = _read_bounded(resp, 2 * 1024 * 1024)
    except urllib.error.HTTPError as exc:
        raise RuntimeError(f"Scanner returned HTTP {exc.code} at {cap_url}.") from exc
    except Exception as exc:
        raise RuntimeError(f"Could not reach eSCL/AirScan scanner at {base_url}: {exc}") from exc

    try:
        root = ET.fromstring(xml_bytes)
    except ET.ParseError as exc:
        raise RuntimeError("Device responded, but did not return valid eSCL scanner capabilities.") from exc

    name = _find_first_text(root, "MakeAndModel") or urllib.parse.urlparse(base_url).hostname or "Network Scanner"
    mfr = _find_first_text(root, "Manufacturer")
    serial = _find_first_text(root, "SerialNumber")

    sources: list[str] = []
    if _find_all_elements(root, "Platen"):
        sources.append("flatbed")
    if _find_all_elements(root, "Adf"):
        sources.append("adf")
    if not sources:
        sources = ["flatbed"]

    raw_modes = {el.text.strip() for el in _find_all_elements(root, "ColorMode") if el.text}
    color_modes: list[str] = []
    if any(m in raw_modes for m in ("RGB24", "RGB48")):
        color_modes.append("color")
    if any(m in raw_modes for m in ("Grayscale8", "Grayscale16")):
        color_modes.append("grayscale")
    if "BlackAndWhite1" in raw_modes:
        color_modes.append("bw")
    if not color_modes:
        color_modes = ["color", "grayscale"]

    res_set: set[int] = set()
    for el in _find_all_elements(root, "XResolution"):
        if el.text and el.text.strip().isdigit():
            val = int(el.text.strip())
            if 75 <= val <= 1200:
                res_set.add(val)
    resolutions = sorted(res_set) if res_set else [150, 200, 300]

    info = {
        "id": f"escl:{base_url}",
        "name": name,
        "manufacturer": mfr,
        "description": f"eSCL / AirScan ({serial})" if serial else "eSCL / AirScan network scanner",
        "backend": "escl",
        "type": "scanner",
        "escl_url": base_url,
        "allow_insecure_tls": bool(allow_insecure_tls),
        "sources": sources,
        "color_modes": color_modes,
        "resolutions": resolutions,
    }
    if register:
        with _ESCL_LOCK:
            _REGISTERED_ESCL[info["id"]] = info
    return info


def scan_escl_pages(
    base_url: str,
    dpi: int = 200,
    color_mode: str = "color",
    source: str = "flatbed",
    max_pages: int = 1,
    allow_insecure_tls: bool = False,
) -> list[dict[str, Any]]:
    norm = normalize_escl_base_url(base_url)
    dpi = max(75, min(600, int(dpi)))
    escl_color = {"color": "RGB24", "grayscale": "Grayscale8", "bw": "BlackAndWhite1"}.get(color_mode, "RGB24")
    input_source = "Feeder" if source == "adf" else "Platen"
    page_limit = max(1, min(MAX_SCAN_PAGES, int(max_pages if source == "adf" else 1)))

    # Standard eSCL ScanSettings XML (AirScan / Mopria)
    scan_xml = (
        '<?xml version="1.0" encoding="UTF-8"?>'
        '<scan:ScanSettings xmlns:pwg="http://www.pwg.org/schemas/2010/12/sm" '
        'xmlns:scan="http://schemas.hp.com/imaging/escl/2011/05/03">'
        "<pwg:Version>2.63</pwg:Version>"
        f"<pwg:InputSource>{input_source}</pwg:InputSource>"
        "<pwg:DocumentFormat>image/jpeg</pwg:DocumentFormat>"
        f"<scan:ColorMode>{escl_color}</scan:ColorMode>"
        f"<scan:XResolution>{dpi}</scan:XResolution>"
        f"<scan:YResolution>{dpi}</scan:YResolution>"
        "</scan:ScanSettings>"
    ).encode("utf-8")

    job_url = ""
    try:
        with _open_escl_request(
            f"{norm}/eSCL/ScanJobs",
            method="POST",
            body=scan_xml,
            headers={"Content-Type": "text/xml; charset=utf-8"},
            timeout=30.0,
            allow_insecure_tls=allow_insecure_tls,
        ) as resp:
            loc = resp.headers.get("Location", "").strip()
            if not loc:
                raise RuntimeError("Scanner accepted scan request but did not return a job location.")
            job_url = urllib.parse.urljoin(f"{norm}/eSCL/", loc)
    except urllib.error.HTTPError as exc:
        raise RuntimeError(f"Could not start eSCL scan job (HTTP {exc.code}). Check paper/lid and try again.") from exc

    pages: list[dict[str, Any]] = []
    total = 0
    try:
        for idx in range(1, page_limit + 1):
            doc_url = f"{job_url.rstrip('/')}/NextDocument"
            data = b""
            mime = "image/jpeg"
            for attempt in range(4):
                try:
                    with _open_escl_request(doc_url, timeout=90.0, allow_insecure_tls=allow_insecure_tls) as resp:
                        ctype = (resp.headers.get("Content-Type", "") or "image/jpeg").split(";", 1)[0].strip().lower()
                        if ctype in ("image/jpeg", "image/png", "image/tiff", "application/pdf"):
                            mime = ctype
                        data = _read_bounded(resp, MAX_PAGE_BYTES)
                    break
                except urllib.error.HTTPError as exc:
                    if exc.code == 404:
                        return pages
                    if exc.code == 503 and attempt < 3:
                        time.sleep(1.5)
                        continue
                    raise RuntimeError(f"Error downloading scanned page (HTTP {exc.code}).") from exc
            if not data:
                break
            total += len(data)
            if total > MAX_BATCH_BYTES:
                raise ValueError("Scanned batch exceeded the 50 MB safety limit.")
            ext = {
                "image/png": ".png",
                "image/tiff": ".tif",
                "application/pdf": ".pdf",
            }.get(mime, ".jpg")
            pages.append(
                {
                    "filename": f"escl_page_{idx:03d}{ext}",
                    "mime": mime,
                    "data_base64": base64.b64encode(data).decode("ascii"),
                }
            )
    finally:
        if job_url:
            try:
                _open_escl_request(job_url, method="DELETE", timeout=10.0, allow_insecure_tls=allow_insecure_tls).close()
            except Exception:
                pass
    return pages


def get_bridge_status() -> dict[str, Any]:
    return {
        "ok": True,
        "service": "file-studio-scanner-bridge",
        "version": BRIDGE_VERSION,
        "platform": sys.platform,
        "backends": {
            "wia": has_wia(),
            "sane": has_sane(),
            "escl": True,
        },
    }


def list_all_devices() -> tuple[list[dict[str, Any]], list[str]]:
    devices: list[dict[str, Any]] = []
    warnings: list[str] = []
    if has_wia():
        try:
            devices.extend(list_wia_devices())
        except Exception as exc:
            warnings.append(f"WIA: {exc}")
    if has_sane():
        try:
            devices.extend(list_sane_devices())
        except Exception as exc:
            warnings.append(f"SANE: {exc}")
    with _ESCL_LOCK:
        devices.extend(dict(v) for v in _REGISTERED_ESCL.values())
    return devices, warnings


def execute_scan(payload: dict[str, Any]) -> list[dict[str, Any]]:
    backend = str(payload.get("backend", "")).strip().lower()
    device_id = str(payload.get("device_id", "")).strip()
    dpi = int(payload.get("dpi", 200) or 200)
    color_mode = str(payload.get("color_mode", "color")).strip().lower()
    if color_mode not in ("color", "grayscale", "bw"):
        color_mode = "color"
    source = str(payload.get("source", "flatbed")).strip().lower()
    if source not in ("flatbed", "adf"):
        source = "flatbed"
    max_pages = max(1, min(MAX_SCAN_PAGES, int(payload.get("max_pages", 1) or 1)))

    if backend == "wia":
        return scan_wia_pages(device_id, dpi=dpi, color_mode=color_mode, source=source, max_pages=max_pages)
    if backend == "sane":
        return scan_sane_pages(device_id, dpi=dpi, color_mode=color_mode, source=source, max_pages=max_pages)
    if backend == "escl":
        escl_url = str(payload.get("escl_url", "")).strip()
        allow_insecure = bool(payload.get("allow_insecure_tls", False))
        if not escl_url and device_id.startswith("escl:"):
            escl_url = device_id[len("escl:") :]
            with _ESCL_LOCK:
                if device_id in _REGISTERED_ESCL:
                    allow_insecure = bool(_REGISTERED_ESCL[device_id].get("allow_insecure_tls", allow_insecure))
        return scan_escl_pages(
            escl_url,
            dpi=dpi,
            color_mode=color_mode,
            source=source,
            max_pages=max_pages,
            allow_insecure_tls=allow_insecure,
        )
    raise ValueError(f"Unsupported scanner backend: {backend or 'none'}.")


def _is_loopback_host_header(host_header: str) -> bool:
    h = (host_header or "").strip().lower()
    if not h:
        return False
    if h.startswith("["):
        end = h.find("]")
        hostname = h[1:end] if end != -1 else h
    else:
        hostname = h.split(":", 1)[0]
    if hostname == "localhost":
        return True
    try:
        return ipaddress.ip_address(hostname).is_loopback
    except ValueError:
        return False


def is_allowed_origin(origin: str, extra_origins: set[str]) -> bool:
    parsed = urllib.parse.urlparse((origin or "").strip())
    if not parsed.scheme or not parsed.netloc:
        return False
    norm = f"{parsed.scheme.lower()}://{parsed.netloc.lower()}"
    if norm in DEFAULT_ALLOWED_ORIGINS or norm in extra_origins:
        return True
    return any(pat.match(norm) for pat in DEFAULT_ORIGIN_PATTERNS)


class _ThreadedHTTPServer(socketserver.ThreadingMixIn, http.server.HTTPServer):
    daemon_threads = True
    allow_reuse_address = True


def _make_handler(extra_origins: set[str]):
    class BridgeHandler(http.server.BaseHTTPRequestHandler):
        def log_message(self, format: str, *args: Any) -> None:
            sys.stdout.write(f"[ScannerBridge] {format % args}\n")
            sys.stdout.flush()

        def _send_cors(self, origin: str, is_preflight: bool = False) -> None:
            if not origin or not is_allowed_origin(origin, extra_origins):
                return
            self.send_header("Access-Control-Allow-Origin", origin)
            self.send_header("Vary", "Origin")
            self.send_header("Access-Control-Allow-Methods", "GET, POST, OPTIONS")
            self.send_header("Access-Control-Allow-Headers", "Content-Type, X-Requested-With")
            self.send_header("Access-Control-Max-Age", "600")
            if is_preflight and self.headers.get("Access-Control-Request-Private-Network", "").lower() == "true":
                self.send_header("Access-Control-Allow-Private-Network", "true")

        def _send_json(self, status: int, data: dict[str, Any], origin: str = "") -> None:
            body = json.dumps(data).encode("utf-8")
            self.send_response(status)
            self.send_header("Content-Type", "application/json; charset=utf-8")
            self.send_header("Content-Length", str(len(body)))
            self.send_header("Cache-Control", "no-store")
            self.send_header("X-Content-Type-Options", "nosniff")
            self._send_cors(origin)
            self.end_headers()
            self.wfile.write(body)

        def _check_access(self) -> tuple[bool, str]:
            if not _is_loopback_host_header(self.headers.get("Host", "")):
                return False, "Blocked untrusted Host header."
            origin = self.headers.get("Origin", "").strip()
            if origin and not is_allowed_origin(origin, extra_origins):
                return False, "Origin is not allowed to access the local scanner bridge."
            return True, origin

        def do_OPTIONS(self) -> None:
            ok, origin_or_err = self._check_access()
            if not ok:
                self._send_json(403, {"error": origin_or_err})
                return
            self.send_response(204)
            self._send_cors(origin_or_err, is_preflight=True)
            self.end_headers()

        def do_GET(self) -> None:
            ok, origin_or_err = self._check_access()
            if not ok:
                self._send_json(403, {"error": origin_or_err})
                return
            origin = origin_or_err
            if self.headers.get("X-Requested-With", "") != "LocalFileStudio":
                self._send_json(403, {"error": "Missing required client header."}, origin)
                return

            path = urllib.parse.urlparse(self.path).path
            if path == "/status":
                self._send_json(200, get_bridge_status(), origin)
                return
            if path == "/devices":
                try:
                    devices, warnings = list_all_devices()
                    self._send_json(200, {"devices": devices, "warnings": warnings}, origin)
                except Exception as exc:
                    self._send_json(500, {"error": str(exc)}, origin)
                return
            self._send_json(404, {"error": "Not found."}, origin)

        def do_POST(self) -> None:
            ok, origin_or_err = self._check_access()
            if not ok:
                self._send_json(403, {"error": origin_or_err})
                return
            origin = origin_or_err
            if self.headers.get("X-Requested-With", "") != "LocalFileStudio":
                self._send_json(403, {"error": "Missing required client header."}, origin)
                return

            try:
                length = int(self.headers.get("Content-Length", "0") or "0")
            except ValueError:
                self._send_json(400, {"error": "Invalid Content-Length."}, origin)
                return
            if length < 0 or length > MAX_JSON_BODY_BYTES:
                self._send_json(413, {"error": "Request body too large."}, origin)
                return
            raw = self.rfile.read(length) if length > 0 else b"{}"
            try:
                payload = json.loads(raw.decode("utf-8"))
                if not isinstance(payload, dict):
                    raise ValueError("JSON object expected.")
            except Exception as exc:
                self._send_json(400, {"error": f"Invalid JSON: {exc}"}, origin)
                return

            path = urllib.parse.urlparse(self.path).path
            if path == "/escl/probe":
                try:
                    info = probe_escl(
                        str(payload.get("url", "")),
                        allow_insecure_tls=bool(payload.get("allow_insecure_tls", False)),
                        register=bool(payload.get("register", True)),
                    )
                    self._send_json(200, {"device": info}, origin)
                except Exception as exc:
                    self._send_json(400, {"error": str(exc)}, origin)
                return
            if path == "/scan":
                try:
                    pages = execute_scan(payload)
                    if not pages:
                        self._send_json(400, {"error": "No pages were returned by the scanner. Place a page on the glass or feeder and try again."}, origin)
                        return
                    self._send_json(200, {"pages": pages}, origin)
                except Exception as exc:
                    self._send_json(500, {"error": str(exc)}, origin)
                return
            self._send_json(404, {"error": "Not found."}, origin)

    return BridgeHandler


def main() -> None:
    parser = argparse.ArgumentParser(description="Local Scanner Bridge for File Studio")
    parser.add_argument("--port", type=int, default=DEFAULT_PORT, help="Loopback port (default: 8766)")
    parser.add_argument(
        "--allow-origin",
        default="",
        help="Optional comma-separated extra allowed web origins",
    )
    args = parser.parse_args()

    extra_origins = {
        o.strip().rstrip("/").lower()
        for o in args.allow_origin.split(",")
        if o.strip()
    }
    server = _ThreadedHTTPServer(("127.0.0.1", args.port), _make_handler(extra_origins))
    status = get_bridge_status()
    print(f"File Studio Scanner Helper v{BRIDGE_VERSION} listening on http://127.0.0.1:{args.port}", flush=True)
    print(
        f"Backends: WIA={'yes' if status['backends']['wia'] else 'no'}, "
        f"SANE={'yes' if status['backends']['sane'] else 'no'}, "
        f"eSCL/AirScan=yes",
        flush=True,
    )
    print("Keep this window open while scanning from File Studio. Press Ctrl+C to stop.", flush=True)
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        print("\nStopping scanner helper...", flush=True)
    finally:
        server.server_close()


if __name__ == "__main__":
    main()
