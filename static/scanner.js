(() => {
  const BRIDGE_PORT_URL = "http://127.0.0.1:8766";
  const IS_LOCAL_HOST = ["127.0.0.1", "localhost", "::1"].includes(window.location.hostname);
  const SCAN_EXTS = new Set(["jpg", "jpeg", "png", "tif", "tiff", "bmp", "webp", "pdf"]);
  const MAX_STREAM_BUFFER = 16 * 1024 * 1024;
  const MAX_TEXT_BUFFER = 64 * 1024;

  const sourceTabs = document.querySelectorAll(".scan-source-tab");
  const panes = {
    camera: document.getElementById("scanSrcCamera"),
    hardware: document.getElementById("scanSrcHardware"),
    device: document.getElementById("scanSrcDevice"),
    folder: document.getElementById("scanSrcFolder"),
  };

  // Camera device selector
  const scanCamDeviceSelect = document.getElementById("scanCamDeviceSelect");
  const scanCamRefreshBtn = document.getElementById("scanCamRefreshBtn");

  // Hardware scanner machine (WIA / SANE / eSCL)
  const scanHwStatus = document.getElementById("scanHwStatus");
  const scanHwBadge = document.getElementById("scanHwBadge");
  const scanHwSetupBox = document.getElementById("scanHwSetupBox");
  const scanHwRetryBtn = document.getElementById("scanHwRetryBtn");
  const scanHwDlScriptBtn = document.getElementById("scanHwDlScriptBtn");
  const scanHwDlBatBtn = document.getElementById("scanHwDlBatBtn");
  const scanHwControls = document.getElementById("scanHwControls");
  const scanHwDeviceSelect = document.getElementById("scanHwDeviceSelect");
  const scanHwSourceSelect = document.getElementById("scanHwSourceSelect");
  const scanHwColorSelect = document.getElementById("scanHwColorSelect");
  const scanHwDpiSelect = document.getElementById("scanHwDpiSelect");
  const scanHwMaxPagesWrap = document.getElementById("scanHwMaxPagesWrap");
  const scanHwMaxPagesInput = document.getElementById("scanHwMaxPagesInput");
  const scanHwScanBtn = document.getElementById("scanHwScanBtn");
  const scanHwRefreshBtn = document.getElementById("scanHwRefreshBtn");
  const scanEsclUrlInput = document.getElementById("scanEsclUrlInput");
  const scanEsclAddBtn = document.getElementById("scanEsclAddBtn");
  const scanEsclInsecureTls = document.getElementById("scanEsclInsecureTls");
  const scanHwAlert = document.getElementById("scanHwAlert");

  // Bluetooth LE
  const scanBtStatus = document.getElementById("scanBtStatus");
  const scanBtBadge = document.getElementById("scanBtBadge");
  const scanBtMeta = document.getElementById("scanBtMeta");
  const scanBtConnectBtn = document.getElementById("scanBtConnectBtn");
  const scanBtDisconnectBtn = document.getElementById("scanBtDisconnectBtn");

  // WebUSB
  const scanUsbStatus = document.getElementById("scanUsbStatus");
  const scanUsbBadge = document.getElementById("scanUsbBadge");
  const scanUsbMeta = document.getElementById("scanUsbMeta");
  const scanUsbConnectBtn = document.getElementById("scanUsbConnectBtn");
  const scanUsbDisconnectBtn = document.getElementById("scanUsbDisconnectBtn");

  // Web Serial (Classic Bluetooth SPP / USB-Serial)
  const scanSerStatus = document.getElementById("scanSerStatus");
  const scanSerBadge = document.getElementById("scanSerBadge");
  const scanSerBaudSelect = document.getElementById("scanSerBaudSelect");
  const scanSerMeta = document.getElementById("scanSerMeta");
  const scanSerConnectBtn = document.getElementById("scanSerConnectBtn");
  const scanSerDisconnectBtn = document.getElementById("scanSerDisconnectBtn");

  // Stream buffer preview (BLE + Serial)
  const scanStreamBox = document.getElementById("scanStreamBox");
  const scanStreamStats = document.getElementById("scanStreamStats");
  const scanStreamAutoToggle = document.getElementById("scanStreamAutoToggle");
  const scanStreamTextPreview = document.getElementById("scanStreamTextPreview");
  const scanStreamToPageBtn = document.getElementById("scanStreamToPageBtn");
  const scanStreamClearBtn = document.getElementById("scanStreamClearBtn");

  // Folder watch + drop + paste
  const scanFolderStatus = document.getElementById("scanFolderStatus");
  const scanFolderBadge = document.getElementById("scanFolderBadge");
  const scanFolderPickBtn = document.getElementById("scanFolderPickBtn");
  const scanFolderCheckBtn = document.getElementById("scanFolderCheckBtn");
  const scanFolderStopBtn = document.getElementById("scanFolderStopBtn");
  const scanImportDropZone = document.getElementById("scanImportDropZone");
  const scanImportPickBtn = document.getElementById("scanImportPickBtn");
  const scanPasteBtn = document.getElementById("scanPasteBtn");
  const scanImportInput = document.getElementById("scanImportInput") || document.getElementById("scanFileInput");
  const scanFileInput = document.getElementById("scanFileInput");

  let activeSource = "camera";
  let bridgeBaseUrl = ""; // "" | "/api/local-scanner" | "http://127.0.0.1:8766"
  let hwDevices = [];
  let hwCheckedOnce = false;

  let btDevice = null;
  let btServer = null;
  let btNotifyChars = [];

  let usbDevice = null;

  let serialPort = null;
  let serialReader = null;
  let serialKeepReading = false;

  let folderHandle = null;
  let folderTimer = null;
  const folderSeenKeys = new Set();

  let streamDecoder = null;
  let streamTotalBytes = 0;
  let streamImagesImported = 0;
  let streamTextBuffer = "";
  let streamSourceLabel = "Device";

  function bridge() {
    return window.LFCAppBridge || null;
  }

  function addPages(items) {
    const b = bridge();
    if (!b || typeof b.addScanPages !== "function") return 0;
    return b.addScanPages(items);
  }

  function showErr(msg) {
    const b = bridge();
    if (b && typeof b.showError === "function") b.showError(msg);
  }

  function clearErr() {
    const b = bridge();
    if (b && typeof b.clearError === "function") b.clearError();
  }

  function setPill(el, text, variant) {
    if (!el) return;
    el.textContent = text;
    el.className = "scan-status-pill" + (variant ? ` ${variant}` : "");
  }

  function showHwAlert(msg) {
    if (!scanHwAlert) return;
    if (!msg) {
      scanHwAlert.textContent = "";
      scanHwAlert.classList.add("hidden");
      return;
    }
    scanHwAlert.textContent = msg;
    scanHwAlert.classList.remove("hidden");
  }

  function getExt(name) {
    const parts = (name || "").split(".");
    return parts.length > 1 ? parts.pop().toLowerCase() : "";
  }

  function fmtBytes(n) {
    if (n < 1024) return `${n} B`;
    if (n < 1024 * 1024) return `${(n / 1024).toFixed(1)} KB`;
    return `${(n / (1024 * 1024)).toFixed(2)} MB`;
  }

  function switchSource(next) {
    if (!panes[next]) return;
    activeSource = next;
    sourceTabs.forEach((btn) => {
      const on = btn.dataset.ssource === next;
      btn.classList.toggle("active", on);
      btn.setAttribute("aria-selected", on ? "true" : "false");
    });
    Object.entries(panes).forEach(([k, el]) => {
      if (el) el.classList.toggle("hidden", k !== next);
    });
    if (next === "hardware" && !hwCheckedOnce) {
      detectHardwareBridge();
    }
    if (next === "camera") {
      refreshCameras();
    }
  }

  sourceTabs.forEach((btn) => {
    btn.addEventListener("click", () => switchSource(btn.dataset.ssource));
  });

  // --- CAMERA ENUMERATION & USB DOC CAM HOT-PLUG ---
  async function refreshCameras(activeStream) {
    if (!scanCamDeviceSelect || !navigator.mediaDevices || !navigator.mediaDevices.enumerateDevices) {
      return;
    }
    try {
      const devs = await navigator.mediaDevices.enumerateDevices();
      const cams = devs.filter((d) => d.kind === "videoinput");
      const currentVal = scanCamDeviceSelect.value;
      let activeDeviceId = "";
      if (activeStream && typeof activeStream.getVideoTracks === "function") {
        const track = activeStream.getVideoTracks()[0];
        if (track && typeof track.getSettings === "function") {
          activeDeviceId = track.getSettings().deviceId || "";
        }
      }
      scanCamDeviceSelect.replaceChildren();
      const defOpt = document.createElement("option");
      defOpt.value = "";
      defOpt.textContent = cams.length > 0 ? `Default camera (${cams.length} found)` : "Default camera";
      scanCamDeviceSelect.appendChild(defOpt);
      cams.forEach((cam, idx) => {
        const opt = document.createElement("option");
        opt.value = cam.deviceId || "";
        opt.textContent = cam.label || `Camera ${idx + 1}`;
        scanCamDeviceSelect.appendChild(opt);
      });
      const wanted = activeDeviceId || currentVal;
      if (wanted && Array.from(scanCamDeviceSelect.options).some((o) => o.value === wanted)) {
        scanCamDeviceSelect.value = wanted;
      }
    } catch {}
  }

  if (scanCamRefreshBtn) {
    scanCamRefreshBtn.addEventListener("click", () => refreshCameras());
  }
  if (scanCamDeviceSelect) {
    scanCamDeviceSelect.addEventListener("change", () => {
      const b = bridge();
      if (b && b.isCameraActive && b.isCameraActive()) {
        b.restartCameraWithDevice(scanCamDeviceSelect.value);
      }
    });
  }
  if (navigator.mediaDevices && navigator.mediaDevices.addEventListener) {
    navigator.mediaDevices.addEventListener("devicechange", () => {
      const b = bridge();
      if (b && b.isScanMode && b.isScanMode()) {
        refreshCameras();
      }
    });
  }

  // --- HARDWARE SCANNER BRIDGE (WIA / SANE / eSCL) ---
  async function fetchBridgeJson(url, options = {}, timeoutMs = 4000) {
    const ctrl = new AbortController();
    const timer = setTimeout(() => ctrl.abort(), timeoutMs);
    try {
      const res = await fetch(url, {
        ...options,
        signal: ctrl.signal,
        headers: {
          "X-Requested-With": "LocalFileStudio",
          ...(options.headers || {}),
        },
      });
      const data = await res.json().catch(() => ({}));
      return { res, data };
    } finally {
      clearTimeout(timer);
    }
  }

  async function detectHardwareBridge() {
    hwCheckedOnce = true;
    showHwAlert("");
    if (bridge()?.isAndroidApp?.()) {
      setPill(scanHwBadge, "Desktop only", "");
      if (scanHwStatus) scanHwStatus.textContent = "Physical WIA/SANE scanners require the PC Helper. Use Camera Scan or Import / Photo on Android.";
      if (scanHwSetupBox) scanHwSetupBox.classList.add("hidden");
      if (scanHwControls) scanHwControls.classList.add("hidden");
      return;
    }
    setPill(scanHwBadge, "Checking...", "busy");
    if (scanHwStatus) scanHwStatus.textContent = "Looking for File Studio Scanner Helper...";

    // 1. Try built-in local endpoint when running locally on user's PC
    if (IS_LOCAL_HOST) {
      try {
        const { res, data } = await fetchBridgeJson("/api/local-scanner/status", { method: "GET" }, 2500);
        if (res.ok && data && data.ok) {
          bridgeBaseUrl = "/api/local-scanner";
          onBridgeConnected(data, "Built-in local scanner service ready");
          await refreshHwDevices();
          return;
        }
      } catch {}
    }

    // 2. Try standalone loopback Scanner Helper (works from deployed HTTPS Vercel site too)
    try {
      const { res, data } = await fetchBridgeJson(`${BRIDGE_PORT_URL}/status`, { method: "GET" }, 2500);
      if (res.ok && data && data.ok) {
        bridgeBaseUrl = BRIDGE_PORT_URL;
        onBridgeConnected(data, "Connected to Scanner Helper on this computer");
        await refreshHwDevices();
        return;
      }
    } catch {}

    bridgeBaseUrl = "";
    hwDevices = [];
    setPill(scanHwBadge, "Helper needed", "warn");
    if (scanHwStatus) scanHwStatus.textContent = "Scanner Helper not detected on this computer";
    if (scanHwSetupBox) scanHwSetupBox.classList.remove("hidden");
    if (scanHwControls) scanHwControls.classList.add("hidden");
  }

  function onBridgeConnected(statusData, msg) {
    const backends = [];
    if (statusData.backends && statusData.backends.wia) backends.push("WIA");
    if (statusData.backends && statusData.backends.sane) backends.push("SANE");
    if (statusData.backends && statusData.backends.escl) backends.push("eSCL/AirScan");
    setPill(scanHwBadge, "Connected", "ok");
    if (scanHwStatus) {
      scanHwStatus.textContent = backends.length > 0 ? `${msg} (${backends.join(", ")})` : msg;
    }
    if (scanHwSetupBox) scanHwSetupBox.classList.add("hidden");
    if (scanHwControls) scanHwControls.classList.remove("hidden");
  }

  function syncSelectedHwDeviceOptions() {
    if (!scanHwDeviceSelect) return;
    const id = scanHwDeviceSelect.value;
    const dev = hwDevices.find((d) => d.id === id) || null;
    if (scanHwScanBtn) scanHwScanBtn.disabled = !dev;
    if (!dev) return;

    const sources = Array.isArray(dev.sources) && dev.sources.length > 0 ? dev.sources : ["flatbed"];
    if (scanHwSourceSelect) {
      const prev = scanHwSourceSelect.value;
      scanHwSourceSelect.replaceChildren();
      sources.forEach((s) => {
        const opt = document.createElement("option");
        opt.value = s;
        opt.textContent = s === "adf" ? "Document feeder (ADF)" : "Flatbed glass";
        scanHwSourceSelect.appendChild(opt);
      });
      if (sources.includes(prev)) scanHwSourceSelect.value = prev;
    }
    if (scanHwMaxPagesWrap && scanHwSourceSelect) {
      scanHwMaxPagesWrap.classList.toggle("hidden", scanHwSourceSelect.value !== "adf");
    }
    const modes = Array.isArray(dev.color_modes) && dev.color_modes.length > 0 ? dev.color_modes : ["color", "grayscale", "bw"];
    if (scanHwColorSelect) {
      const prev = scanHwColorSelect.value;
      scanHwColorSelect.replaceChildren();
      modes.forEach((m) => {
        const opt = document.createElement("option");
        opt.value = m;
        opt.textContent = m === "bw" ? "Black & white" : m === "grayscale" ? "Grayscale" : "Color";
        scanHwColorSelect.appendChild(opt);
      });
      if (modes.includes(prev)) scanHwColorSelect.value = prev;
    }
    const resList = Array.isArray(dev.resolutions) && dev.resolutions.length > 0 ? dev.resolutions : [150, 200, 300];
    if (scanHwDpiSelect) {
      const prev = scanHwDpiSelect.value;
      scanHwDpiSelect.replaceChildren();
      resList.forEach((r) => {
        const opt = document.createElement("option");
        opt.value = String(r);
        opt.textContent = `${r} DPI`;
        scanHwDpiSelect.appendChild(opt);
      });
      if (resList.map(String).includes(prev)) scanHwDpiSelect.value = prev;
      else if (resList.includes(200)) scanHwDpiSelect.value = "200";
      else if (resList.includes(300)) scanHwDpiSelect.value = "300";
    }
  }

  function renderHwDeviceList(selectId = "") {
    if (!scanHwDeviceSelect) return;
    scanHwDeviceSelect.replaceChildren();
    if (hwDevices.length === 0) {
      const opt = document.createElement("option");
      opt.value = "";
      opt.textContent = "No scanners detected — plug in or add network IP below";
      scanHwDeviceSelect.appendChild(opt);
      if (scanHwScanBtn) scanHwScanBtn.disabled = true;
      return;
    }
    hwDevices.forEach((d) => {
      const opt = document.createElement("option");
      opt.value = d.id;
      const tag = d.backend === "escl" ? "Network" : d.backend.toUpperCase();
      opt.textContent = `${d.name} (${tag})`;
      scanHwDeviceSelect.appendChild(opt);
    });
    if (selectId && hwDevices.some((d) => d.id === selectId)) {
      scanHwDeviceSelect.value = selectId;
    }
    syncSelectedHwDeviceOptions();
  }

  async function refreshHwDevices(selectId = "") {
    if (!bridgeBaseUrl) {
      await detectHardwareBridge();
      return;
    }
    showHwAlert("");
    setPill(scanHwBadge, "Scanning list...", "busy");
    try {
      const { res, data } = await fetchBridgeJson(`${bridgeBaseUrl}/devices`, { method: "GET" }, 25000);
      if (!res.ok) throw new Error(data.error || "Could not list scanners.");
      hwDevices = Array.isArray(data.devices) ? data.devices : [];
      renderHwDeviceList(selectId);
      setPill(scanHwBadge, hwDevices.length > 0 ? `${hwDevices.length} found` : "Connected", hwDevices.length > 0 ? "ok" : "warn");
      if (Array.isArray(data.warnings) && data.warnings.length > 0) {
        showHwAlert(data.warnings.join(" | "));
      } else if (hwDevices.length === 0) {
        showHwAlert("No USB/OS scanners reported yet. Make sure the scanner is powered on, or enter a Wi-Fi scanner IP/URL below.");
      }
    } catch (err) {
      setPill(scanHwBadge, "Error", "warn");
      showHwAlert(err?.message || "Could not query connected scanners.");
    }
  }

  function base64ToFile(b64, filename, mime) {
    const bin = atob(b64);
    const bytes = new Uint8Array(bin.length);
    for (let i = 0; i < bin.length; i++) bytes[i] = bin.charCodeAt(i);
    return new File([bytes], filename, { type: mime || "image/png" });
  }

  async function downloadBridgeAsset(apiPath, fallbackFilename) {
    clearErr();
    try {
      const res = await fetch(apiPath, {
        method: "GET",
        headers: { "X-Requested-With": "LocalFileStudio" },
      });
      if (!res.ok) {
        const d = await res.json().catch(() => ({}));
        throw new Error(d.error || "Download unavailable.");
      }
      const blob = await res.blob();
      if (bridge()?.isAndroidApp?.() && bridge()?.sendBlobToAndroid) {
        await bridge().sendBlobToAndroid("save", blob, fallbackFilename, "");
        return;
      }
      const url = URL.createObjectURL(blob);
      const a = document.createElement("a");
      a.href = url;
      a.download = fallbackFilename;
      document.body.appendChild(a);
      a.click();
      a.remove();
      setTimeout(() => URL.revokeObjectURL(url), 5000);
    } catch (err) {
      showErr(err?.message || `Could not download ${fallbackFilename}.`);
    }
  }

  if (scanHwRetryBtn) scanHwRetryBtn.addEventListener("click", () => detectHardwareBridge());
  if (scanHwRefreshBtn) scanHwRefreshBtn.addEventListener("click", () => refreshHwDevices());
  if (scanHwDlScriptBtn) {
    scanHwDlScriptBtn.addEventListener("click", () => downloadBridgeAsset("/api/scanner-bridge/script", "scanner_bridge.py"));
  }
  if (scanHwDlBatBtn) {
    scanHwDlBatBtn.addEventListener("click", () => downloadBridgeAsset("/api/scanner-bridge/launcher", "Start-ScannerBridge.bat"));
  }
  if (scanHwDeviceSelect) {
    scanHwDeviceSelect.addEventListener("change", () => syncSelectedHwDeviceOptions());
  }
  if (scanHwSourceSelect) {
    scanHwSourceSelect.addEventListener("change", () => {
      if (scanHwMaxPagesWrap) {
        scanHwMaxPagesWrap.classList.toggle("hidden", scanHwSourceSelect.value !== "adf");
      }
    });
  }
  if (scanEsclAddBtn && scanEsclUrlInput) {
    scanEsclAddBtn.addEventListener("click", async () => {
      if (!bridgeBaseUrl) return;
      const url = scanEsclUrlInput.value.trim();
      if (!url) {
        showHwAlert("Enter your Wi-Fi/network scanner IP or URL (for example http://192.168.1.50).");
        return;
      }
      showHwAlert("");
      scanEsclAddBtn.disabled = true;
      scanEsclAddBtn.textContent = "Probing...";
      try {
        const { res, data } = await fetchBridgeJson(
          `${bridgeBaseUrl}/escl/probe`,
          {
            method: "POST",
            headers: { "Content-Type": "application/json" },
            body: JSON.stringify({
              url,
              allow_insecure_tls: Boolean(scanEsclInsecureTls && scanEsclInsecureTls.checked),
              register: true,
            }),
          },
          20000
        );
        if (!res.ok) throw new Error(data.error || "Could not detect an eSCL/AirScan scanner at that address.");
        if (data.device) {
          scanEsclUrlInput.value = "";
          await refreshHwDevices(data.device.id);
        }
      } catch (err) {
        showHwAlert(err?.message || "Could not reach network scanner.");
      } finally {
        scanEsclAddBtn.disabled = false;
        scanEsclAddBtn.textContent = "Detect";
      }
    });
  }
  if (scanHwScanBtn) {
    scanHwScanBtn.addEventListener("click", async () => {
      if (!bridgeBaseUrl || !scanHwDeviceSelect || !scanHwDeviceSelect.value) return;
      const dev = hwDevices.find((d) => d.id === scanHwDeviceSelect.value);
      if (!dev) return;
      clearErr();
      showHwAlert("");
      scanHwScanBtn.disabled = true;
      const origLabel = scanHwScanBtn.textContent;
      scanHwScanBtn.textContent = "Scanning...";
      setPill(scanHwBadge, "Scanning...", "busy");
      try {
        const source = scanHwSourceSelect ? scanHwSourceSelect.value : "flatbed";
        const maxPages = source === "adf" && scanHwMaxPagesInput ? Math.max(1, Math.min(25, Number(scanHwMaxPagesInput.value) || 10)) : 1;
        const { res, data } = await fetchBridgeJson(
          `${bridgeBaseUrl}/scan`,
          {
            method: "POST",
            headers: { "Content-Type": "application/json" },
            body: JSON.stringify({
              device_id: dev.id,
              backend: dev.backend,
              dpi: scanHwDpiSelect ? Number(scanHwDpiSelect.value) || 200 : 200,
              color_mode: scanHwColorSelect ? scanHwColorSelect.value : "color",
              source,
              max_pages: maxPages,
              escl_url: dev.escl_url || "",
              allow_insecure_tls: Boolean(dev.allow_insecure_tls),
            }),
          },
          180000
        );
        if (!res.ok) throw new Error(data.error || "Scan failed.");
        const imported = (data.pages || []).map((p, idx) => ({
          file: base64ToFile(p.data_base64, p.filename || `scanner_page_${idx + 1}.png`, p.mime || "image/png"),
          source: "Scanner",
        }));
        const added = addPages(imported);
        setPill(scanHwBadge, added > 0 ? `Imported ${added}` : "Ready", "ok");
      } catch (err) {
        setPill(scanHwBadge, "Scan failed", "warn");
        showHwAlert(err?.message || "Scanner did not return a page. Check paper and lid, then try again.");
      } finally {
        scanHwScanBtn.disabled = !scanHwDeviceSelect || !scanHwDeviceSelect.value;
        scanHwScanBtn.textContent = origLabel;
      }
    });
  }

  // --- SHARED STREAM DECODER FOR BLUETOOTH LE & SERIAL SPP ---
  function indexOfBytes(hay, needle, fromIdx = 0) {
    outer: for (let i = fromIdx; i <= hay.length - needle.length; i++) {
      for (let j = 0; j < needle.length; j++) {
        if (hay[i + j] !== needle[j]) continue outer;
      }
      return i;
    }
    return -1;
  }

  const JPEG_SOI = new Uint8Array([0xff, 0xd8, 0xff]);
  const JPEG_EOI = new Uint8Array([0xff, 0xd9]);
  const PNG_SIG = new Uint8Array([0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a]);
  const PNG_IEND = new Uint8Array([0x49, 0x45, 0x4e, 0x44, 0xae, 0x42, 0x60, 0x82]);

  function updateStreamUi() {
    if (!scanStreamBox) return;
    scanStreamBox.classList.remove("hidden");
    if (scanStreamStats) {
      scanStreamStats.textContent =
        `${fmtBytes(streamTotalBytes)} received · ${streamImagesImported} image${streamImagesImported === 1 ? "" : "s"} imported`;
    }
    if (scanStreamTextPreview && scanStreamToPageBtn) {
      const hasText = streamTextBuffer.trim().length > 0;
      scanStreamTextPreview.classList.toggle("hidden", !hasText);
      scanStreamToPageBtn.classList.toggle("hidden", !hasText);
      if (hasText) {
        scanStreamTextPreview.textContent = streamTextBuffer.slice(-6000);
      }
    }
  }

  function clearStreamBuffer() {
    streamDecoder = createStreamDecoder(streamSourceLabel);
    streamTotalBytes = 0;
    streamImagesImported = 0;
    streamTextBuffer = "";
    updateStreamUi();
  }

  function createStreamDecoder(sourceLabel) {
    let chunks = [];
    let totalLen = 0;
    let searchFrom = 0;
    let pendingKind = ""; // "" | "jpeg" | "png"
    const textDecoder = new TextDecoder("utf-8", { fatal: false });

    function flatten() {
      if (chunks.length === 0) return new Uint8Array(0);
      if (chunks.length === 1) return chunks[0];
      const out = new Uint8Array(totalLen);
      let off = 0;
      for (let i = 0; i < chunks.length; i++) {
        out.set(chunks[i], off);
        off += chunks[i].length;
      }
      chunks = [out];
      return out;
    }

    function setBuf(buf) {
      if (!buf || !buf.length) {
        chunks = [];
        totalLen = 0;
      } else {
        chunks = [buf];
        totalLen = buf.length;
      }
      searchFrom = 0;
      pendingKind = "";
    }

    function parseJpegEnd(buf, start) {
      if (start + 3 >= buf.length) return -1;
      if (buf[start] !== 0xff || buf[start + 1] !== 0xd8 || buf[start + 2] !== 0xff) return -2;
      let pos = start + 2;
      let sawSos = false;
      while (pos < buf.length) {
        if (buf[pos] !== 0xff) {
          if (!sawSos) return -2;
          pos += 1;
          continue;
        }
        while (pos < buf.length && buf[pos] === 0xff) pos += 1;
        if (pos >= buf.length) return -1;
        const marker = buf[pos++];
        if (marker === 0x00 || marker === 0x01 || (marker >= 0xd0 && marker <= 0xd7)) {
          continue;
        }
        if (marker === 0xd9) {
          return pos;
        }
        if (marker === 0xd8) {
          return -2;
        }
        if (pos + 2 > buf.length) return -1;
        const segLen = (buf[pos] << 8) | buf[pos + 1];
        if (segLen < 2) return -2;
        if (pos + segLen > buf.length) return -1;
        pos += segLen;
        if (marker === 0xda) {
          sawSos = true;
          while (pos < buf.length) {
            if (buf[pos] !== 0xff) {
              pos += 1;
              continue;
            }
            if (pos + 1 >= buf.length) return -1;
            const next = buf[pos + 1];
            if (next === 0x00 || (next >= 0xd0 && next <= 0xd7)) {
              pos += 2;
              continue;
            }
            if (next === 0xff) {
              pos += 1;
              continue;
            }
            break;
          }
        }
      }
      return -1;
    }

    function parsePngEnd(buf, start) {
      if (start + 8 > buf.length) return -1;
      let pos = start + 8;
      while (pos < buf.length) {
        if (pos + 8 > buf.length) return -1;
        const len = (
          ((buf[pos] << 24) >>> 0) +
          (buf[pos + 1] << 16) +
          (buf[pos + 2] << 8) +
          buf[pos + 3]
        ) >>> 0;
        if (len > MAX_STREAM_BUFFER) return -2;
        const t0 = buf[pos + 4];
        const t1 = buf[pos + 5];
        const t2 = buf[pos + 6];
        const t3 = buf[pos + 7];
        const isAlpha = (b) => (b >= 65 && b <= 90) || (b >= 97 && b <= 122);
        if (!isAlpha(t0) || !isAlpha(t1) || !isAlpha(t2) || !isAlpha(t3)) return -2;
        const end = pos + 12 + len;
        if (end > buf.length) return -1;
        if (t0 === 73 && t1 === 69 && t2 === 78 && t3 === 68) { // IEND
          return len === 0 ? end : -2;
        }
        pos = end;
      }
      return -1;
    }

    function emitPrintableText(byteSlice) {
      if (!byteSlice || !byteSlice.length) return;
      const txt = textDecoder.decode(byteSlice, { stream: true });
      if (!txt) return;
      let printable = 0;
      for (let i = 0; i < txt.length; i++) {
        const c = txt.charCodeAt(i);
        if (c === 9 || c === 10 || c === 13 || (c >= 32 && c <= 126) || c >= 160) printable += 1;
      }
      if (printable / txt.length >= 0.75) {
        streamTextBuffer = (streamTextBuffer + txt).slice(-MAX_TEXT_BUFFER);
      }
    }

    function clear() {
      chunks = [];
      totalLen = 0;
      searchFrom = 0;
      pendingKind = "";
    }

    function flush() {
      const tail = textDecoder.decode();
      if (tail) {
        streamTextBuffer = (streamTextBuffer + tail).slice(-MAX_TEXT_BUFFER);
        updateStreamUi();
      }
    }

    function append(chunk) {
      const bytes = chunk instanceof Uint8Array ? chunk : new Uint8Array(chunk);
      if (!bytes.length) return;
      streamTotalBytes += bytes.length;
      chunks.push(bytes);
      totalLen += bytes.length;

      let rawBuf = flatten();
      if (rawBuf.length > MAX_STREAM_BUFFER) {
        rawBuf = rawBuf.slice(rawBuf.length - MAX_STREAM_BUFFER);
        setBuf(rawBuf);
      }

      const autoImport = !scanStreamAutoToggle || scanStreamAutoToggle.checked;
      if (!autoImport) {
        emitPrintableText(bytes);
        if (rawBuf.length > 16384) setBuf(rawBuf.slice(-1024));
        updateStreamUi();
        return;
      }

      while (rawBuf.length > 0) {
        const scanStart = Math.max(0, searchFrom);
        const jStart = indexOfBytes(rawBuf, JPEG_SOI, scanStart);
        const pStart = indexOfBytes(rawBuf, PNG_SIG, scanStart);

        if (jStart === -1 && pStart === -1) {
          const safeEnd = Math.max(scanStart, rawBuf.length - 8);
          if (safeEnd > scanStart) {
            emitPrintableText(rawBuf.subarray(scanStart, safeEnd));
          }
          pendingKind = "";
          if (rawBuf.length > 16384) {
            setBuf(rawBuf.slice(rawBuf.length - 8));
            searchFrom = 0;
          } else {
            searchFrom = safeEnd;
          }
          break;
        }

        let pickKind = "";
        let pickStart = -1;
        if (jStart !== -1 && (pStart === -1 || jStart < pStart)) {
          pickKind = "jpeg";
          pickStart = jStart;
        } else {
          pickKind = "png";
          pickStart = pStart;
        }

        if (pickStart > scanStart) {
          emitPrintableText(rawBuf.subarray(scanStart, pickStart));
        }

        const endPos = pickKind === "jpeg" ? parseJpegEnd(rawBuf, pickStart) : parsePngEnd(rawBuf, pickStart);
        if (endPos === -1) {
          pendingKind = pickKind;
          if (pickStart > 0) {
            rawBuf = rawBuf.slice(pickStart);
            setBuf(rawBuf);
            pendingKind = pickKind;
          }
          searchFrom = 0;
          break;
        }
        if (endPos === -2) {
          searchFrom = pickStart + (pickKind === "jpeg" ? 3 : 8);
          pendingKind = "";
          continue;
        }

        const imgBytes = rawBuf.slice(pickStart, endPos);
        rawBuf = rawBuf.slice(endPos);
        setBuf(rawBuf);
        const ext = pickKind === "jpeg" ? "jpg" : "png";
        const mime = pickKind === "jpeg" ? "image/jpeg" : "image/png";
        const fname = `${sourceLabel.toLowerCase().replace(/[^a-z0-9]+/g, "_")}_${Date.now()}.${ext}`;
        const added = Number(addPages([{ file: new File([imgBytes], fname, { type: mime }), source: sourceLabel }]) || 0);
        streamImagesImported += added;
      }

      if (pendingKind && rawBuf.length >= MAX_STREAM_BUFFER) {
        clear();
      }
      updateStreamUi();
    }

    return { append, flush, clear };
  }

  function renderTextBufferToPage(text, sourceLabel) {
    const clean = (text || "").trim();
    if (!clean) return;
    const width = 1240;
    const height = 1754;
    const margin = 84;
    const canvas = document.createElement("canvas");
    canvas.width = width;
    canvas.height = height;
    const ctx = canvas.getContext("2d");
    ctx.fillStyle = "#ffffff";
    ctx.fillRect(0, 0, width, height);

    ctx.fillStyle = "#1c2421";
    ctx.font = "600 28px Georgia, serif";
    ctx.fillText(`Imported scan (${sourceLabel})`, margin, margin + 12);
    ctx.fillStyle = "#5b6761";
    ctx.font = "400 18px system-ui, sans-serif";
    ctx.fillText(new Date().toLocaleString(), margin, margin + 42);

    ctx.strokeStyle = "#d8dfd9";
    ctx.lineWidth = 2;
    ctx.beginPath();
    ctx.moveTo(margin, margin + 62);
    ctx.lineTo(width - margin, margin + 62);
    ctx.stroke();

    ctx.fillStyle = "#1f2623";
    ctx.font = "400 24px Consolas, 'Courier New', monospace";
    const lineHeight = 36;
    const maxWidth = width - margin * 2;
    let y = margin + 110;

    const paragraphs = clean.split(/\r?\n/);
    for (const para of paragraphs) {
      if (y > height - margin) break;
      const words = para.split(" ");
      let line = "";
      for (const word of words) {
        const test = line ? `${line} ${word}` : word;
        if (ctx.measureText(test).width > maxWidth) {
          if (line) {
            ctx.fillText(line, margin, y);
            line = "";
            y += lineHeight;
            if (y > height - margin) break;
          }
          if (ctx.measureText(word).width > maxWidth) {
            let chunk = "";
            for (const ch of word) {
              const tChunk = chunk + ch;
              if (ctx.measureText(tChunk).width > maxWidth && chunk) {
                ctx.fillText(chunk, margin, y);
                chunk = ch;
                y += lineHeight;
                if (y > height - margin) break;
              } else {
                chunk = tChunk;
              }
            }
            line = chunk;
          } else {
            line = word;
          }
        } else {
          line = test;
        }
      }
      if (y <= height - margin) {
        ctx.fillText(line, margin, y);
        y += lineHeight;
      }
    }

    canvas.toBlob((blob) => {
      if (!blob) return;
      const fname = `imported_text_${Date.now()}.png`;
      addPages([{ file: new File([blob], fname, { type: "image/png" }), source: sourceLabel }]);
    }, "image/png");
  }

  if (scanStreamClearBtn) {
    scanStreamClearBtn.addEventListener("click", () => clearStreamBuffer());
  }
  if (scanStreamToPageBtn) {
    scanStreamToPageBtn.addEventListener("click", () => {
      renderTextBufferToPage(streamTextBuffer, streamSourceLabel);
    });
  }

  // --- WEB BLUETOOTH (BLE GATT) ---
  const BT_OPTIONAL_SERVICES = [
    0x180a, // Device Information
    0x180f, // Battery
    "6e400001-b5a3-f393-e0a9-e50e24dcca9e", // Nordic UART
    "0000ffe0-0000-1000-8000-00805f9b34fb", // HM-10 / BLE serial
    "0000fff0-0000-1000-8000-00805f9b34fb", // Common portable BLE device
    "49535343-fe7d-4ae5-8fa9-9fafd205e455", // ISSC transparent UART
    "000018f0-0000-1000-8000-00805f9b34fb", // Portable printer/scanner GATT
  ];

  function onBtCharChanged(evt) {
    const val = evt.target.value;
    if (val && streamDecoder) {
      streamDecoder.append(new Uint8Array(val.buffer, val.byteOffset, val.byteLength));
    }
  }

  function disconnectBluetooth() {
    btNotifyChars.forEach((ch) => {
      try { ch.removeEventListener("characteristicvaluechanged", onBtCharChanged); } catch {}
      try { ch.stopNotifications(); } catch {}
    });
    btNotifyChars = [];
    if (btDevice && btDevice.gatt && btDevice.gatt.connected) {
      try { btDevice.gatt.disconnect(); } catch {}
    }
    btServer = null;
    btDevice = null;
    if (scanBtMeta) {
      scanBtMeta.textContent = "";
      scanBtMeta.classList.add("hidden");
    }
    setPill(scanBtBadge, "Disconnected", "");
    if (scanBtStatus) scanBtStatus.textContent = "Ready to pair a Bluetooth Low Energy device";
    if (scanBtDisconnectBtn) scanBtDisconnectBtn.classList.add("hidden");
    if (scanBtConnectBtn) scanBtConnectBtn.classList.remove("hidden");
  }

  if (scanBtConnectBtn) {
    if (!navigator.bluetooth) {
      setPill(scanBtBadge, "Not supported", "warn");
      if (scanBtStatus) scanBtStatus.textContent = "Web Bluetooth requires Chrome, Edge, or Opera over HTTPS/localhost";
    }
    scanBtConnectBtn.addEventListener("click", async () => {
      clearErr();
      if (!navigator.bluetooth) {
        showErr("Direct Bluetooth is unavailable in this browser. Use Chrome/Edge on HTTPS or import via Folder Watch / Scanner machine.");
        return;
      }
      setPill(scanBtBadge, "Pairing...", "busy");
      if (scanBtStatus) scanBtStatus.textContent = "Select a Bluetooth scanner in the browser prompt...";
      try {
        const dev = await navigator.bluetooth.requestDevice({
          acceptAllDevices: true,
          optionalServices: BT_OPTIONAL_SERVICES,
        });
        btDevice = dev;
        dev.addEventListener("gattserverdisconnected", () => {
          if (btDevice !== dev) return;
          const dname = dev.name || "Bluetooth device";
          disconnectBluetooth();
          setPill(scanBtBadge, "Disconnected", "warn");
          if (scanBtStatus) scanBtStatus.textContent = `${dname} disconnected`;
        }, { once: true });

        const server = await dev.gatt.connect();
        btServer = server;
        const lines = [`Device: ${dev.name || "Unnamed BLE device"}`];
        const td = new TextDecoder("utf-8", { fatal: false });

        try {
          const infoSvc = await server.getPrimaryService(0x180a);
          try {
            const mfrVal = await (await infoSvc.getCharacteristic(0x2a29)).readValue();
            lines.push(`Manufacturer: ${td.decode(mfrVal)}`);
          } catch {}
          try {
            const mdlVal = await (await infoSvc.getCharacteristic(0x2a24)).readValue();
            lines.push(`Model: ${td.decode(mdlVal)}`);
          } catch {}
        } catch {}

        try {
          const battSvc = await server.getPrimaryService(0x180f);
          const battVal = await (await battSvc.getCharacteristic(0x2a19)).readValue();
          lines.push(`Battery: ${battVal.getUint8(0)}%`);
        } catch {}

        streamSourceLabel = "Bluetooth";
        streamDecoder = createStreamDecoder("Bluetooth");
        btNotifyChars = [];

        let subscribedCount = 0;
        try {
          const svcs = await server.getPrimaryServices();
          for (const svc of svcs) {
            try {
              const chars = await svc.getCharacteristics();
              for (const ch of chars) {
                if (ch.properties.notify || ch.properties.indicate) {
                  try {
                    await ch.startNotifications();
                    ch.addEventListener("characteristicvaluechanged", onBtCharChanged);
                    btNotifyChars.push(ch);
                    subscribedCount += 1;
                  } catch {}
                }
              }
            } catch {}
          }
        } catch {}

        lines.push(
          subscribedCount > 0
            ? `Listening on ${subscribedCount} live data stream${subscribedCount === 1 ? "" : "s"}`
            : "Connected, but no BLE data stream was exposed. If this is a Classic Bluetooth scanner, try Serial / COM or Scanner machine."
        );
        if (scanBtMeta) {
          scanBtMeta.textContent = lines.join("\n");
          scanBtMeta.classList.remove("hidden");
        }
        setPill(scanBtBadge, subscribedCount > 0 ? "Listening" : "Connected", subscribedCount > 0 ? "ok" : "warn");
        if (scanBtStatus) scanBtStatus.textContent = dev.name || "Bluetooth device connected";
        if (scanBtDisconnectBtn) scanBtDisconnectBtn.classList.remove("hidden");
        if (scanBtConnectBtn) scanBtConnectBtn.classList.add("hidden");
        if (subscribedCount > 0) updateStreamUi();
      } catch (err) {
        if (err && err.name === "NotFoundError") {
          setPill(scanBtBadge, "Cancelled", "");
          if (scanBtStatus) scanBtStatus.textContent = "Ready to pair a Bluetooth Low Energy device";
          return;
        }
        setPill(scanBtBadge, "Error", "warn");
        if (scanBtStatus) scanBtStatus.textContent = err?.message || "Could not connect to Bluetooth device.";
      }
    });
  }
  if (scanBtDisconnectBtn) {
    scanBtDisconnectBtn.addEventListener("click", () => disconnectBluetooth());
  }

  // --- WEBUSB RECOGNITION & HOT-PLUG ---
  function describeUsbClass(cls, sub, proto) {
    if (cls === 0x06) return "Still Image / PTP Scanner or Camera";
    if (cls === 0x07 && sub === 0x01 && proto === 0x04) return "IPP-USB / AirScan Scanner";
    if (cls === 0x07) return "Printer / MFP Interface";
    if (cls === 0x08) return "USB Mass Storage (SD card / drive)";
    if (cls === 0x0e) return "USB Camera / Document Camera (UVC)";
    if (cls === 0x02 || cls === 0x0a) return "USB Serial (CDC)";
    if (cls === 0xff) return "Vendor-specific device interface";
    return `USB Class 0x${cls.toString(16).padStart(2, "0")}`;
  }

  function renderUsbDetails(dev, extraNote = "") {
    const vid = `0x${dev.vendorId.toString(16).padStart(4, "0")}`;
    const pid = `0x${dev.productId.toString(16).padStart(4, "0")}`;
    const lines = [
      `Device: ${dev.productName || "USB Device"}`,
      dev.manufacturerName ? `Manufacturer: ${dev.manufacturerName}` : "",
      `ID: ${vid}:${pid}`,
    ].filter(Boolean);

    const classes = new Set();
    let hasCamera = false;
    let hasStorage = false;
    let hasPrinter = false;
    let hasSerial = false;
    if (dev.configuration && Array.isArray(dev.configuration.interfaces)) {
      dev.configuration.interfaces.forEach((iface) => {
        (iface.alternates || []).forEach((alt) => {
          classes.add(describeUsbClass(alt.interfaceClass, alt.interfaceSubclass, alt.interfaceProtocol));
          if (alt.interfaceClass === 0x0e) hasCamera = true;
          if (alt.interfaceClass === 0x08) hasStorage = true;
          if (alt.interfaceClass === 0x07) hasPrinter = true;
          if (alt.interfaceClass === 0x02 || alt.interfaceClass === 0x0a) hasSerial = true;
        });
      });
    }
    if (classes.size > 0) {
      lines.push(`Interfaces: ${Array.from(classes).join(", ")}`);
    }
    if (extraNote) {
      lines.push(extraNote);
    } else if (hasCamera) {
      lines.push("Tip: Switch to the Camera tab to capture live pages from this USB camera.");
    } else if (hasStorage) {
      lines.push("Tip: Switch to Import / Folder and watch this scanner's folder or SD drive.");
    } else if (hasPrinter) {
      lines.push("Tip: OS printer/scanner drivers work best in the Scanner machine tab.");
    } else if (hasSerial) {
      lines.push("Tip: Try Serial / Bluetooth COM to read live scan bytes from this device.");
    }
    if (scanUsbMeta) {
      scanUsbMeta.textContent = lines.join("\n");
      scanUsbMeta.classList.remove("hidden");
    }
  }

  async function disconnectUsb() {
    if (usbDevice && usbDevice.opened) {
      try { await usbDevice.close(); } catch {}
    }
    usbDevice = null;
    if (scanUsbMeta) {
      scanUsbMeta.textContent = "";
      scanUsbMeta.classList.add("hidden");
    }
    setPill(scanUsbBadge, "Disconnected", "");
    if (scanUsbStatus) scanUsbStatus.textContent = "Plug in a USB scanner and click connect";
    if (scanUsbDisconnectBtn) scanUsbDisconnectBtn.classList.add("hidden");
    if (scanUsbConnectBtn) scanUsbConnectBtn.classList.remove("hidden");
  }

  if (scanUsbConnectBtn) {
    if (!navigator.usb) {
      setPill(scanUsbBadge, "Not supported", "warn");
      if (scanUsbStatus) scanUsbStatus.textContent = "WebUSB requires Chrome, Edge, or Opera over HTTPS/localhost";
    } else {
      navigator.usb.addEventListener("connect", (ev) => {
        usbDevice = ev.device;
        setPill(scanUsbBadge, "Plugged in", "ok");
        if (scanUsbStatus) scanUsbStatus.textContent = `${ev.device.productName || "USB device"} connected`;
        if (scanUsbDisconnectBtn) scanUsbDisconnectBtn.classList.remove("hidden");
        if (scanUsbConnectBtn) scanUsbConnectBtn.classList.add("hidden");
        renderUsbDetails(ev.device);
      });
      navigator.usb.addEventListener("disconnect", (ev) => {
        if (usbDevice && ev.device === usbDevice) {
          usbDevice = null;
          if (scanUsbMeta) {
            scanUsbMeta.textContent = "";
            scanUsbMeta.classList.add("hidden");
          }
          setPill(scanUsbBadge, "Unplugged", "warn");
          if (scanUsbStatus) scanUsbStatus.textContent = "USB device was disconnected";
          if (scanUsbDisconnectBtn) scanUsbDisconnectBtn.classList.add("hidden");
          if (scanUsbConnectBtn) scanUsbConnectBtn.classList.remove("hidden");
        }
      });
    }

    scanUsbConnectBtn.addEventListener("click", async () => {
      clearErr();
      if (!navigator.usb) {
        showErr("WebUSB is unavailable in this browser. Use Scanner machine, Camera, or Import / Folder.");
        return;
      }
      setPill(scanUsbBadge, "Selecting...", "busy");
      try {
        const dev = await navigator.usb.requestDevice({ filters: [] });
        usbDevice = dev;
        let note = "";
        try {
          await dev.open();
          if (!dev.configuration && dev.configurations && dev.configurations.length > 0) {
            await dev.selectConfiguration(dev.configurations[0].configurationValue);
          }
          setPill(scanUsbBadge, "Recognized", "ok");
          note = "Device opened in browser. If your scanner uses vendor OS drivers (HP/Canon/Epson/Brother), switch to the Scanner machine tab to run flatbed/ADF scans.";
        } catch (openErr) {
          setPill(scanUsbBadge, "OS-managed", "warn");
          note = "Your OS driver currently manages this USB scanner (normal for printer/scanners and SD drives). Use Scanner machine (WIA/SANE) or Import / Folder to scan directly.";
        }
        renderUsbDetails(dev, note);
        if (scanUsbStatus) scanUsbStatus.textContent = dev.productName || "USB device recognized";
        if (scanUsbDisconnectBtn) scanUsbDisconnectBtn.classList.remove("hidden");
        if (scanUsbConnectBtn) scanUsbConnectBtn.classList.add("hidden");
      } catch (err) {
        if (err && err.name === "NotFoundError") {
          setPill(scanUsbBadge, "Cancelled", "");
          if (scanUsbStatus) scanUsbStatus.textContent = "Plug in a USB scanner and click connect";
          return;
        }
        setPill(scanUsbBadge, "Error", "warn");
        if (scanUsbStatus) scanUsbStatus.textContent = err?.message || "Could not recognize USB device.";
      }
    });
  }
  if (scanUsbDisconnectBtn) {
    scanUsbDisconnectBtn.addEventListener("click", () => disconnectUsb());
  }

  // --- WEB SERIAL (CLASSIC BLUETOOTH SPP / USB-SERIAL) ---
  async function disconnectSerial() {
    serialKeepReading = false;
    if (serialReader) {
      try { await serialReader.cancel(); } catch {}
      try { serialReader.releaseLock(); } catch {}
      serialReader = null;
    }
    if (serialPort) {
      try { await serialPort.close(); } catch {}
      serialPort = null;
    }
    if (scanSerMeta) {
      scanSerMeta.textContent = "";
      scanSerMeta.classList.add("hidden");
    }
    setPill(scanSerBadge, "Disconnected", "");
    if (scanSerStatus) scanSerStatus.textContent = "For paired Classic Bluetooth SPP or USB-serial scanners";
    if (scanSerDisconnectBtn) scanSerDisconnectBtn.classList.add("hidden");
    if (scanSerConnectBtn) scanSerConnectBtn.classList.remove("hidden");
  }

  if (scanSerConnectBtn) {
    if (!navigator.serial) {
      setPill(scanSerBadge, "Not supported", "warn");
      if (scanSerStatus) scanSerStatus.textContent = "Web Serial requires Chrome, Edge, or Opera over HTTPS/localhost";
    }
    scanSerConnectBtn.addEventListener("click", async () => {
      clearErr();
      if (!navigator.serial) {
        showErr("Web Serial is unavailable in this browser. Use Import / Folder or Scanner machine.");
        return;
      }
      setPill(scanSerBadge, "Selecting...", "busy");
      try {
        const port = await navigator.serial.requestPort();
        const baudRate = scanSerBaudSelect ? Number(scanSerBaudSelect.value) || 115200 : 115200;
        await port.open({ baudRate });
        serialPort = port;
        serialKeepReading = true;
        const info = typeof port.getInfo === "function" ? port.getInfo() : {};
        const metaLines = [`Baud rate: ${baudRate}`];
        if (info.usbVendorId) {
          metaLines.push(`USB ID: 0x${info.usbVendorId.toString(16).padStart(4, "0")}:0x${(info.usbProductId || 0).toString(16).padStart(4, "0")}`);
        }
        if (info.bluetoothServiceClassId) {
          metaLines.push(`Bluetooth SPP: ${info.bluetoothServiceClassId}`);
        }
        if (scanSerMeta) {
          scanSerMeta.textContent = metaLines.join("\n");
          scanSerMeta.classList.remove("hidden");
        }
        streamSourceLabel = "Serial";
        streamDecoder = createStreamDecoder("Serial");
        updateStreamUi();

        setPill(scanSerBadge, "Listening", "ok");
        if (scanSerStatus) scanSerStatus.textContent = "Port open — scan on your device to import";
        if (scanSerDisconnectBtn) scanSerDisconnectBtn.classList.remove("hidden");
        if (scanSerConnectBtn) scanSerConnectBtn.classList.add("hidden");

        (async () => {
          while (serialPort && serialPort.readable && serialKeepReading) {
            serialReader = serialPort.readable.getReader();
            try {
              while (serialKeepReading) {
                const { value, done } = await serialReader.read();
                if (done) break;
                if (value && streamDecoder) streamDecoder.append(value);
              }
            } catch {
              break;
            } finally {
              try { serialReader.releaseLock(); } catch {}
              serialReader = null;
            }
          }
          if (serialKeepReading) {
            disconnectSerial();
          }
        })();
      } catch (err) {
        if (err && err.name === "NotFoundError") {
          setPill(scanSerBadge, "Cancelled", "");
          return;
        }
        setPill(scanSerBadge, "Error", "warn");
        if (scanSerStatus) scanSerStatus.textContent = err?.message || "Could not open serial port.";
      }
    });
  }
  if (scanSerDisconnectBtn) {
    scanSerDisconnectBtn.addEventListener("click", () => disconnectSerial());
  }

  // --- WATCH SCANNER FOLDER (File System Access API) ---
  function isIgnoredScanFile(name) {
    const lower = (name || "").toLowerCase();
    if (!lower || lower.startsWith(".") || lower.startsWith("~$")) return true;
    return lower.endsWith(".tmp") || lower.endsWith(".part") || lower.endsWith(".crdownload") || lower.endsWith(".download");
  }

  const folderPendingSizes = new Map();
  async function scanWatchedFolderOnce() {
    if (!folderHandle) return;
    const handleSnap = folderHandle;
    const newlyFound = [];
    try {
      for await (const entry of handleSnap.values()) {
        if (entry.kind !== "file" || isIgnoredScanFile(entry.name)) continue;
        if (!SCAN_EXTS.has(getExt(entry.name))) continue;
        try {
          const f = await entry.getFile();
          if (!f || f.size === 0) continue;
          const sig = `${f.size}|${f.lastModified}`;
          const prevSig = folderPendingSizes.get(entry.name);
          if (prevSig !== sig) {
            folderPendingSizes.set(entry.name, sig);
            continue;
          }
          const key = `${entry.name}|${sig}`;
          if (folderSeenKeys.has(key)) continue;
          folderSeenKeys.add(key);
          newlyFound.push({ file: f, source: "Folder" });
        } catch {}
      }
      if (folderHandle !== handleSnap) return;
      if (newlyFound.length > 0) {
        newlyFound.sort((a, b) => a.file.lastModified - b.file.lastModified);
        addPages(newlyFound);
        if (scanFolderStatus) {
          scanFolderStatus.textContent = `Watching "${handleSnap.name}" — imported ${newlyFound.length} new file${newlyFound.length === 1 ? "" : "s"}`;
        }
      }
    } catch {
      stopFolderWatch();
      if (scanFolderStatus) scanFolderStatus.textContent = "Folder access ended. Click Watch folder to link it again.";
    }
  }

  function stopFolderWatch() {
    if (folderTimer) {
      clearInterval(folderTimer);
      folderTimer = null;
    }
    folderPendingSizes.clear();
    folderHandle = null;
    setPill(scanFolderBadge, "Off", "");
    if (scanFolderCheckBtn) scanFolderCheckBtn.classList.add("hidden");
    if (scanFolderStopBtn) scanFolderStopBtn.classList.add("hidden");
    if (scanFolderPickBtn) scanFolderPickBtn.classList.remove("hidden");
  }

  if (scanFolderPickBtn) {
    if (!("showDirectoryPicker" in window)) {
      setPill(scanFolderBadge, "Chrome/Edge", "warn");
    }
    scanFolderPickBtn.addEventListener("click", async () => {
      clearErr();
      if (!("showDirectoryPicker" in window)) {
        showErr("Folder watching requires Chrome or Edge on desktop. You can drag and drop or choose files below instead.");
        return;
      }
      try {
        const handle = await window.showDirectoryPicker({ mode: "read" });
        folderHandle = handle;
        folderSeenKeys.clear();
        setPill(scanFolderBadge, "Watching", "ok");
        if (scanFolderStatus) scanFolderStatus.textContent = `Watching "${handle.name}" for new scans every 3 seconds...`;
        if (scanFolderCheckBtn) scanFolderCheckBtn.classList.remove("hidden");
        if (scanFolderStopBtn) scanFolderStopBtn.classList.remove("hidden");
        if (scanFolderPickBtn) scanFolderPickBtn.classList.add("hidden");
        await scanWatchedFolderOnce();
        if (folderHandle === handle) {
          folderTimer = setInterval(scanWatchedFolderOnce, 3000);
        }
      } catch (err) {
        if (err && err.name === "AbortError") return;
        showErr(err?.message || "Could not open folder for watching.");
      }
    });
  }
  if (scanFolderCheckBtn) scanFolderCheckBtn.addEventListener("click", () => scanWatchedFolderOnce());
  if (scanFolderStopBtn) {
    scanFolderStopBtn.addEventListener("click", () => {
      stopFolderWatch();
      if (scanFolderStatus) scanFolderStatus.textContent = "Link your scanner's output folder, SD card, or Bluetooth downloads folder";
    });
  }

  // --- DRAG & DROP, FILE PICKER, CLIPBOARD PASTE ---
  if (scanImportInput && scanImportInput !== scanFileInput) {
    scanImportInput.addEventListener("change", () => {
      clearErr();
      const files = Array.from(scanImportInput.files || []).map((f) => ({ file: f, source: "Import" }));
      scanImportInput.value = "";
      addPages(files);
    });
  }
  if (scanImportPickBtn && scanImportInput) {
    scanImportPickBtn.addEventListener("click", (e) => {
      e.stopPropagation();
      scanImportInput.click();
    });
  }
  if (scanImportDropZone) {
    scanImportDropZone.addEventListener("click", (e) => {
      if (e.target.closest("button")) return;
      if (scanImportInput) scanImportInput.click();
    });
    scanImportDropZone.addEventListener("keydown", (e) => {
      if (e.target.closest("button")) return;
      if (e.key === "Enter" || e.key === " ") {
        e.preventDefault();
        if (scanImportInput) scanImportInput.click();
      }
    });
    ["dragenter", "dragover"].forEach((ev) => {
      scanImportDropZone.addEventListener(ev, (e) => {
        e.preventDefault();
        scanImportDropZone.classList.add("drag-over");
      });
    });
    ["dragleave", "drop"].forEach((ev) => {
      scanImportDropZone.addEventListener(ev, (e) => {
        e.preventDefault();
        scanImportDropZone.classList.remove("drag-over");
      });
    });
    scanImportDropZone.addEventListener("drop", (e) => {
      clearErr();
      const files = Array.from((e.dataTransfer && e.dataTransfer.files) || []).map((f) => ({
        file: f,
        source: "Drop",
      }));
      if (files.length > 0) addPages(files);
    });
  }

  function importClipboardItems(items) {
    const found = [];
    for (const item of items || []) {
      if (item.kind === "file") {
        const f = item.getAsFile();
        if (f) {
          const ext = getExt(f.name) || (f.type === "image/png" ? "png" : f.type === "image/jpeg" ? "jpg" : "");
          const safeName = f.name && f.name.includes(".") ? f.name : `clipboard_${Date.now()}.${ext || "png"}`;
          found.push({ file: new File([f], safeName, { type: f.type || "image/png" }), source: "Clipboard" });
        }
      }
    }
    return addPages(found);
  }

  if (scanPasteBtn) {
    scanPasteBtn.addEventListener("click", async (e) => {
      e.stopPropagation();
      clearErr();
      if (!navigator.clipboard || !navigator.clipboard.read) {
        showErr("Press Ctrl+V while on this tab to paste a scanned image from your clipboard.");
        return;
      }
      try {
        const clipItems = await navigator.clipboard.read();
        const files = [];
        for (const ci of clipItems) {
          for (const type of ci.types) {
            if (type === "image/png" || type === "image/jpeg" || type === "image/webp" || type === "image/bmp") {
              const blob = await ci.getType(type);
              const ext = type.split("/")[1].replace("jpeg", "jpg");
              files.push({
                file: new File([blob], `clipboard_${Date.now()}_${files.length + 1}.${ext}`, { type }),
                source: "Clipboard",
              });
            }
          }
        }
        if (files.length === 0) {
          showErr("No image found on your clipboard yet.");
          return;
        }
        addPages(files);
      } catch {
        showErr("Clipboard permission denied. You can also press Ctrl+V on this page.");
      }
    });
  }

  document.addEventListener("paste", (e) => {
    const b = bridge();
    if (!b || !b.isScanMode || !b.isScanMode()) return;
    if (e.target && (e.target.tagName === "INPUT" || e.target.tagName === "TEXTAREA")) return;
    const items = e.clipboardData && e.clipboardData.items;
    if (items && importClipboardItems(items) > 0) {
      e.preventDefault();
    }
  });

  window.addEventListener("pagehide", () => {
    stopFolderWatch();
    disconnectBluetooth();
    disconnectSerial();
    disconnectUsb();
  });

  window.LFCScanner = {
    refreshCameras,
    onModeChange: (nextMode) => {
      if (nextMode === "scan") {
        refreshCameras();
        if (activeSource === "hardware" && !hwCheckedOnce) {
          detectHardwareBridge();
        }
      }
    },
  };
})();
