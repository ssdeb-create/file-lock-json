(() => {
  const bridge = () => window.LFCAppBridge;
  const directUrl = (p) => (bridge()?.directUrl ? bridge().directUrl(p) : p);
  const fmtBytes = (n) => {
    if (!Number.isFinite(n) || n <= 0) return "—";
    if (bridge()?.fmtBytes) return bridge().fmtBytes(n);
    const units = ["B", "KB", "MB", "GB"];
    let val = n;
    let idx = 0;
    while (val >= 1024 && idx < units.length - 1) {
      val /= 1024;
      idx += 1;
    }
    return `${val.toFixed(idx === 0 ? 0 : 1)} ${units[idx]}`;
  };
  const fmtTime = (epochSec) => {
    if (!epochSec) return "—";
    if (bridge()?.fmtDateTime) return bridge().fmtDateTime(epochSec);
    try {
      return new Date(epochSec * 1000).toLocaleString();
    } catch {
      return "—";
    }
  };

  const MACOS_RE = /\b(mac|macos|osx|darwin|apple|ios)\b/i;
  const PC_PRESET_FOLDERS = ["AUTO_DOCUMENTS", "AUTO_PICTURES", "AUTO_DOWNLOADS"];
  const DEFAULT_SETTINGS = {
    enabled: false,
    scheduleMode: "daily",
    scheduleTime: "23:45",
    intervalHours: 24,
    daysOfWeek: [0, 1, 2, 3, 4, 5, 6],
    useMcp: true,
    mcpSortUseOcr: true,
    mcpSortUseAi: false,
    remoteRootFolder: "DailyBackup",
    folderLayout: "domain/date",
    dateMatchMode: "Both",
    maxFileSizeMB: 500,
    sourceFolders: [...PC_PRESET_FOLDERS],
    mobileCategories: ["photos", "documents", "downloads"],
    platformOverrides: {
      pc: { excludeDirs: [], excludeFilePatterns: [] },
      android: { wifiOnly: true, chargingOnly: false },
    },
  };

  const FALLBACK_DOWNLOADS = [
    {
      target: "windows-11",
      label: "Windows 11 Desktop",
      filename: "filelock-backup-windows-11-x64.zip",
      version: "Pending release",
      size: null,
      sha256: null,
      available: false,
      downloadUrl: "/api/backup/downloads/windows-11",
      releaseUrl: null,
      installNotes: "Extract and run install-windows11.ps1 (requires Windows 11 build 22000+).",
    },
    {
      target: "linux",
      label: "Linux Desktop (x64)",
      filename: "filelock-backup-linux-x64.tar.gz",
      version: "Pending release",
      size: null,
      sha256: null,
      available: false,
      downloadUrl: "/api/backup/downloads/linux",
      releaseUrl: null,
      installNotes: "Extract and run install-linux.sh (uses systemd --user timer or cron).",
    },
    {
      target: "android",
      label: "Android APK",
      filename: "file-lock.apk",
      version: "Available",
      size: null,
      sha256: null,
      available: false,
      downloadUrl: "/api/backup/downloads/android",
      releaseUrl: null,
      installNotes: "Download and install the APK on Android. Grant media permissions when enabling Auto Backup.",
    },
  ];

  // DOM refs
  const pwaInstallBtn = document.getElementById("pwaInstallBtn");
  const openDownloadsBtn = document.getElementById("openDownloadsBtn");
  const publicDownloadsSection = document.getElementById("publicDownloadsSection");
  const publicDownloadsHost = document.getElementById("publicDownloadsHost");
  const workspaceDownloadsHost = document.getElementById("workspaceDownloadsHost");

  const backupRefreshBtn = document.getElementById("backupRefreshBtn");
  const backupGoDownloadsBtn = document.getElementById("backupGoDownloadsBtn");
  const backupGateDownloadsBtn = document.getElementById("backupGateDownloadsBtn");
  const backupSignInBtn = document.getElementById("backupSignInBtn");
  const backupNoticeBox = document.getElementById("backupNoticeBox");
  const backupErrorBox = document.getElementById("backupErrorBox");
  const backupSignedOutCard = document.getElementById("backupSignedOutCard");
  const backupSignedInBody = document.getElementById("backupSignedInBody");

  const backupDriveBadge = document.getElementById("backupDriveBadge");
  const backupDriveConnectBtn = document.getElementById("backupDriveConnectBtn");
  const backupDriveDisconnectBtn = document.getElementById("backupDriveDisconnectBtn");
  const backupDriveMismatchAlert = document.getElementById("backupDriveMismatchAlert");
  const backupExpectedEmail = document.getElementById("backupExpectedEmail");
  const backupDriveEmail = document.getElementById("backupDriveEmail");
  const backupDriveExpiry = document.getElementById("backupDriveExpiry");
  const backupDriveHint = document.getElementById("backupDriveHint");

  const backupSettingsForm = document.getElementById("backupSettingsForm");
  const backupDirtyBadge = document.getElementById("backupDirtyBadge");
  const backupDiscardBtn = document.getElementById("backupDiscardBtn");
  const backupSaveTopBtn = document.getElementById("backupSaveTopBtn");
  const backupSaveBtn = document.getElementById("backupSaveBtn");
  const backupSavedStatus = document.getElementById("backupSavedStatus");

  const backupEnabledToggle = document.getElementById("backupEnabledToggle");
  const backupMcpBox = document.getElementById("backupMcpBox");
  const backupUseMcpToggle = document.getElementById("backupUseMcpToggle");
  const backupMcpStateBadge = document.getElementById("backupMcpStateBadge");
  const backupMcpDesc = document.getElementById("backupMcpDesc");
  const backupMcpSubOpts = document.getElementById("backupMcpSubOpts");
  const backupMcpOcrToggle = document.getElementById("backupMcpOcrToggle");
  const backupMcpAiToggle = document.getElementById("backupMcpAiToggle");
  const backupLayoutPreview = document.getElementById("backupLayoutPreview");

  const backupSchedBtns = document.querySelectorAll(".backup-mode-tabs .sub-tab-btn[data-bsched]");
  const backupTimeField = document.getElementById("backupTimeField");
  const backupScheduleTime = document.getElementById("backupScheduleTime");
  const backupIntervalField = document.getElementById("backupIntervalField");
  const backupIntervalHours = document.getElementById("backupIntervalHours");
  const backupDaysWrap = document.getElementById("backupDaysWrap");
  const backupDayBtns = document.querySelectorAll(".backup-day-btn[data-bday]");

  const backupPcPresetBoxes = document.querySelectorAll(".backup-pc-preset");
  const backupCustomPathInput = document.getElementById("backupCustomPathInput");
  const backupAddPathBtn = document.getElementById("backupAddPathBtn");
  const backupCustomPathsList = document.getElementById("backupCustomPathsList");
  const backupAndroidCatBoxes = document.querySelectorAll(".backup-android-cat");
  const backupWifiOnlyToggle = document.getElementById("backupWifiOnlyToggle");
  const backupChargingOnlyToggle = document.getElementById("backupChargingOnlyToggle");

  const backupDateMatchMode = document.getElementById("backupDateMatchMode");
  const backupMaxFileSizeMB = document.getElementById("backupMaxFileSizeMB");
  const backupRemoteRootFolder = document.getElementById("backupRemoteRootFolder");

  const backupBackendUrlInput = document.getElementById("backupBackendUrlInput");
  const backupCopyBackendUrlBtn = document.getElementById("backupCopyBackendUrlBtn");
  const backupPairForm = document.getElementById("backupPairForm");
  const backupPairLabelInput = document.getElementById("backupPairLabelInput");
  const backupPairDeviceSelect = document.getElementById("backupPairDeviceSelect");
  const backupCreateTokenBtn = document.getElementById("backupCreateTokenBtn");
  const backupNewTokenBox = document.getElementById("backupNewTokenBox");
  const backupNewTokenInput = document.getElementById("backupNewTokenInput");
  const backupCopyTokenBtn = document.getElementById("backupCopyTokenBtn");
  const backupCopyCmdBtn = document.getElementById("backupCopyCmdBtn");
  const backupPairCmdPreview = document.getElementById("backupPairCmdPreview");
  const backupTokensList = document.getElementById("backupTokensList");

  const backupRunsRefreshBtn = document.getElementById("backupRunsRefreshBtn");
  const backupAndroidBridgeCard = document.getElementById("backupAndroidBridgeCard");
  const backupAndroidBridgeState = document.getElementById("backupAndroidBridgeState");
  const backupAndroidRunNowBtn = document.getElementById("backupAndroidRunNowBtn");
  const backupAndroidNativeBtn = document.getElementById("backupAndroidNativeBtn");
  const backupAndroidPermsBtn = document.getElementById("backupAndroidPermsBtn");
  const backupAndroidFolderBtn = document.getElementById("backupAndroidFolderBtn");
  const backupLatestStrip = document.getElementById("backupLatestStrip");
  const backupRunsEmpty = document.getElementById("backupRunsEmpty");
  const backupRunsTableWrap = document.getElementById("backupRunsTableWrap");
  const backupRunsTbody = document.getElementById("backupRunsTbody");

  // State
  let deferredPrompt = null;
  let isStandalone = false;
  let downloadsCache = null;
  let downloadsExcludedNotice = "Desktop app supports Windows 11 and Linux systems only.";
  let downloadsLoadedAt = 0;

  let savedSettings = structuredClone(DEFAULT_SETTINGS);
  let savedSnapshot = "";
  let currentScheduleMode = "daily";
  let selectedDays = new Set([0, 1, 2, 3, 4, 5, 6]);
  let customPaths = [];
  let pcOverridesExtra = { excludeDirs: [], excludeFilePatterns: [] };
  let driveState = null;
  let pendingQueryBanner = null; // { kind: "notice"|"error", msg: string }
  let pendingTab = null;

  function detectClientOs() {
    const uaDataPlat = (navigator.userAgentData?.platform || "").toLowerCase();
    const ua = (navigator.userAgent || "").toLowerCase();
    const plat = (navigator.platform || "").toLowerCase();
    const combined = `${uaDataPlat} ${ua} ${plat}`;
    if (combined.includes("android")) return { key: "android", label: "Android", supported: true };
    if (combined.includes("iphone") || combined.includes("ipad") || combined.includes("ipod")) {
      return { key: "ios", label: "iOS", supported: false };
    }
    if (combined.includes("mac os") || combined.includes("macintosh") || uaDataPlat === "macos" || plat.startsWith("mac")) {
      return { key: "macos", label: "macOS", supported: false };
    }
    if (combined.includes("win")) return { key: "windows-11", label: "Windows", supported: true };
    if (combined.includes("linux") || combined.includes("x11")) return { key: "linux", label: "Linux", supported: true };
    return { key: "other", label: "Browser", supported: true };
  }

  function isStandaloneMode() {
    return (
      window.matchMedia?.("(display-mode: standalone)").matches ||
      window.navigator.standalone === true
    );
  }

  function showMsg(el, msg) {
    if (!el) return;
    el.textContent = msg;
    el.classList.remove("hidden");
  }

  function hideMsg(el) {
    if (!el) return;
    el.textContent = "";
    el.classList.add("hidden");
  }

  function setNotice(msg) {
    hideMsg(backupErrorBox);
    showMsg(backupNoticeBox, msg);
  }

  function setError(msg) {
    hideMsg(backupNoticeBox);
    showMsg(backupErrorBox, msg);
  }

  function clearAlerts() {
    hideMsg(backupNoticeBox);
    hideMsg(backupErrorBox);
  }

  function backendBaseUrl() {
    const meta = (document.querySelector('meta[name="lfc-backend-url"]')?.content || "").trim().replace(/\/+$/, "");
    return meta || window.location.origin;
  }

  async function api(url, opts = {}) {
    const headers = {
      "X-Requested-With": "LocalFileStudio",
      ...(opts.headers || {}),
    };
    if (opts.body && !(opts.body instanceof FormData) && !headers["Content-Type"]) {
      headers["Content-Type"] = "application/json";
    }
    const res = await fetch(url, { ...opts, headers, cache: "no-store" });
    const data = await res.json().catch(() => ({}));
    return { res, data };
  }

  async function copyText(text, btnEl, okLabel = "Copied!") {
    if (bridge()?.copyText) {
      return bridge().copyText(text, btnEl, okLabel, (msg) => setError(msg));
    }
    try {
      await navigator.clipboard.writeText(text);
      if (btnEl) {
        const orig = btnEl.textContent;
        btnEl.textContent = okLabel;
        setTimeout(() => { btnEl.textContent = orig; }, 1600);
      }
    } catch {
      setError("Clipboard blocked — select and copy manually.");
    }
  }

  // ==================== PWA INSTALL & SERVICE WORKER ====================
  function registerServiceWorker() {
    if (!("serviceWorker" in navigator)) return;
    if (window.location.protocol !== "https:" && !["127.0.0.1", "localhost"].includes(window.location.hostname)) {
      return;
    }
    navigator.serviceWorker
      .register("/sw.js", { scope: "/" })
      .catch(() =>
        navigator.serviceWorker
          .register("/static/sw.js", { scope: "/" })
          .catch(() => {})
      );
  }

  function updatePwaHeaderButton() {
    isStandalone = isStandaloneMode();
    if (!pwaInstallBtn) return;
    const os = detectClientOs();
    if (isStandalone || !os.supported) {
      pwaInstallBtn.classList.add("hidden");
      return;
    }
    if (deferredPrompt) {
      pwaInstallBtn.classList.remove("hidden");
      pwaInstallBtn.textContent = "Install app";
    } else {
      pwaInstallBtn.classList.add("hidden");
    }
  }

  async function triggerPwaInstall() {
    if (!deferredPrompt) return false;
    deferredPrompt.prompt();
    try {
      await deferredPrompt.userChoice;
    } catch {}
    deferredPrompt = null;
    updatePwaHeaderButton();
    renderAllDownloadsHosts();
    return true;
  }

  window.addEventListener("beforeinstallprompt", (ev) => {
    ev.preventDefault();
    deferredPrompt = ev;
    updatePwaHeaderButton();
    renderAllDownloadsHosts();
  });

  window.addEventListener("appinstalled", () => {
    deferredPrompt = null;
    isStandalone = true;
    updatePwaHeaderButton();
    renderAllDownloadsHosts();
  });

  if (pwaInstallBtn) {
    pwaInstallBtn.addEventListener("click", () => {
      triggerPwaInstall();
    });
  }

  if (openDownloadsBtn) {
    openDownloadsBtn.addEventListener("click", () => {
      const signedIn = Boolean(bridge()?.getUser?.());
      const isGuest = Boolean(bridge()?.isGuestMode?.());
      if (!signedIn && !isGuest && publicDownloadsSection) {
        publicDownloadsSection.scrollIntoView({ behavior: "smooth", block: "start" });
        loadDownloads();
      } else if (bridge()?.switchMode) {
        bridge().switchMode("downloads");
      }
    });
  }

  // ==================== DOWNLOADS RENDERING (SHARED) ====================
  function safeExternalUrl(raw) {
    if (!raw || typeof raw !== "string") return "";
    try {
      const u = new URL(raw, window.location.origin);
      if (u.protocol === "https:" || (u.protocol === "http:" && ["127.0.0.1", "localhost"].includes(u.hostname))) {
        return u.toString();
      }
    } catch {}
    return "";
  }

  function platformIconSvg(target) {
    const svg = document.createElementNS("http://www.w3.org/2000/svg", "svg");
    svg.setAttribute("viewBox", "0 0 24 24");
    svg.setAttribute("width", "18");
    svg.setAttribute("height", "18");
    svg.setAttribute("fill", "none");
    svg.setAttribute("stroke", "currentColor");
    svg.setAttribute("stroke-width", "1.9");
    svg.setAttribute("stroke-linecap", "round");
    svg.setAttribute("stroke-linejoin", "round");
    if (target === "windows-11") {
      [[3, 3, 8, 8], [13, 3, 8, 8], [3, 13, 8, 8], [13, 13, 8, 8]].forEach(([x, y, w, h]) => {
        const r = document.createElementNS("http://www.w3.org/2000/svg", "rect");
        r.setAttribute("x", String(x));
        r.setAttribute("y", String(y));
        r.setAttribute("width", String(w));
        r.setAttribute("height", String(h));
        r.setAttribute("rx", "1");
        svg.appendChild(r);
      });
    } else if (target === "linux") {
      const t = document.createElementNS("http://www.w3.org/2000/svg", "polyline");
      t.setAttribute("points", "4 17 10 11 4 5");
      const l = document.createElementNS("http://www.w3.org/2000/svg", "line");
      l.setAttribute("x1", "12");
      l.setAttribute("y1", "19");
      l.setAttribute("x2", "20");
      l.setAttribute("y2", "19");
      svg.appendChild(t);
      svg.appendChild(l);
    } else {
      const r = document.createElementNS("http://www.w3.org/2000/svg", "rect");
      r.setAttribute("x", "5");
      r.setAttribute("y", "2");
      r.setAttribute("width", "14");
      r.setAttribute("height", "20");
      r.setAttribute("rx", "2");
      const l = document.createElementNS("http://www.w3.org/2000/svg", "line");
      l.setAttribute("x1", "12");
      l.setAttribute("y1", "18");
      l.setAttribute("x2", "12.01");
      l.setAttribute("y2", "18");
      svg.appendChild(r);
      svg.appendChild(l);
    }
    return svg;
  }

  function renderDownloadsInto(host) {
    if (!host) return;
    host.replaceChildren();
    const os = detectClientOs();
    const items = (downloadsCache || FALLBACK_DOWNLOADS).filter(
      (d) => d && !MACOS_RE.test(String(d.target || "")) && !MACOS_RE.test(String(d.label || ""))
    );

    // PWA Install Strip
    const pwaCard = document.createElement("section");
    pwaCard.className = "pwa-install-card";
    const pwaCopy = document.createElement("div");
    pwaCopy.className = "pwa-install-copy";

    const pwaTitleRow = document.createElement("div");
    pwaTitleRow.className = "backup-card-title-row";
    const pwaTitle = document.createElement("strong");
    pwaTitle.textContent = "Install File Lock Web App (PWA)";
    const osBadge = document.createElement("span");
    osBadge.className = `scan-status-pill ${os.supported ? "ok" : "warn"}`;
    osBadge.textContent = os.supported ? `Detected: ${os.label}` : `Detected: ${os.label} (browser only)`;
    pwaTitleRow.appendChild(pwaTitle);
    pwaTitleRow.appendChild(osBadge);

    const pwaDesc = document.createElement("p");
    pwaDesc.className = "subtitle-dark mt-4";
    if (!os.supported && os.key === "macos") {
      pwaDesc.textContent =
        "Desktop app is supported on Windows 11 and Linux only. You can continue using File Lock right here in your browser.";
    } else if (!os.supported && os.key === "ios") {
      pwaDesc.textContent =
        "Native Auto Backup apps target Windows 11, Linux, and Android only. You can continue using File Lock in your browser.";
    } else if (isStandalone) {
      pwaDesc.textContent = "File Lock is already installed as an app on this device.";
    } else if (deferredPrompt) {
      pwaDesc.textContent = `Ready to install on ${os.label} for instant app-window access to Tools, Vault, and Auto Backup.`;
    } else {
      pwaDesc.textContent = `Installable on Windows 11, Linux, and Android via Chrome or Edge ("Install File Lock" in your browser menu).`;
    }
    pwaCopy.appendChild(pwaTitleRow);
    pwaCopy.appendChild(pwaDesc);

    const pwaAction = document.createElement("div");
    pwaAction.className = "pwa-install-actions";
    if (isStandalone) {
      const instPill = document.createElement("span");
      instPill.className = "scan-status-pill ok";
      instPill.textContent = "Installed";
      pwaAction.appendChild(instPill);
    } else if (deferredPrompt && os.supported) {
      const instBtn = document.createElement("button");
      instBtn.type = "button";
      instBtn.className = "primary-btn compact-btn";
      instBtn.textContent = "Install File Lock";
      instBtn.addEventListener("click", () => triggerPwaInstall());
      pwaAction.appendChild(instBtn);
    } else if (os.supported) {
      const hintBtn = document.createElement("button");
      hintBtn.type = "button";
      hintBtn.className = "ghost-dark-btn";
      hintBtn.textContent = "How to install";
      hintBtn.addEventListener("click", () => {
        pwaDesc.textContent =
          "Open your browser menu (⋮ in Chrome/Edge) and choose \"Install File Lock\" or \"Apps → Install this site as an app\".";
      });
      pwaAction.appendChild(hintBtn);
    }
    pwaCard.appendChild(pwaCopy);
    pwaCard.appendChild(pwaAction);
    host.appendChild(pwaCard);

    // Gentle OS scope notice for macOS visitors or explicit rule notice
    const scopeNote = document.createElement("p");
    scopeNote.className = "downloads-scope-note";
    scopeNote.textContent = downloadsExcludedNotice || "Desktop app supports Windows 11 and Linux systems only.";
    host.appendChild(scopeNote);

    // Strict 3-card platform grid (Windows 11, Linux, Android APK)
    const grid = document.createElement("div");
    grid.className = "downloads-grid";

    items.forEach((item) => {
      const isRecommended = os.key === item.target;
      const card = document.createElement("article");
      card.className = `download-card${isRecommended ? " recommended" : ""}`;

      const top = document.createElement("div");
      top.className = "download-card-head";
      const iconWrap = document.createElement("span");
      iconWrap.className = `download-os-icon ${item.target}`;
      iconWrap.appendChild(platformIconSvg(item.target));

      const titleCol = document.createElement("div");
      titleCol.className = "download-card-title-col";
      const title = document.createElement("h4");
      title.textContent = item.label || item.target;
      const sub = document.createElement("span");
      sub.className = "download-file-sub";
      sub.textContent = item.filename || "";
      titleCol.appendChild(title);
      titleCol.appendChild(sub);

      const status = document.createElement("span");
      status.className = `scan-status-pill ${item.available ? "ok" : "warn"}`;
      status.textContent = item.available ? "Available" : "Pending build";

      top.appendChild(iconWrap);
      top.appendChild(titleCol);
      top.appendChild(status);
      card.appendChild(top);

      if (isRecommended) {
        const recTag = document.createElement("span");
        recTag.className = "download-rec-tag";
        recTag.textContent = "Recommended for this device";
        card.appendChild(recTag);
      }

      const meta = document.createElement("div");
      meta.className = "download-meta-list";
      const verSpan = document.createElement("span");
      verSpan.textContent = `Version: ${item.version || "—"}`;
      const sizeSpan = document.createElement("span");
      sizeSpan.textContent = `Size: ${fmtBytes(item.size)}`;
      meta.appendChild(verSpan);
      meta.appendChild(sizeSpan);
      card.appendChild(meta);

      if (item.sha256) {
        const shaRow = document.createElement("div");
        shaRow.className = "download-sha-row";
        const shaLbl = document.createElement("span");
        shaLbl.className = "backup-cell-label";
        shaLbl.textContent = "SHA-256";
        const shaCode = document.createElement("code");
        shaCode.className = "download-sha-code";
        shaCode.textContent = `${item.sha256.slice(0, 16)}…${item.sha256.slice(-8)}`;
        shaCode.title = item.sha256;
        const copyBtn = document.createElement("button");
        copyBtn.type = "button";
        copyBtn.className = "text-btn";
        copyBtn.textContent = "Copy";
        copyBtn.addEventListener("click", () => copyText(item.sha256, copyBtn, "Copied"));
        shaRow.appendChild(shaLbl);
        shaRow.appendChild(shaCode);
        shaRow.appendChild(copyBtn);
        card.appendChild(shaRow);
      }

      const notes = document.createElement("p");
      notes.className = "download-install-notes";
      notes.textContent = item.installNotes || "";
      card.appendChild(notes);

      const foot = document.createElement("div");
      foot.className = "download-card-foot";
      const dlTarget = item.available
        ? safeExternalUrl(directUrl(item.downloadUrl || `/api/backup/downloads/${item.target}`))
        : safeExternalUrl(item.releaseUrl || "");

      if (dlTarget) {
        const a = document.createElement("a");
        a.className = "primary-btn compact-btn download-action-link";
        a.href = dlTarget;
        a.rel = "noopener noreferrer";
        if (item.available) a.setAttribute("download", item.filename || "");
        else a.target = "_blank";
        a.textContent = item.available ? `Download ${item.target === "android" ? "APK" : "Package"}` : "Open Release";
        foot.appendChild(a);
      } else {
        const btn = document.createElement("button");
        btn.type = "button";
        btn.className = "ghost-dark-btn";
        btn.disabled = true;
        btn.textContent = "Artifact pending CI release";
        foot.appendChild(btn);
      }
      card.appendChild(foot);
      grid.appendChild(card);
    });

    host.appendChild(grid);
  }

  function renderAllDownloadsHosts() {
    renderDownloadsInto(publicDownloadsHost);
    renderDownloadsInto(workspaceDownloadsHost);
  }

  async function loadDownloads(force = false) {
    if (!force && downloadsCache && Date.now() - downloadsLoadedAt < 60000) {
      renderAllDownloadsHosts();
      return;
    }
    try {
      const res = await fetch("/api/backup/downloads", { method: "GET", cache: "no-store" });
      if (res.ok) {
        const data = await res.json().catch(() => ({}));
        if (Array.isArray(data.downloads)) {
          downloadsCache = data.downloads;
          downloadsLoadedAt = Date.now();
        }
        if (typeof data.excludedNotice === "string" && data.excludedNotice.trim()) {
          downloadsExcludedNotice = data.excludedNotice.trim();
        }
      }
    } catch {}
    renderAllDownloadsHosts();
  }

  // ==================== BACKUP SETTINGS FORM ====================
  function normalizeDays(days) {
    if (!Array.isArray(days)) return [0, 1, 2, 3, 4, 5, 6];
    const out = Array.from(new Set(days.map((d) => Number(d)).filter((d) => Number.isInteger(d) && d >= 0 && d <= 6)));
    out.sort((a, b) => a - b);
    return out;
  }

  function readFormSettings() {
    const presets = [];
    backupPcPresetBoxes.forEach((cb) => {
      if (cb.checked) presets.push(cb.value);
    });
    const sourceFolders = Array.from(new Set([...presets, ...customPaths]));
    const mobileCategories = [];
    backupAndroidCatBoxes.forEach((cb) => {
      if (cb.checked) mobileCategories.push(cb.value);
    });
    const useMcp = Boolean(backupUseMcpToggle?.checked);
    const rootFolder = (backupRemoteRootFolder?.value || "DailyBackup").trim() || "DailyBackup";
    const intervalVal = Math.max(1, Math.min(168, parseInt(backupIntervalHours?.value || "24", 10) || 24));
    const maxMbRaw = parseInt(backupMaxFileSizeMB?.value ?? "500", 10);
    const maxFileSizeMB = Number.isFinite(maxMbRaw) ? Math.max(0, Math.min(5000, maxMbRaw)) : 500;
    return {
      enabled: Boolean(backupEnabledToggle?.checked),
      scheduleMode: currentScheduleMode,
      scheduleTime: (backupScheduleTime?.value || "23:45").slice(0, 5),
      intervalHours: intervalVal,
      daysOfWeek: Array.from(selectedDays).sort((a, b) => a - b),
      useMcp,
      mcpSortUseOcr: Boolean(backupMcpOcrToggle?.checked),
      mcpSortUseAi: Boolean(backupMcpAiToggle?.checked),
      remoteRootFolder: rootFolder,
      folderLayout: useMcp ? "domain/date" : "date",
      dateMatchMode: backupDateMatchMode?.value || "Both",
      maxFileSizeMB,
      sourceFolders,
      mobileCategories,
      platformOverrides: {
        pc: { ...pcOverridesExtra },
        android: {
          wifiOnly: Boolean(backupWifiOnlyToggle?.checked),
          chargingOnly: Boolean(backupChargingOnlyToggle?.checked),
        },
      },
    };
  }

  function snapshotOf(s) {
    return JSON.stringify({
      enabled: Boolean(s.enabled),
      scheduleMode: s.scheduleMode || "daily",
      scheduleTime: (s.scheduleTime || "23:45").slice(0, 5),
      intervalHours: Number(s.intervalHours) || 24,
      daysOfWeek: normalizeDays(s.daysOfWeek),
      useMcp: Boolean(s.useMcp),
      mcpSortUseOcr: Boolean(s.mcpSortUseOcr),
      mcpSortUseAi: Boolean(s.mcpSortUseAi),
      remoteRootFolder: (s.remoteRootFolder || "DailyBackup").trim() || "DailyBackup",
      dateMatchMode: s.dateMatchMode || "Both",
      maxFileSizeMB: Number.isFinite(Number(s.maxFileSizeMB)) ? Number(s.maxFileSizeMB) : 500,
      sourceFolders: Array.isArray(s.sourceFolders) ? s.sourceFolders.map(String) : [],
      mobileCategories: Array.isArray(s.mobileCategories) ? s.mobileCategories.map(String) : [],
      androidWifiOnly: Boolean(s.platformOverrides?.android?.wifiOnly ?? true),
      androidChargingOnly: Boolean(s.platformOverrides?.android?.chargingOnly ?? false),
    });
  }

  function updateMcpVisualState() {
    const on = Boolean(backupUseMcpToggle?.checked);
    const root = (backupRemoteRootFolder?.value || "DailyBackup").trim().replace(/^\/+|\/+$/g, "") || "DailyBackup";
    if (backupMcpBox) backupMcpBox.classList.toggle("mcp-off", !on);
    if (backupMcpStateBadge) {
      backupMcpStateBadge.textContent = on ? "ON" : "OFF";
      backupMcpStateBadge.className = `backup-mcp-pill ${on ? "on" : "off"}`;
    }
    if (backupMcpDesc) {
      backupMcpDesc.replaceChildren();
      if (on) {
        backupMcpDesc.append(
          document.createTextNode("ON: Uses File Lock MCP "),
          makeCode("sort_folder"),
          document.createTextNode(" and organizes files into "),
          makeCode(`${root}/<Domain>/<YYYY-MM-DD>/`),
          document.createTextNode(" + "),
          makeCode("_manifests/"),
          document.createTextNode(".")
        );
      } else {
        backupMcpDesc.append(
          document.createTextNode("OFF: Skips MCP entirely and backs up directly into "),
          makeCode(`${root}/<YYYY-MM-DD>/`),
          document.createTextNode(" + "),
          makeCode("_manifests/"),
          document.createTextNode(".")
        );
      }
    }
    if (backupMcpSubOpts) backupMcpSubOpts.classList.toggle("hidden", !on);
    if (backupLayoutPreview) {
      backupLayoutPreview.textContent = on
        ? `${root}/<Domain>/<YYYY-MM-DD>/  (+ _manifests/)`
        : `${root}/<YYYY-MM-DD>/  (+ _manifests/)`;
    }
  }

  function makeCode(txt) {
    const c = document.createElement("code");
    c.textContent = txt;
    return c;
  }

  function updateScheduleVisibility() {
    backupSchedBtns.forEach((btn) => {
      btn.classList.toggle("active", btn.dataset.bsched === currentScheduleMode);
    });
    if (backupTimeField) backupTimeField.classList.toggle("hidden", currentScheduleMode !== "daily");
    if (backupIntervalField) backupIntervalField.classList.toggle("hidden", currentScheduleMode !== "interval");
    if (backupDaysWrap) backupDaysWrap.classList.toggle("hidden", currentScheduleMode === "manual");
  }

  function renderCustomPaths() {
    if (!backupCustomPathsList) return;
    backupCustomPathsList.replaceChildren();
    customPaths.forEach((p, idx) => {
      const li = document.createElement("li");
      li.className = "backup-path-chip";
      const sp = document.createElement("span");
      sp.textContent = p;
      const rm = document.createElement("button");
      rm.type = "button";
      rm.className = "remove-btn";
      rm.setAttribute("aria-label", `Remove ${p}`);
      rm.textContent = "×";
      rm.addEventListener("click", () => {
        customPaths.splice(idx, 1);
        renderCustomPaths();
        updateDirtyState();
      });
      li.appendChild(sp);
      li.appendChild(rm);
      backupCustomPathsList.appendChild(li);
    });
  }

  function applySettingsToForm(rawSettings) {
    const s = { ...DEFAULT_SETTINGS, ...(rawSettings || {}) };
    savedSettings = structuredClone(s);
    if (backupEnabledToggle) backupEnabledToggle.checked = Boolean(s.enabled);
    if (backupUseMcpToggle) backupUseMcpToggle.checked = Boolean(s.useMcp);
    if (backupMcpOcrToggle) backupMcpOcrToggle.checked = Boolean(s.mcpSortUseOcr);
    if (backupMcpAiToggle) backupMcpAiToggle.checked = Boolean(s.mcpSortUseAi);

    currentScheduleMode = ["daily", "interval", "manual"].includes(s.scheduleMode) ? s.scheduleMode : "daily";
    if (backupScheduleTime) backupScheduleTime.value = (s.scheduleTime || "23:45").slice(0, 5);
    if (backupIntervalHours) backupIntervalHours.value = String(s.intervalHours || 24);
    selectedDays = new Set(normalizeDays(s.daysOfWeek));
    backupDayBtns.forEach((btn) => {
      const d = Number(btn.dataset.bday);
      const active = selectedDays.has(d);
      btn.classList.toggle("active", active);
      btn.setAttribute("aria-pressed", String(active));
    });

    const src = Array.isArray(s.sourceFolders) ? s.sourceFolders.map(String) : [...PC_PRESET_FOLDERS];
    const presetSet = new Set(PC_PRESET_FOLDERS);
    backupPcPresetBoxes.forEach((cb) => {
      cb.checked = src.includes(cb.value);
    });
    customPaths = src.filter((p) => !presetSet.has(p));
    renderCustomPaths();

    const cats = new Set(Array.isArray(s.mobileCategories) ? s.mobileCategories.map((c) => String(c).toLowerCase()) : ["photos", "documents", "downloads"]);
    backupAndroidCatBoxes.forEach((cb) => {
      cb.checked = cats.has(cb.value);
    });

    pcOverridesExtra = {
      excludeDirs: Array.isArray(s.platformOverrides?.pc?.excludeDirs) ? s.platformOverrides.pc.excludeDirs : [],
      excludeFilePatterns: Array.isArray(s.platformOverrides?.pc?.excludeFilePatterns) ? s.platformOverrides.pc.excludeFilePatterns : [],
    };
    if (backupWifiOnlyToggle) backupWifiOnlyToggle.checked = Boolean(s.platformOverrides?.android?.wifiOnly ?? true);
    if (backupChargingOnlyToggle) backupChargingOnlyToggle.checked = Boolean(s.platformOverrides?.android?.chargingOnly ?? false);

    if (backupDateMatchMode) backupDateMatchMode.value = ["Both", "Created", "Modified"].includes(s.dateMatchMode) ? s.dateMatchMode : "Both";
    if (backupMaxFileSizeMB) backupMaxFileSizeMB.value = String(Number.isFinite(Number(s.maxFileSizeMB)) ? Number(s.maxFileSizeMB) : 500);
    if (backupRemoteRootFolder) backupRemoteRootFolder.value = s.remoteRootFolder || "DailyBackup";

    updateScheduleVisibility();
    updateMcpVisualState();
    savedSnapshot = snapshotOf(readFormSettings());
    updateDirtyState();
  }

  function updateDirtyState() {
    const dirty = snapshotOf(readFormSettings()) !== savedSnapshot;
    if (backupDirtyBadge) {
      backupDirtyBadge.textContent = dirty ? "Unsaved changes" : "Synced";
      backupDirtyBadge.className = `scan-status-pill ${dirty ? "warn" : "ok"}`;
    }
    if (backupDiscardBtn) backupDiscardBtn.classList.toggle("hidden", !dirty);
    if (backupSaveTopBtn) backupSaveTopBtn.disabled = !dirty;
    if (backupSaveBtn) backupSaveBtn.disabled = !dirty;
    if (backupSavedStatus) {
      backupSavedStatus.textContent = dirty
        ? "You have unsaved changes."
        : savedSettings.updatedAt
          ? `Synced · Last saved ${fmtTime(savedSettings.updatedAt)}`
          : "All changes synced";
    }
  }

  // ==================== GOOGLE DRIVE CARD ====================
  function renderDriveStatus(drive, expectedEmail) {
    driveState = drive || null;
    const exp = expectedEmail || drive?.expectedEmail || bridge()?.getUser?.()?.email || "—";
    if (backupExpectedEmail) backupExpectedEmail.textContent = exp;
    const connected = Boolean(drive?.connected);
    const matches = Boolean(drive?.emailMatches);
    const driveEmail = drive?.driveEmail || "";
    const oauthConfigured = drive?.oauthConfigured !== false;

    if (backupDriveEmail) backupDriveEmail.textContent = connected ? driveEmail || "Connected" : "Not connected";
    if (backupDriveExpiry) {
      if (!connected) backupDriveExpiry.textContent = "—";
      else if (drive?.tokenExpiresAt) {
        let shortExp = "";
        try {
          shortExp = new Date(drive.tokenExpiresAt * 1000).toLocaleTimeString([], { hour: "numeric", minute: "2-digit" });
        } catch {}
        backupDriveExpiry.textContent = shortExp ? `Active · refreshes ${shortExp}` : "Active";
      } else backupDriveExpiry.textContent = "Active";
    }

    if (backupDriveBadge) {
      if (connected && matches) {
        backupDriveBadge.textContent = "Connected";
        backupDriveBadge.className = "scan-status-pill ok";
      } else if (connected && !matches) {
        backupDriveBadge.textContent = "Email Mismatch";
        backupDriveBadge.className = "scan-status-pill err";
      } else {
        backupDriveBadge.textContent = "Not Connected";
        backupDriveBadge.className = "scan-status-pill";
      }
    }

    if (backupDriveMismatchAlert) {
      if (connected && !matches) {
        showMsg(
          backupDriveMismatchAlert,
          `Email mismatch warning: Connected Google Drive (${driveEmail}) does not match your signed-in File Lock email (${exp}). Reconnect with ${exp} to resume backups.`
        );
      } else {
        hideMsg(backupDriveMismatchAlert);
      }
    }

    if (backupDriveConnectBtn) {
      backupDriveConnectBtn.textContent = connected ? "Reconnect Google Drive" : "Connect Google Drive";
      backupDriveConnectBtn.disabled = !oauthConfigured && !connected;
    }
    if (backupDriveDisconnectBtn) {
      backupDriveDisconnectBtn.classList.toggle("hidden", !connected);
    }
    if (backupDriveHint) {
      if (!oauthConfigured) {
        backupDriveHint.textContent =
          drive?.authHint || "Google Drive OAuth is not configured on this server yet (GOOGLE_OAUTH_CLIENT_ID / SECRET required).";
      } else {
        backupDriveHint.textContent =
          drive?.authHint || `Uses least-privilege drive.file scope. Sign in with ${exp} in Google's consent screen.`;
      }
    }
  }

  // ==================== PAIRING TOKENS ====================
  function deviceLabel(dt) {
    if (dt === "pc-win11") return "Win11";
    if (dt === "pc-linux") return "Linux";
    if (dt === "android") return "Android";
    return dt || "Device";
  }

  function renderPairingTokens(tokens) {
    if (!backupTokensList) return;
    backupTokensList.replaceChildren();
    if (!tokens || !tokens.length) {
      const li = document.createElement("li");
      li.className = "history-empty";
      li.textContent = "No active pairing tokens yet. Generate one above to connect Windows 11, Linux, or Android.";
      backupTokensList.appendChild(li);
      return;
    }
    tokens.forEach((tok) => {
      const li = document.createElement("li");
      li.className = "mcp-token-row";
      const info = document.createElement("div");
      const head = document.createElement("div");
      head.className = "backup-card-title-row";
      const nm = document.createElement("strong");
      nm.textContent = tok.label || "Backup device";
      const plat = document.createElement("span");
      plat.className = `backup-plat-badge ${tok.deviceType || ""}`;
      plat.textContent = deviceLabel(tok.deviceType);
      head.appendChild(nm);
      head.appendChild(plat);

      const meta = document.createElement("div");
      meta.className = "result-sub";
      const last = tok.lastUsedAt ? `Last used ${fmtTime(tok.lastUsedAt)}` : "Never used";
      meta.textContent = `${tok.tokenPrefix}… · Created ${fmtTime(tok.createdAt)} · ${last}`;
      info.appendChild(head);
      info.appendChild(meta);

      const revBtn = document.createElement("button");
      revBtn.type = "button";
      revBtn.className = "del-small-btn";
      revBtn.textContent = "Revoke";
      revBtn.addEventListener("click", async () => {
        revBtn.disabled = true;
        try {
          const { res, data } = await api(`/api/backup/pairing-token/${encodeURIComponent(tok.id)}`, {
            method: "DELETE",
          });
          if (!res.ok) {
            setError(data.error || "Could not revoke pairing token.");
            revBtn.disabled = false;
            return;
          }
          setNotice(`Revoked pairing token "${tok.label}".`);
          loadPairingTokens();
        } catch {
          setError("Network error while revoking pairing token.");
          revBtn.disabled = false;
        }
      });

      li.appendChild(info);
      li.appendChild(revBtn);
      backupTokensList.appendChild(li);
    });
  }

  async function loadPairingTokens() {
    if (!bridge()?.getUser?.()) return;
    try {
      const { res, data } = await api("/api/backup/pairing-tokens", { method: "GET" });
      if (res.ok) renderPairingTokens(data.tokens || []);
    } catch {}
  }

  // ==================== RECENT RUNS TABLE ====================
  function runStatusClass(status) {
    const s = String(status || "").toLowerCase();
    if (s === "ok" || s === "ok-empty") return "ok";
    if (s === "running") return "busy";
    if (s === "partial") return "warn";
    if (s === "error") return "err";
    return "";
  }

  function renderLatestStrip(latestByPlatform) {
    if (!backupLatestStrip) return;
    backupLatestStrip.replaceChildren();
    const entries = [
      ["pc-win11", "Windows 11"],
      ["pc-linux", "Linux"],
      ["android", "Android"],
    ];
    entries.forEach(([key, label]) => {
      const run = latestByPlatform?.[key] || null;
      const pill = document.createElement("div");
      pill.className = "backup-latest-card";
      const lbl = document.createElement("span");
      lbl.className = "backup-cell-label";
      lbl.textContent = label;
      const val = document.createElement("div");
      val.className = "backup-latest-val";
      if (!run) {
        val.textContent = "No runs yet";
      } else {
        const st = document.createElement("span");
        st.className = `scan-status-pill ${runStatusClass(run.status)}`;
        st.textContent = run.status || "—";
        const meta = document.createElement("span");
        meta.className = "subtitle-dark";
        meta.textContent = `${run.fileCount ?? 0} file(s) · ${fmtTime(run.finishedAt || run.startedAt)}`;
        val.appendChild(st);
        val.appendChild(meta);
      }
      pill.appendChild(lbl);
      pill.appendChild(val);
      backupLatestStrip.appendChild(pill);
    });
  }

  function renderRunsTable(runs) {
    if (!backupRunsTbody || !backupRunsTableWrap || !backupRunsEmpty) return;
    backupRunsTbody.replaceChildren();
    const list = Array.isArray(runs) ? runs : [];
    backupRunsEmpty.classList.toggle("hidden", list.length > 0);
    backupRunsTableWrap.classList.toggle("hidden", list.length === 0);

    list.forEach((run) => {
      const tr = document.createElement("tr");

      const tdPlat = document.createElement("td");
      const platBadge = document.createElement("span");
      platBadge.className = `backup-plat-badge ${run.deviceType || ""}`;
      platBadge.textContent = deviceLabel(run.deviceType || run.platform);
      tdPlat.appendChild(platBadge);

      const tdStatus = document.createElement("td");
      const stBadge = document.createElement("span");
      stBadge.className = `scan-status-pill ${runStatusClass(run.status)}`;
      stBadge.textContent = run.status || "—";
      tdStatus.appendChild(stBadge);

      const tdFiles = document.createElement("td");
      tdFiles.className = "tabular";
      const fc = run.fileCount ?? 0;
      const sc = run.skippedCount ?? 0;
      tdFiles.textContent = sc > 0 ? `${fc} (${sc} skip)` : String(fc);

      const tdMcp = document.createElement("td");
      const mcpBadge = document.createElement("span");
      mcpBadge.className = `backup-mcp-pill sm ${run.useMcp ? "on" : "off"}`;
      mcpBadge.textContent = run.useMcp ? "ON" : "OFF";
      tdMcp.appendChild(mcpBadge);

      const tdTime = document.createElement("td");
      tdTime.className = "tabular";
      tdTime.textContent = fmtTime(run.finishedAt || run.startedAt);

      const tdDetail = document.createElement("td");
      tdDetail.className = "backup-detail-cell";
      if (run.errorMessage) {
        tdDetail.classList.add("is-error");
        tdDetail.textContent = run.errorMessage;
      } else {
        tdDetail.textContent = run.remoteSummary || (run.folderLayout ? `Layout: ${run.folderLayout}` : "—");
      }

      tr.appendChild(tdPlat);
      tr.appendChild(tdStatus);
      tr.appendChild(tdFiles);
      tr.appendChild(tdMcp);
      tr.appendChild(tdTime);
      tr.appendChild(tdDetail);
      backupRunsTbody.appendChild(tr);
    });
  }

  async function refreshRunsOnly() {
    if (!bridge()?.getUser?.()) return;
    try {
      const { res, data } = await api("/api/backup/runs?limit=25", { method: "GET" });
      if (!res.ok) {
        setError(data.error || "Could not refresh backup runs.");
        return;
      }
      renderRunsTable(data.runs || []);
    } catch {
      setError("Network error while loading backup runs.");
    }
  }

  async function refreshBackupAll() {
    const user = bridge()?.getUser?.();
    if (!user) {
      backupSignedOutCard?.classList.remove("hidden");
      backupSignedInBody?.classList.add("hidden");
      return;
    }
    backupSignedOutCard?.classList.add("hidden");
    backupSignedInBody?.classList.remove("hidden");
    if (backupBackendUrlInput) backupBackendUrlInput.value = backendBaseUrl();

    try {
      const { res, data } = await api("/api/backup/status", { method: "GET" });
      if (res.status === 401) {
        backupSignedOutCard?.classList.remove("hidden");
        backupSignedInBody?.classList.add("hidden");
        return;
      }
      if (!res.ok) {
        setError(data.error || "Could not load Auto Backup status.");
        return;
      }
      renderDriveStatus(data.drive, data.expectedEmail || user.email);
      applySettingsToForm(data.settings || DEFAULT_SETTINGS);
      renderLatestStrip(data.latestRunByPlatform || {});
      renderRunsTable(data.recentRuns || []);
    } catch {
      setError("Network error while loading Auto Backup settings.");
    }
    loadPairingTokens();
  }

  // ==================== EVENT WIRING ====================
  function androidBridge() {
    const b = window.FileLockAndroid;
    return b && typeof b === "object" ? b : null;
  }

  function refreshAndroidBridgeCard() {
    const ab = androidBridge();
    const hasNative = Boolean(ab && typeof ab.openBackupSettings === "function");
    if (!backupAndroidBridgeCard) return;
    backupAndroidBridgeCard.classList.toggle("hidden", !hasNative);
    if (!hasNative || !backupAndroidBridgeState) return;
    try {
      const raw = ab.getBackupStateJson?.();
      if (raw) {
        const st = JSON.parse(raw);
        const parts = [];
        if (st.lastStatus) parts.push(`Last run: ${st.lastStatus}`);
        if (st.useMcp !== undefined) parts.push(`MCP: ${st.useMcp ? "ON" : "OFF"}`);
        if (st.nextRunText) parts.push(`Next: ${st.nextRunText}`);
        if (parts.length) backupAndroidBridgeState.textContent = parts.join(" · ");
      }
    } catch {}
  }

  function syncAndroidSession(user, pairingToken = "") {
    const ab = androidBridge();
    if (!ab) return;
    try {
      if (user?.email) {
        ab.syncBackupSession?.(String(user.email), backendBaseUrl(), String(pairingToken || ""));
      } else if (typeof ab.clearBackupSession === "function") {
        ab.clearBackupSession();
      } else {
        ab.syncBackupSession?.("", backendBaseUrl(), "");
      }
    } catch {}
  }

  function pushSettingsToAndroid(settings) {
    const ab = androidBridge();
    if (!ab || !settings) return;
    try {
      ab.updateBackupSettingsFromWeb?.(JSON.stringify(settings));
    } catch {}
  }

  function bindEvents() {
    if (backupAndroidRunNowBtn) {
      backupAndroidRunNowBtn.addEventListener("click", () => {
        const ok = androidBridge()?.triggerBackupNow?.();
        if (ok) setNotice("Backup started on this Android device.");
        else setError("Could not trigger native Android backup right now.");
      });
    }
    if (backupAndroidNativeBtn) {
      backupAndroidNativeBtn.addEventListener("click", () => {
        androidBridge()?.openBackupSettings?.();
      });
    }
    if (backupAndroidPermsBtn) {
      backupAndroidPermsBtn.addEventListener("click", () => {
        androidBridge()?.requestBackupPermissions?.();
      });
    }
    if (backupAndroidFolderBtn) {
      backupAndroidFolderBtn.addEventListener("click", () => {
        androidBridge()?.pickBackupFolder?.();
      });
    }
    if (backupSignInBtn) {
      backupSignInBtn.addEventListener("click", () => bridge()?.openAuthGate?.());
    }
    if (backupGoDownloadsBtn) {
      backupGoDownloadsBtn.addEventListener("click", () => bridge()?.switchMode?.("downloads"));
    }
    if (backupGateDownloadsBtn) {
      backupGateDownloadsBtn.addEventListener("click", () => bridge()?.switchMode?.("downloads"));
    }
    if (backupRefreshBtn) {
      backupRefreshBtn.addEventListener("click", () => {
        clearAlerts();
        refreshBackupAll();
      });
    }
    if (backupRunsRefreshBtn) {
      backupRunsRefreshBtn.addEventListener("click", () => refreshRunsOnly());
    }

    // Drive Connect / Disconnect
    if (backupDriveConnectBtn) {
      backupDriveConnectBtn.addEventListener("click", async () => {
        clearAlerts();
        backupDriveConnectBtn.disabled = true;
        backupDriveConnectBtn.textContent = "Redirecting…";
        try {
          const { res, data } = await api("/api/backup/drive/connect", {
            method: "POST",
            body: JSON.stringify({ redirectAfter: `${window.location.origin}/?tab=backup` }),
          });
          if (!res.ok) {
            setError(data.error || "Could not start Google Drive connection.");
            return;
          }
          const url = safeExternalUrl(data.authUrl || "");
          if (!url || !url.startsWith("https://")) {
            setError("Invalid Google OAuth URL returned by server.");
            return;
          }
          window.location.assign(url);
        } catch {
          setError("Network error while initiating Google Drive OAuth.");
        } finally {
          backupDriveConnectBtn.disabled = false;
          backupDriveConnectBtn.textContent = driveState?.connected ? "Reconnect Google Drive" : "Connect Google Drive";
        }
      });
    }

    if (backupDriveDisconnectBtn) {
      backupDriveDisconnectBtn.addEventListener("click", async () => {
        clearAlerts();
        backupDriveDisconnectBtn.disabled = true;
        try {
          const { res, data } = await api("/api/backup/drive/disconnect", { method: "POST" });
          if (!res.ok) {
            setError(data.error || "Could not disconnect Google Drive.");
            return;
          }
          setNotice("Google Drive disconnected. Scheduled backups will pause until reconnected.");
          renderDriveStatus({
            ...(driveState || {}),
            connected: false,
            driveEmail: null,
            emailMatches: false,
            tokenExpiresAt: null,
          });
        } catch {
          setError("Network error while disconnecting Google Drive.");
        } finally {
          backupDriveDisconnectBtn.disabled = false;
        }
      });
    }

    // Form change tracking
    const dirtyInputs = [
      backupEnabledToggle,
      backupUseMcpToggle,
      backupMcpOcrToggle,
      backupMcpAiToggle,
      backupScheduleTime,
      backupIntervalHours,
      backupWifiOnlyToggle,
      backupChargingOnlyToggle,
      backupDateMatchMode,
      backupMaxFileSizeMB,
      backupRemoteRootFolder,
      ...Array.from(backupPcPresetBoxes),
      ...Array.from(backupAndroidCatBoxes),
    ];
    dirtyInputs.forEach((el) => {
      if (!el) return;
      el.addEventListener("change", () => {
        updateMcpVisualState();
        updateDirtyState();
      });
      if (el.tagName === "INPUT" && (el.type === "text" || el.type === "number" || el.type === "time")) {
        el.addEventListener("input", () => {
          updateMcpVisualState();
          updateDirtyState();
        });
      }
    });

    backupSchedBtns.forEach((btn) => {
      btn.addEventListener("click", () => {
        currentScheduleMode = btn.dataset.bsched || "daily";
        updateScheduleVisibility();
        updateDirtyState();
      });
    });

    backupDayBtns.forEach((btn) => {
      btn.addEventListener("click", () => {
        const d = Number(btn.dataset.bday);
        if (selectedDays.has(d)) {
          if (selectedDays.size === 1) return; // keep at least one day selected
          selectedDays.delete(d);
        } else {
          selectedDays.add(d);
        }
        const active = selectedDays.has(d);
        btn.classList.toggle("active", active);
        btn.setAttribute("aria-pressed", String(active));
        updateDirtyState();
      });
    });

    function addCustomPath() {
      const val = (backupCustomPathInput?.value || "").trim();
      if (!val) return;
      if (PC_PRESET_FOLDERS.includes(val) || customPaths.includes(val)) {
        backupCustomPathInput.value = "";
        return;
      }
      customPaths.push(val);
      backupCustomPathInput.value = "";
      renderCustomPaths();
      updateDirtyState();
    }
    if (backupAddPathBtn) backupAddPathBtn.addEventListener("click", addCustomPath);
    if (backupCustomPathInput) {
      backupCustomPathInput.addEventListener("keydown", (e) => {
        if (e.key === "Enter") {
          e.preventDefault();
          addCustomPath();
        }
      });
    }

    if (backupDiscardBtn) {
      backupDiscardBtn.addEventListener("click", () => {
        clearAlerts();
        applySettingsToForm(savedSettings);
      });
    }

    if (backupSettingsForm) {
      backupSettingsForm.addEventListener("submit", async (e) => {
        e.preventDefault();
        clearAlerts();
        const payload = readFormSettings();
        if (backupSaveBtn) {
          backupSaveBtn.disabled = true;
          backupSaveBtn.textContent = "Saving…";
        }
        if (backupSaveTopBtn) {
          backupSaveTopBtn.disabled = true;
          backupSaveTopBtn.textContent = "Saving…";
        }
        try {
          const { res, data } = await api("/api/backup/settings", {
            method: "PUT",
            body: JSON.stringify(payload),
          });
          if (!res.ok) {
            setError(data.error || "Could not save backup settings.");
            updateDirtyState();
            return;
          }
          applySettingsToForm(data.settings || payload);
          pushSettingsToAndroid(data.settings || payload);
          refreshAndroidBridgeCard();
          setNotice(
            `Backup settings saved. MCP sorting is ${data.settings?.useMcp ? "ON (domain/date)" : "OFF (direct date)"}.`
          );
        } catch {
          setError("Network error while saving backup settings.");
          updateDirtyState();
        } finally {
          if (backupSaveBtn) backupSaveBtn.textContent = "Save backup settings";
          if (backupSaveTopBtn) backupSaveTopBtn.textContent = "Save settings";
        }
      });
    }

    // Pairing Tokens
    if (backupCopyBackendUrlBtn && backupBackendUrlInput) {
      backupCopyBackendUrlBtn.addEventListener("click", () => copyText(backupBackendUrlInput.value, backupCopyBackendUrlBtn));
    }
    if (backupCopyTokenBtn && backupNewTokenInput) {
      backupCopyTokenBtn.addEventListener("click", () => copyText(backupNewTokenInput.value, backupCopyTokenBtn));
    }
    if (backupCopyCmdBtn && backupPairCmdPreview) {
      backupCopyCmdBtn.addEventListener("click", () => copyText(backupPairCmdPreview.textContent, backupCopyCmdBtn));
    }
    if (backupPairForm) {
      backupPairForm.addEventListener("submit", async (e) => {
        e.preventDefault();
        clearAlerts();
        const deviceType = backupPairDeviceSelect?.value || "pc-win11";
        const label = (backupPairLabelInput?.value || "").trim() || `${deviceLabel(deviceType)} Device`;
        if (backupCreateTokenBtn) {
          backupCreateTokenBtn.disabled = true;
          backupCreateTokenBtn.textContent = "Generating…";
        }
        try {
          const { res, data } = await api("/api/backup/pairing-token", {
            method: "POST",
            body: JSON.stringify({ label, deviceType, expiresInDays: 180 }),
          });
          if (!res.ok) {
            setError(data.error || "Could not generate pairing token.");
            return;
          }
          const url = data.backendUrl || backendBaseUrl();
          if (backupNewTokenInput) backupNewTokenInput.value = data.token || "";
          if (backupPairCmdPreview) {
            backupPairCmdPreview.textContent =
              deviceType === "android"
                ? `Paste Backend URL & Token inside File Lock Android App → Auto Backup:\nURL: ${url}\nToken: ${data.token}`
                : `filelock-backup login --api-url "${url}" --web-url "${window.location.origin}" --token "${data.token}"\nfilelock-backup sync-settings\nfilelock-backup install-schedule`;
          }
          backupNewTokenBox?.classList.remove("hidden");
          if (deviceType === "android" && data.token) {
            syncAndroidSession(bridge()?.getUser?.(), data.token);
          }
          if (backupPairLabelInput) backupPairLabelInput.value = "";
          setNotice(`Pairing token "${data.label}" generated. Copy it now — it will not be shown again.`);
          loadPairingTokens();
        } catch {
          setError("Network error while creating pairing token.");
        } finally {
          if (backupCreateTokenBtn) {
            backupCreateTokenBtn.disabled = false;
            backupCreateTokenBtn.textContent = "Generate token";
          }
        }
      });
    }
  }

  function consumeUrlParams() {
    try {
      const params = new URLSearchParams(window.location.search);
      const driveResult = params.get("backup_drive");
      const reason = params.get("reason");
      const tab = params.get("tab");
      let changed = false;

      if (driveResult === "connected") {
        pendingQueryBanner = { kind: "notice", msg: "Google Drive connected and verified against your File Lock email ID." };
        pendingTab = "backup";
        params.delete("backup_drive");
        params.delete("reason");
        changed = true;
      } else if (driveResult === "error") {
        const msg =
          reason === "email_mismatch"
            ? "Google Drive connection rejected: the selected Google account email does not match your signed-in File Lock email ID."
            : `Google Drive connection failed (${reason || "cancelled"}). Please try again.`;
        pendingQueryBanner = { kind: "error", msg };
        pendingTab = "backup";
        params.delete("backup_drive");
        params.delete("reason");
        changed = true;
      }

      if (tab === "backup" || tab === "downloads") {
        pendingTab = tab;
        params.delete("tab");
        changed = true;
      }

      const rawHash = (window.location.hash || "").replace(/^#/, "").trim().toLowerCase();
      if (!pendingTab && (rawHash === "backup" || rawHash === "downloads")) {
        pendingTab = rawHash;
      }

      if (changed) {
        const qs = params.toString();
        window.history.replaceState({}, "", `${window.location.pathname}${qs ? `?${qs}` : ""}${window.location.hash}`);
      }
    } catch {}
  }

  window.LFCBackup = {
    onAuthChange: (user) => {
      syncAndroidSession(user, "");
      refreshAndroidBridgeCard();
      if (!user) {
        savedSettings = structuredClone(DEFAULT_SETTINGS);
        driveState = null;
        if (backupNewTokenInput) backupNewTokenInput.value = "";
        if (backupPairCmdPreview) backupPairCmdPreview.textContent = "";
        backupNewTokenBox?.classList.add("hidden");
        backupSignedOutCard?.classList.remove("hidden");
        backupSignedInBody?.classList.add("hidden");
      } else {
        backupSignedOutCard?.classList.add("hidden");
        backupSignedInBody?.classList.remove("hidden");
        if (pendingTab && bridge()?.switchMode) {
          const target = pendingTab;
          pendingTab = null;
          bridge().switchMode(target);
        }
        if (pendingQueryBanner) {
          if (pendingQueryBanner.kind === "notice") setNotice(pendingQueryBanner.msg);
          else setError(pendingQueryBanner.msg);
          pendingQueryBanner = null;
        }
        if (!backupWorkspaceMainHidden()) refreshBackupAll();
      }
      renderAllDownloadsHosts();
    },
    onModeChange: (nextMode) => {
      if (nextMode === "backup") {
        refreshAndroidBridgeCard();
        if (pendingQueryBanner) {
          if (pendingQueryBanner.kind === "notice") setNotice(pendingQueryBanner.msg);
          else setError(pendingQueryBanner.msg);
          pendingQueryBanner = null;
        }
        refreshBackupAll();
      } else if (nextMode === "downloads") {
        loadDownloads();
      }
    },
    refresh: refreshBackupAll,
    loadDownloads,
  };

  function backupWorkspaceMainHidden() {
    const el = document.getElementById("backupWorkspaceMain");
    return !el || el.classList.contains("hidden");
  }

  consumeUrlParams();
  bindEvents();
  registerServiceWorker();
  updatePwaHeaderButton();
  renderAllDownloadsHosts();
  loadDownloads();
})();
