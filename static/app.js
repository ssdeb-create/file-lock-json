(() => {
  const IMAGE_EXTS = new Set(["jpg", "jpeg", "png"]);
  const wsBaseUrl = () => {
    const proto = window.location.protocol === "https:" ? "wss:" : "ws:";
    return `${proto}//${window.location.host}`;
  };

  let mode = "convert";
  let selectedFormat = "pdf";
  let selectedMergeFormat = "pdf";
  let compressMethod = "preset";
  let selectedPreset = "balanced";
  let expandMethod = "exact_size";
  let selectedExpandPreset = "high";
  let scanFilter = "enhanced";
  let scanPages = [];
  let scanStream = null;
  let scanLocationLabel = "";
  let selectedMdPreset = "clean";
  let lastMarkdownPreview = "";
  let filesQueue = [];
  let isBusy = false;
  let tabSessionId = null;
  let tabSessionToken = null;
  let sessionInitPromise = null;
  let ticketWs = null;
  let wsPingTimer = null;
  let wsRetryTimer = null;
  let wsRetryDelay = 1500;
  let activeRunXhr = null;
  let suppressNextAbortError = false;
  let currentBundleUrl = null;
  let currentBundleName = "batch_files.zip";
  let currentResultData = null;
  let activeFileLockCtx = null;

  const dropZone = document.getElementById("dropZone");
  const fileInput = document.getElementById("fileInput");
  const fileQueueWrap = document.getElementById("fileQueueWrap");
  const queueCount = document.getElementById("queueCount");
  const fileList = document.getElementById("fileList");
  const clearFilesBtn = document.getElementById("clearFilesBtn");
  const jobTitleInput = document.getElementById("jobTitleInput");

  const convertPanel = document.getElementById("convertPanel");
  const compressPanel = document.getElementById("compressPanel");
  const expandPanel = document.getElementById("expandPanel");
  const mergePanel = document.getElementById("mergePanel");
  const fmtPills = document.querySelectorAll(".fmt-pill");
  const mergeFmtPills = document.querySelectorAll(".merge-fmt-pill");
  const subTabBtns = document.querySelectorAll(".sub-tab-btn");
  const presetCards = document.querySelectorAll(".preset-card");
  const expandSubTabBtns = document.querySelectorAll(".expand-sub-tab-btn");
  const expandPresetCards = document.querySelectorAll(".expand-preset-card");

  const mergeWrap = document.getElementById("mergeWrap");
  const mergeToggle = document.getElementById("mergeToggle");
  const mergeTargetLabel = document.getElementById("mergeTargetLabel");
  const pageSizeWrap = document.getElementById("pageSizeWrap");
  const pageSizeSelect = document.getElementById("pageSizeSelect");
  const dpiWrap = document.getElementById("dpiWrap");
  const dpiSelect = document.getElementById("dpiSelect");
  const convQualityWrap = document.getElementById("convQualityWrap");
  const convQualitySelect = document.getElementById("convQualitySelect");

  const presetCompBox = document.getElementById("presetCompBox");
  const targetSizeBox = document.getElementById("targetSizeBox");
  const customModeToggle = document.getElementById("customModeToggle");
  const customQualityRange = document.getElementById("customQualityRange");
  const customQualityVal = document.getElementById("customQualityVal");
  const maxDimSelect = document.getElementById("maxDimSelect");
  const targetSizeInput = document.getElementById("targetSizeInput");
  const targetUnitSelect = document.getElementById("targetUnitSelect");
  const allowRasterizeToggle = document.getElementById("allowRasterizeToggle");
  const chipBtns = document.querySelectorAll(".chip-btn");

  const expandExactBox = document.getElementById("expandExactBox");
  const expandPresetBox = document.getElementById("expandPresetBox");
  const expandTargetSizeInput = document.getElementById("expandTargetSizeInput");
  const expandTargetUnitSelect = document.getElementById("expandTargetUnitSelect");
  const expandMatchModeSelect = document.getElementById("expandMatchModeSelect");
  const expandContentModeSelect = document.getElementById("expandContentModeSelect");
  const expandShrinkToggle = document.getElementById("expandShrinkToggle");
  const expandChipBtns = document.querySelectorAll(".expand-chip-btn");
  const expandCustomToggle = document.getElementById("expandCustomToggle");
  const expandScaleRange = document.getElementById("expandScaleRange");
  const expandScaleVal = document.getElementById("expandScaleVal");
  const expandQualityRange = document.getElementById("expandQualityRange");
  const expandQualityVal = document.getElementById("expandQualityVal");
  const expandPdfRasterWrap = document.getElementById("expandPdfRasterWrap");
  const expandPdfRasterToggle = document.getElementById("expandPdfRasterToggle");

  const mergeImgOpts = document.getElementById("mergeImgOpts");
  const mergeLayoutSelect = document.getElementById("mergeLayoutSelect");
  const mergeScaleSelect = document.getElementById("mergeScaleSelect");
  const mergeGapSelect = document.getElementById("mergeGapSelect");
  const mergeDpiWrap = document.getElementById("mergeDpiWrap");
  const mergeDpiSelect = document.getElementById("mergeDpiSelect");
  const mergePdfOpts = document.getElementById("mergePdfOpts");
  const mergePageSizeSelect = document.getElementById("mergePageSizeSelect");
  const mergeDocOpts = document.getElementById("mergeDocOpts");
  const mergePageBreakToggle = document.getElementById("mergePageBreakToggle");
  const mergeQualityNote = document.getElementById("mergeQualityNote");

  const scanPanel = document.getElementById("scanPanel");
  const scanCamStatus = document.getElementById("scanCamStatus");
  const scanCamToggleBtn = document.getElementById("scanCamToggleBtn");
  const scanPickPhotoBtn = document.getElementById("scanPickPhotoBtn");
  const scanFileInput = document.getElementById("scanFileInput");
  const scanLocToggle = document.getElementById("scanLocToggle");
  const scanLocStatus = document.getElementById("scanLocStatus");
  const scanLocClearBtn = document.getElementById("scanLocClearBtn");
  const scanViewfinderWrap = document.getElementById("scanViewfinderWrap");
  const scanVideo = document.getElementById("scanVideo");
  const scanFlash = document.getElementById("scanFlash");
  const scanCaptureBtn = document.getElementById("scanCaptureBtn");
  const scanStopCamBtn = document.getElementById("scanStopCamBtn");
  const scanPagesWrap = document.getElementById("scanPagesWrap");
  const scanPagesCount = document.getElementById("scanPagesCount");
  const scanPagesGrid = document.getElementById("scanPagesGrid");
  const scanClearPagesBtn = document.getElementById("scanClearPagesBtn");
  const scanFilterPills = document.querySelectorAll(".scan-filter-pill");
  const scanPageSizeSelect = document.getElementById("scanPageSizeSelect");
  const scanQualitySelect = document.getElementById("scanQualitySelect");

  const markdownPanel = document.getElementById("markdownPanel");
  const mdPresetCards = document.querySelectorAll(".md-preset-card");
  const mdTokenizerSelect = document.getElementById("mdTokenizerSelect");
  const mdCombineToggle = document.getElementById("mdCombineToggle");
  const mdMetricsBox = document.getElementById("mdMetricsBox");
  const mdTokenizerBadge = document.getElementById("mdTokenizerBadge");
  const mdOrigTokens = document.getElementById("mdOrigTokens");
  const mdOutTokens = document.getElementById("mdOutTokens");
  const mdSavedTokens = document.getElementById("mdSavedTokens");
  const mdReductionPct = document.getElementById("mdReductionPct");
  const mdDetailLine = document.getElementById("mdDetailLine");
  const mdPreviewCode = document.getElementById("mdPreviewCode");
  const mdCopyBtn = document.getElementById("mdCopyBtn");

  const runBtn = document.getElementById("runBtn");
  const cancelRunBtn = document.getElementById("cancelRunBtn");
  const uploadProgressWrap = document.getElementById("uploadProgressWrap");
  const uploadProgressBar = document.getElementById("uploadProgressBar");
  const errorBox = document.getElementById("errorBox");
  const resultsCard = document.getElementById("resultsCard");
  const resultsTitle = document.getElementById("resultsTitle");
  const resultsSummary = document.getElementById("resultsSummary");
  const resultsList = document.getElementById("resultsList");
  const bundleBtn = document.getElementById("bundleBtn");
  const wipeNowBtn = document.getElementById("wipeNowBtn");
  const resultsNoticeBox = document.getElementById("resultsNoticeBox");

  const openUnlockBtn = document.getElementById("openUnlockBtn");
  const fileLockDialog = document.getElementById("fileLockDialog");
  const flDialogTitle = document.getElementById("flDialogTitle");
  const flCloseBtn = document.getElementById("flCloseBtn");
  const flFileName = document.getElementById("flFileName");
  const flDesc = document.getElementById("flDesc");
  const flNoticeBox = document.getElementById("flNoticeBox");
  const flErrorBox = document.getElementById("flErrorBox");
  const fileLockForm = document.getElementById("fileLockForm");
  const flPasswordInput = document.getElementById("flPasswordInput");
  const flPwToggle = document.getElementById("flPwToggle");
  const flConfirmWrap = document.getElementById("flConfirmWrap");
  const flConfirmInput = document.getElementById("flConfirmInput");
  const flSubmitBtn = document.getElementById("flSubmitBtn");

  const unlockFileDialog = document.getElementById("unlockFileDialog");
  const ufCloseBtn = document.getElementById("ufCloseBtn");
  const ufNoticeBox = document.getElementById("ufNoticeBox");
  const ufErrorBox = document.getElementById("ufErrorBox");
  const unlockFileForm = document.getElementById("unlockFileForm");
  const ufFileInput = document.getElementById("ufFileInput");
  const ufPasswordInput = document.getElementById("ufPasswordInput");
  const ufPwToggle = document.getElementById("ufPwToggle");
  const ufSubmitBtn = document.getElementById("ufSubmitBtn");

  const infoBtn = document.getElementById("infoBtn");
  const infoDialog = document.getElementById("infoDialog");
  const closeDialogBtn = document.getElementById("closeDialogBtn");
  const toolHeading = document.getElementById("toolHeading");
  const toolSubheading = document.getElementById("toolSubheading");

  const TOOL_META = {
    convert: { title: "Convert files", sub: "Turn images, PDFs, and Word documents into another format cleanly." },
    compress: { title: "Compress files", sub: "Shrink file sizes with balanced presets or an exact maximum limit." },
    expand: { title: "Expand files", sub: "Upscale or match an exact required KB or MB size while staying readable." },
    merge: { title: "Merge files", sub: "Combine multiple images, PDFs, or Word documents into one clean file." },
    scan: { title: "Scan to PDF", sub: "Scan hard copies via camera, scanning machine, USB/Bluetooth, or folder import." },
    markdown: { title: "Prepare Markdown", sub: "Convert PDF or Word documents into clean Markdown and see token savings." },
  };

  const BACKEND_MISSING_MSG =
    "Local backend is not reachable. Keep Start-LocalFileConverter.bat or Start-AppWindow.bat open while using Local File Studio.";

  function authHeaders(extra = {}) {
    const h = { "X-Requested-With": "LocalFileStudio", ...extra };
    if (tabSessionId && tabSessionToken) {
      h["X-Session-Id"] = tabSessionId;
      h["X-Session-Token"] = tabSessionToken;
    }
    return h;
  }

  function bindPwToggle(btn, input) {
    if (!btn || !input) return;
    btn.setAttribute("aria-pressed", "false");
    btn.addEventListener("click", () => {
      const hidden = input.type === "password";
      input.type = hidden ? "text" : "password";
      btn.textContent = hidden ? "Hide" : "Show";
      btn.setAttribute("aria-pressed", hidden ? "true" : "false");
      btn.setAttribute("aria-label", hidden ? "Hide password" : "Show password");
    });
  }

  bindPwToggle(flPwToggle, flPasswordInput);
  bindPwToggle(ufPwToggle, ufPasswordInput);

  function showResultsNotice(msg) {
    if (!resultsNoticeBox) return;
    resultsNoticeBox.textContent = msg;
    resultsNoticeBox.classList.remove("hidden");
  }

  function clearResultsNotice() {
    if (!resultsNoticeBox) return;
    resultsNoticeBox.textContent = "";
    resultsNoticeBox.classList.add("hidden");
  }

  async function sessionFilePost(path, payload) {
    const res = await fetch(path, {
      method: "POST",
      headers: authHeaders({ "Content-Type": "application/json" }),
      body: JSON.stringify(payload),
      cache: "no-store",
    });
    const data = await res.json().catch(() => ({}));
    return { res, data };
  }

  function splitEditableName(filename) {
    const name = String(filename || "file").trim() || "file";
    const lower = name.toLowerCase();
    if (lower.endsWith(".locked")) {
      const inner = name.slice(0, -7);
      const dot = inner.lastIndexOf(".");
      if (dot > 0) return { stem: inner.slice(0, dot), ext: `${inner.slice(dot)}.locked` };
      return { stem: inner, ext: ".locked" };
    }
    const dot = name.lastIndexOf(".");
    if (dot > 0) return { stem: name.slice(0, dot), ext: name.slice(dot) };
    return { stem: name, ext: "" };
  }

  function buildInlineRenameForm(currentName, onSave, onCancel) {
    const { stem, ext } = splitEditableName(currentName);
    const form = document.createElement("form");
    form.className = "rename-inline-form";

    const wrap = document.createElement("div");
    wrap.className = "rename-input-wrap";

    const input = document.createElement("input");
    input.type = "text";
    input.className = ext ? "rename-inline-input has-ext" : "rename-inline-input";
    input.maxLength = 180;
    input.value = stem;
    input.setAttribute("aria-label", "New file name");
    wrap.appendChild(input);

    if (ext) {
      const chip = document.createElement("span");
      chip.className = "rename-ext-chip";
      chip.textContent = ext;
      wrap.appendChild(chip);
    }
    form.appendChild(wrap);

    const saveBtn = document.createElement("button");
    saveBtn.type = "submit";
    saveBtn.className = "primary-btn compact-btn";
    saveBtn.textContent = "Save";

    const cancelBtn = document.createElement("button");
    cancelBtn.type = "button";
    cancelBtn.className = "ghost-dark-btn";
    cancelBtn.textContent = "Cancel";

    const errEl = document.createElement("div");
    errEl.className = "rename-inline-err hidden";

    form.appendChild(saveBtn);
    form.appendChild(cancelBtn);
    form.appendChild(errEl);

    cancelBtn.addEventListener("click", () => onCancel());
    input.addEventListener("keydown", (e) => {
      if (e.key === "Escape") {
        e.preventDefault();
        onCancel();
      }
    });

    form.addEventListener("submit", async (e) => {
      e.preventDefault();
      const val = input.value.trim();
      if (!val) {
        errEl.textContent = "Enter a file name.";
        errEl.classList.remove("hidden");
        input.focus();
        return;
      }
      errEl.classList.add("hidden");
      saveBtn.disabled = true;
      cancelBtn.disabled = true;
      saveBtn.textContent = "Saving...";
      try {
        await onSave(ext ? `${val}${ext}` : val);
      } catch (err) {
        errEl.textContent = err?.message || "Rename failed.";
        errEl.classList.remove("hidden");
        saveBtn.disabled = false;
        cancelBtn.disabled = false;
        saveBtn.textContent = "Save";
      }
    });

    setTimeout(() => {
      input.focus();
      input.select();
    }, 0);
    return form;
  }

  function clearFileLockAlerts() {
    if (flErrorBox) {
      flErrorBox.textContent = "";
      flErrorBox.classList.add("hidden");
    }
    if (flNoticeBox) {
      flNoticeBox.textContent = "";
      flNoticeBox.classList.add("hidden");
    }
  }

  function openFileLockDialog(ctx) {
    if (!fileLockDialog) return;
    activeFileLockCtx = ctx;
    const isUnlock = ctx.mode === "unlock";
    const isPdf = /\.pdf$/i.test(ctx.filename || "");
    flDialogTitle.textContent = isUnlock ? "Unlock file" : "Set password";
    flFileName.textContent = ctx.filename || "file";
    if (isUnlock) {
      flDesc.textContent = "Enter the password to remove protection and restore the original file.";
      flPasswordInput.placeholder = "Enter file password";
      flPasswordInput.autocomplete = "current-password";
      flConfirmWrap.classList.add("hidden");
      flSubmitBtn.textContent = "Unlock file";
    } else {
      flDesc.textContent = isPdf
        ? "Encrypts with native AES-256 PDF password protection. Opens in any PDF reader."
        : "Encrypts with AES-256-GCM (.locked). Unlock anytime via Unlock file.";
      flPasswordInput.placeholder = "8+ characters";
      flPasswordInput.autocomplete = "new-password";
      flConfirmWrap.classList.remove("hidden");
      flSubmitBtn.textContent = "Set password & Lock";
    }
    flPasswordInput.value = "";
    flConfirmInput.value = "";
    flPasswordInput.type = "password";
    flPwToggle.textContent = "Show";
    flPwToggle.setAttribute("aria-pressed", "false");
    flPwToggle.setAttribute("aria-label", "Show password");
    clearFileLockAlerts();
    flSubmitBtn.disabled = false;
    fileLockDialog.showModal();
    setTimeout(() => flPasswordInput.focus(), 0);
  }

  if (flCloseBtn && fileLockDialog) flCloseBtn.addEventListener("click", () => fileLockDialog.close());
  if (fileLockForm) {
    fileLockForm.addEventListener("submit", async (e) => {
      e.preventDefault();
      if (!activeFileLockCtx) return;
      clearFileLockAlerts();
      const pw = flPasswordInput.value;
      const isUnlock = activeFileLockCtx.mode === "unlock";
      if (isUnlock) {
        if (!pw) {
          flErrorBox.textContent = "Enter the password to unlock this file.";
          flErrorBox.classList.remove("hidden");
          return;
        }
      } else {
        if (pw.length < 8) {
          flErrorBox.textContent = "Choose a password of at least 8 characters.";
          flErrorBox.classList.remove("hidden");
          return;
        }
        if (pw !== flConfirmInput.value) {
          flErrorBox.textContent = "Passwords do not match.";
          flErrorBox.classList.remove("hidden");
          return;
        }
      }
      flSubmitBtn.disabled = true;
      flSubmitBtn.textContent = isUnlock ? "Unlocking..." : "Locking...";
      try {
        await activeFileLockCtx.onSubmit(pw);
        fileLockDialog.close();
      } catch (err) {
        flErrorBox.textContent = err?.message || (isUnlock ? "Could not unlock file." : "Could not lock file.");
        flErrorBox.classList.remove("hidden");
      } finally {
        flSubmitBtn.disabled = false;
        flSubmitBtn.textContent = isUnlock ? "Unlock file" : "Set password & Lock";
      }
    });
  }

  if (openUnlockBtn && unlockFileDialog) {
    openUnlockBtn.addEventListener("click", () => {
      ufErrorBox.classList.add("hidden");
      ufNoticeBox.classList.add("hidden");
      ufFileInput.value = "";
      ufPasswordInput.value = "";
      ufPasswordInput.type = "password";
      ufPwToggle.textContent = "Show";
      ufPwToggle.setAttribute("aria-pressed", "false");
      ufPwToggle.setAttribute("aria-label", "Show password");
      ufSubmitBtn.disabled = false;
      ufSubmitBtn.textContent = "Unlock & Download";
      unlockFileDialog.showModal();
    });
  }
  if (ufCloseBtn && unlockFileDialog) ufCloseBtn.addEventListener("click", () => unlockFileDialog.close());
  if (unlockFileForm) {
    unlockFileForm.addEventListener("submit", async (e) => {
      e.preventDefault();
      ufErrorBox.classList.add("hidden");
      ufNoticeBox.classList.add("hidden");
      const file = ufFileInput.files && ufFileInput.files[0];
      const pw = ufPasswordInput.value;
      if (!file) {
        ufErrorBox.textContent = "Select a locked file (.locked or password-protected PDF).";
        ufErrorBox.classList.remove("hidden");
        return;
      }
      if (!pw) {
        ufErrorBox.textContent = "Enter the password to unlock this file.";
        ufErrorBox.classList.remove("hidden");
        return;
      }
      ufSubmitBtn.disabled = true;
      ufSubmitBtn.textContent = "Unlocking...";
      try {
        await ensureSession();
        const fd = new FormData();
        fd.append("file", file);
        fd.append("password", pw);
        const res = await fetch("/api/session/unlock-upload", {
          method: "POST",
          headers: authHeaders(),
          body: fd,
          cache: "no-store",
        });
        if (!res.ok) {
          const errData = await res.json().catch(() => ({}));
          throw new Error(errData.error || `Unlock failed (${res.status}).`);
        }
        let dlName = res.headers.get("X-Unlocked-Filename") || "";
        if (!dlName) {
          const disp = res.headers.get("Content-Disposition") || "";
          const m = disp.match(/filename="([^"]+)"/i);
          dlName = m ? m[1] : file.name.replace(/\.locked$/i, "") || "unlocked_file";
        }
        const blob = await res.blob();
        const objUrl = URL.createObjectURL(blob);
        const a = document.createElement("a");
        a.href = objUrl;
        a.download = dlName;
        a.rel = "noopener";
        document.body.appendChild(a);
        a.click();
        a.remove();
        setTimeout(() => URL.revokeObjectURL(objUrl), 10000);
        ufNoticeBox.textContent = `Unlocked "${dlName}" successfully.`;
        ufNoticeBox.classList.remove("hidden");
        ufPasswordInput.value = "";
      } catch (err) {
        ufErrorBox.textContent = err?.message || "Could not unlock file.";
        ufErrorBox.classList.remove("hidden");
      } finally {
        ufSubmitBtn.disabled = false;
        ufSubmitBtn.textContent = "Unlock & Download";
      }
    });
  }

  function closeTicketWebSocket() {
    if (wsRetryTimer) {
      clearTimeout(wsRetryTimer);
      wsRetryTimer = null;
    }
    if (wsPingTimer) {
      clearInterval(wsPingTimer);
      wsPingTimer = null;
    }
    if (ticketWs) {
      const ws = ticketWs;
      ticketWs = null;
      try { ws.close(1000, "ticket_closed"); } catch {}
    }
  }

  function connectTicketWebSocket() {
    if (!tabSessionId || !tabSessionToken || window.location.protocol === "file:") return;
    if (ticketWs && (ticketWs.readyState === WebSocket.OPEN || ticketWs.readyState === WebSocket.CONNECTING)) return;
    if (wsRetryTimer) {
      clearTimeout(wsRetryTimer);
      wsRetryTimer = null;
    }
    try {
      const ws = new WebSocket(`${wsBaseUrl()}/api/ws/ticket`);
      ticketWs = ws;
      ws.addEventListener("open", () => {
        if (ticketWs !== ws) {
          try { ws.close(1000, "superseded"); } catch {}
          return;
        }
        wsRetryDelay = 1500;
        if (!tabSessionId || !tabSessionToken) {
          ws.close(1000, "no_session");
          return;
        }
        ws.send(JSON.stringify({ session_id: tabSessionId, session_token: tabSessionToken }));
        if (wsPingTimer) clearInterval(wsPingTimer);
        wsPingTimer = setInterval(() => {
          if (ws.readyState === WebSocket.OPEN) ws.send(JSON.stringify({ type: "ping" }));
        }, 18000);
      });
      ws.addEventListener("message", (ev) => {
        try {
          const msg = JSON.parse(ev.data);
          if (msg.type === "ping" && ws.readyState === WebSocket.OPEN) ws.send(JSON.stringify({ type: "pong" }));
        } catch {}
      });
      ws.addEventListener("close", () => {
        if (ticketWs === ws) {
          if (wsPingTimer) { clearInterval(wsPingTimer); wsPingTimer = null; }
          ticketWs = null;
          if (tabSessionId && tabSessionToken && document.visibilityState === "visible") {
            const delay = wsRetryDelay;
            wsRetryDelay = Math.min(30000, Math.round(wsRetryDelay * 1.8));
            wsRetryTimer = setTimeout(() => {
              wsRetryTimer = null;
              connectTicketWebSocket();
            }, delay);
          }
        }
      });
      ws.addEventListener("error", () => {});
    } catch {}
  }

  async function ensureSession() {
    if (tabSessionId && tabSessionToken) {
      connectTicketWebSocket();
      return;
    }
    if (sessionInitPromise) return sessionInitPromise;
    sessionInitPromise = (async () => {
      const res = await fetch("/api/session", {
        method: "POST",
        headers: { "X-Requested-With": "LocalFileStudio" },
        cache: "no-store",
      });
      if (!res.ok) {
        const d = await res.json().catch(() => ({}));
        throw new Error(d.error || "Could not initialize secure tab session.");
      }
      const data = await res.json();
      tabSessionId = data.ticket_id || data.session_id;
      tabSessionToken = data.session_token;
      connectTicketWebSocket();
    })();
    try {
      await sessionInitPromise;
    } finally {
      sessionInitPromise = null;
    }
  }

  async function pingSession() {
    if (!tabSessionId || !tabSessionToken || window.location.protocol === "file:") return;
    try {
      const res = await fetch("/api/session/ping", {
        method: "POST",
        headers: authHeaders(),
        cache: "no-store",
      });
      if (res.status === 401) {
        const hadResults = !resultsCard.classList.contains("hidden");
        tabSessionId = null;
        tabSessionToken = null;
        closeTicketWebSocket();
        if (hadResults) {
          showError("Your temporary session expired for privacy. Re-process your files to download again.");
        }
      } else if (res.ok) {
        connectTicketWebSocket();
      }
    } catch {}
  }

  function wipeSessionOnUnload() {
    stopScanCamera();
    const sid = tabSessionId;
    const tok = tabSessionToken;
    tabSessionId = null;
    tabSessionToken = null;
    filesQueue = [];
    currentBundleUrl = null;
    closeTicketWebSocket();
    if (!sid || !tok || window.location.protocol === "file:") return;
    try {
      fetch("/api/session/wipe", {
        method: "POST",
        keepalive: true,
        headers: {
          "Content-Type": "application/json",
          "X-Requested-With": "LocalFileStudio",
          "X-Session-Id": sid,
          "X-Session-Token": tok,
        },
        body: JSON.stringify({ session_id: sid }),
      }).catch(() => {});
    } catch {}
    try {
      if (navigator.sendBeacon) {
        const blob = new Blob([JSON.stringify({ session_id: sid, session_token: tok })], {
          type: "application/json",
        });
        navigator.sendBeacon("/api/session/wipe", blob);
      }
    } catch {}
  }

  async function wipeAllNow() {
    if (activeRunXhr) {
      suppressNextAbortError = true;
      try { activeRunXhr.abort(); } catch {}
      activeRunXhr = null;
    }
    currentResultData = null;
    clearResultsNotice();
    const sid = tabSessionId;
    const tok = tabSessionToken;
    tabSessionId = null;
    tabSessionToken = null;
    filesQueue = [];
    clearScanPages();
    currentBundleUrl = null;
    closeTicketWebSocket();
    fileInput.value = "";
    resultsCard.classList.add("hidden");
    resultsList.replaceChildren();
    if (mdMetricsBox) mdMetricsBox.classList.add("hidden");
    lastMarkdownPreview = "";
    clearError();
    renderQueue();
    if (sid && tok) {
      try {
        await fetch("/api/session/wipe", {
          method: "POST",
          headers: {
            "Content-Type": "application/json",
            "X-Requested-With": "LocalFileStudio",
            "X-Session-Id": sid,
            "X-Session-Token": tok,
          },
          body: JSON.stringify({ session_id: sid }),
          cache: "no-store",
        });
      } catch {}
    }
    try { await ensureSession(); } catch {}
  }

  async function downloadProtectedFile(url, filename, btnEl) {
    if (!url) return;
    const origText = btnEl ? btnEl.textContent : "";
    if (btnEl) {
      btnEl.disabled = true;
      btnEl.textContent = "Preparing...";
    }
    try {
      if (!tabSessionId || !tabSessionToken) {
        throw new Error("Session expired or wiped for privacy. Re-process files to download.");
      }
      const res = await fetch(url, {
        method: "GET",
        headers: authHeaders(),
        cache: "no-store",
      });
      if (!res.ok) {
        const errData = await res.json().catch(() => ({}));
        throw new Error(errData.error || `Download blocked (${res.status}).`);
      }
      const blob = await res.blob();
      const objUrl = URL.createObjectURL(blob);
      const a = document.createElement("a");
      a.href = objUrl;
      a.download = filename;
      a.rel = "noopener";
      document.body.appendChild(a);
      a.click();
      a.remove();
      setTimeout(() => URL.revokeObjectURL(objUrl), 10000);
    } catch (err) {
      showError(err?.message || "Failed to download decrypted file.");
    } finally {
      if (btnEl) {
        btnEl.disabled = false;
        btnEl.textContent = origText;
      }
    }
  }

  async function checkBackendHealth() {
    if (window.location.protocol === "file:") {
      showError(BACKEND_MISSING_MSG);
      return false;
    }
    try {
      const res = await fetch("/api/health", {
        headers: { "X-Requested-With": "LocalFileStudio" },
        cache: "no-store",
      });
      if (!res.ok) throw new Error("unhealthy");
      if (errorBox.textContent === BACKEND_MISSING_MSG) clearError();
      await ensureSession();
      return true;
    } catch {
      return false;
    }
  }

  function fmtBytes(bytes) {
    if (bytes === 0) return "0 B";
    const units = ["B", "KB", "MB", "GB"];
    const i = Math.min(units.length - 1, Math.floor(Math.log(bytes) / Math.log(1024)));
    return `${(bytes / Math.pow(1024, i)).toFixed(i === 0 ? 0 : 2)} ${units[i]}`;
  }

  function getExt(name) {
    const idx = name.lastIndexOf(".");
    return idx >= 0 ? name.slice(idx + 1).toLowerCase() : "";
  }

  function showError(msg) {
    errorBox.textContent = msg;
    errorBox.classList.remove("hidden");
  }

  function clearError() {
    errorBox.textContent = "";
    errorBox.classList.add("hidden");
  }

  function updateContextualOptions() {
    const exts = filesQueue.map((f) => getExt(f.name));
    const allImages = filesQueue.length > 1 && exts.every((e) => IMAGE_EXTS.has(e));
    const hasImages = filesQueue.length === 0 || exts.some((e) => IMAGE_EXTS.has(e));
    const hasDocsOrPdf = filesQueue.length === 0 || exts.some((e) => e === "pdf" || e === "doc" || e === "docx");

    const showMerge = allImages && (selectedFormat === "pdf" || selectedFormat === "doc" || selectedFormat === "docx");
    mergeWrap.classList.toggle("hidden", !showMerge);
    mergeTargetLabel.textContent = selectedFormat.toUpperCase();

    pageSizeWrap.classList.toggle("hidden", !(selectedFormat === "pdf" && hasImages));
    dpiWrap.classList.toggle("hidden", !(IMAGE_EXTS.has(selectedFormat) && hasDocsOrPdf));
    convQualityWrap.classList.toggle("hidden", !(selectedFormat === "jpg" || selectedFormat === "jpeg"));

    const isMergeImg = IMAGE_EXTS.has(selectedMergeFormat);
    const isMergePdf = selectedMergeFormat === "pdf";
    const isMergeDoc = selectedMergeFormat === "doc" || selectedMergeFormat === "docx";

    mergeImgOpts.classList.toggle("hidden", !isMergeImg);
    mergeDpiWrap.classList.toggle("hidden", !(isMergeImg && hasDocsOrPdf));
    mergePdfOpts.classList.toggle("hidden", !(isMergePdf && hasImages));
    mergeDocOpts.classList.toggle("hidden", !isMergeDoc);

    const hasPdf = filesQueue.length === 0 || exts.includes("pdf");
    expandPdfRasterWrap.classList.toggle("hidden", !hasPdf);

    if (isMergePdf) {
      mergeQualityNote.textContent = "PDF files are joined directly at stream level (100% lossless text, vectors, and images).";
    } else if (isMergeImg) {
      mergeQualityNote.textContent =
        selectedMergeFormat === "png"
          ? "Images are stitched losslessly into PNG without downscaling."
          : `Images are stitched without downscaling and saved as ${selectedMergeFormat.toUpperCase()} at maximum quality (98%, 4:4:4 color).`;
    } else {
      mergeQualityNote.textContent = "Word documents are combined preserving formatting, tables, and embedded media.";
    }
  }

  function renderQueue() {
    fileList.innerHTML = "";
    fileQueueWrap.classList.toggle("hidden", filesQueue.length === 0);
    queueCount.textContent = `${filesQueue.length} file${filesQueue.length === 1 ? "" : "s"} selected`;

    filesQueue.forEach((file, idx) => {
      const ext = getExt(file.name);
      const li = document.createElement("li");
      li.className = "file-item";

      const meta = document.createElement("div");
      meta.className = "file-meta";

      const badge = document.createElement("span");
      badge.className = `ext-badge ${ext}`;
      badge.textContent = ext || "?";

      const nameSpan = document.createElement("span");
      nameSpan.className = "file-name";
      nameSpan.textContent = file.name;

      const right = document.createElement("div");
      right.className = "file-right";
      const sizeSpan = document.createElement("span");
      sizeSpan.className = "file-size";
      sizeSpan.textContent = fmtBytes(file.size);

      meta.appendChild(badge);
      meta.appendChild(nameSpan);
      right.appendChild(sizeSpan);

      if (filesQueue.length > 1) {
        const upBtn = document.createElement("button");
        upBtn.type = "button";
        upBtn.className = "order-btn";
        upBtn.title = "Move up";
        upBtn.textContent = "↑";
        upBtn.disabled = idx === 0;
        upBtn.addEventListener("click", () => {
          [filesQueue[idx - 1], filesQueue[idx]] = [filesQueue[idx], filesQueue[idx - 1]];
          renderQueue();
        });

        const dnBtn = document.createElement("button");
        dnBtn.type = "button";
        dnBtn.className = "order-btn";
        dnBtn.title = "Move down";
        dnBtn.textContent = "↓";
        dnBtn.disabled = idx === filesQueue.length - 1;
        dnBtn.addEventListener("click", () => {
          [filesQueue[idx + 1], filesQueue[idx]] = [filesQueue[idx], filesQueue[idx + 1]];
          renderQueue();
        });
        right.appendChild(upBtn);
        right.appendChild(dnBtn);
      }

      const rem = document.createElement("button");
      rem.type = "button";
      rem.className = "remove-btn";
      rem.title = "Remove file";
      rem.textContent = "×";
      rem.addEventListener("click", () => {
        filesQueue.splice(idx, 1);
        renderQueue();
      });

      right.appendChild(rem);
      li.appendChild(meta);
      li.appendChild(right);
      fileList.appendChild(li);
    });

    updateContextualOptions();
    updateRunButton();
  }

  function stopScanCamera() {
    if (scanStream) {
      try { scanStream.getTracks().forEach((t) => t.stop()); } catch {}
      scanStream = null;
    }
    if (scanVideo) scanVideo.srcObject = null;
    if (scanViewfinderWrap) scanViewfinderWrap.classList.add("hidden");
    if (scanCamToggleBtn) scanCamToggleBtn.textContent = "Enable camera";
    if (scanCamStatus) scanCamStatus.textContent = "Off until you enable it";
  }

  function classifyScanKind(name) {
    const ext = getExt(name || "");
    if (ext === "pdf") return "pdf";
    if (ext === "tif" || ext === "tiff") return "tiff";
    return "image";
  }

  function addScanPages(entries) {
    const allowed = new Set(["jpg", "jpeg", "png", "tif", "tiff", "bmp", "webp", "pdf"]);
    let added = 0;
    const rejected = [];
    for (const entry of entries || []) {
      const f = entry && entry.file ? entry.file : entry;
      if (!f || !f.name) continue;
      const ext = getExt(f.name);
      if (!allowed.has(ext)) {
        rejected.push(f.name);
        continue;
      }
      if (scanPages.length >= 25) {
        showError("You can add up to 25 scan items per PDF batch. Create a PDF first to start another batch.");
        break;
      }
      const kind = classifyScanKind(f.name);
      const url = kind === "image" ? URL.createObjectURL(f) : "";
      scanPages.push({ file: f, url, rotation: 0, source: (entry && entry.source) || "Imported", kind });
      added += 1;
    }
    if (added > 0) renderScanPages();
    if (rejected.length > 0) {
      showError(`Skipped unsupported scan file(s): ${rejected.join(", ")}. Allowed: jpg, jpeg, png, tif, tiff, bmp, webp, pdf.`);
    }
    return added;
  }

  function clearScanPages() {
    scanPages.forEach((p) => {
      if (p.url) { try { URL.revokeObjectURL(p.url); } catch {} }
    });
    scanPages = [];
    renderScanPages();
  }

  function renderScanPages() {
    if (!scanPagesGrid) return;
    scanPagesGrid.replaceChildren();
    if (scanPages.length === 0) {
      scanPagesWrap.classList.add("hidden");
      updateRunButton();
      return;
    }
    scanPagesWrap.classList.remove("hidden");
    scanPagesCount.textContent = `${scanPages.length} item${scanPages.length === 1 ? "" : "s"} ready`;

    scanPages.forEach((pg, idx) => {
      const li = document.createElement("li");
      li.className = "scan-page-card";

      const thumb = document.createElement("div");
      thumb.className = "scan-thumb-wrap";
      if (pg.kind === "pdf" || pg.kind === "tiff" || !pg.url) {
        const ph = document.createElement("div");
        ph.className = "scan-file-placeholder";
        const extBadge = document.createElement("span");
        extBadge.className = "scan-file-ext";
        extBadge.textContent = pg.kind === "pdf" ? "PDF" : pg.kind === "tiff" ? "TIFF" : getExt(pg.file.name).toUpperCase() || "FILE";
        const nameEl = document.createElement("span");
        nameEl.className = "scan-file-name";
        nameEl.textContent = pg.file.name;
        ph.appendChild(extBadge);
        ph.appendChild(nameEl);
        ph.style.transform = `rotate(${pg.rotation}deg)`;
        thumb.appendChild(ph);
      } else {
        const img = document.createElement("img");
        img.src = pg.url;
        img.alt = `Scanned page ${idx + 1}`;
        img.style.transform = `rotate(${pg.rotation}deg)`;
        thumb.appendChild(img);
      }
      const num = document.createElement("span");
      num.className = "scan-page-num";
      num.textContent = `Page ${idx + 1}`;
      thumb.appendChild(num);
      if (pg.source) {
        const srcBadge = document.createElement("span");
        srcBadge.className = "scan-page-source";
        srcBadge.textContent = pg.source;
        thumb.appendChild(srcBadge);
      }

      const ctrls = document.createElement("div");
      ctrls.className = "scan-page-controls";
      const leftGroup = document.createElement("div");
      leftGroup.className = "file-right";

      const upBtn = document.createElement("button");
      upBtn.type = "button";
      upBtn.className = "order-btn";
      upBtn.title = "Move earlier";
      upBtn.textContent = "←";
      upBtn.disabled = idx === 0;
      upBtn.addEventListener("click", () => {
        [scanPages[idx - 1], scanPages[idx]] = [scanPages[idx], scanPages[idx - 1]];
        renderScanPages();
      });

      const dnBtn = document.createElement("button");
      dnBtn.type = "button";
      dnBtn.className = "order-btn";
      dnBtn.title = "Move later";
      dnBtn.textContent = "→";
      dnBtn.disabled = idx === scanPages.length - 1;
      dnBtn.addEventListener("click", () => {
        [scanPages[idx + 1], scanPages[idx]] = [scanPages[idx], scanPages[idx + 1]];
        renderScanPages();
      });

      const rotBtn = document.createElement("button");
      rotBtn.type = "button";
      rotBtn.className = "order-btn";
      rotBtn.title = "Rotate 90 degrees";
      rotBtn.textContent = "↻";
      rotBtn.addEventListener("click", () => {
        pg.rotation = (pg.rotation + 90) % 360;
        renderScanPages();
      });

      leftGroup.appendChild(upBtn);
      leftGroup.appendChild(dnBtn);
      leftGroup.appendChild(rotBtn);

      const remBtn = document.createElement("button");
      remBtn.type = "button";
      remBtn.className = "remove-btn";
      remBtn.title = "Remove page";
      remBtn.textContent = "×";
      remBtn.addEventListener("click", () => {
        if (pg.url) { try { URL.revokeObjectURL(pg.url); } catch {} }
        scanPages.splice(idx, 1);
        renderScanPages();
      });

      ctrls.appendChild(leftGroup);
      ctrls.appendChild(remBtn);
      li.appendChild(thumb);
      li.appendChild(ctrls);
      scanPagesGrid.appendChild(li);
    });
    updateRunButton();
  }

  function updateRunButton() {
    if (isBusy) {
      runBtn.disabled = true;
      if (mode === "convert") runBtn.textContent = "Converting...";
      else if (mode === "compress") runBtn.textContent = "Compressing...";
      else if (mode === "expand") runBtn.textContent = "Expanding...";
      else if (mode === "scan") runBtn.textContent = "Creating PDF...";
      else if (mode === "markdown") runBtn.textContent = "Preparing Markdown...";
      else runBtn.textContent = "Merging...";
      return;
    }
    if (mode === "scan") {
      if (scanPages.length === 0) {
        runBtn.disabled = true;
        runBtn.textContent = "Capture or add a page to start";
        return;
      }
      runBtn.disabled = false;
      runBtn.textContent = `Create PDF from ${scanPages.length} page${scanPages.length === 1 ? "" : "s"}`;
      return;
    }
    const qCount = filesQueue.length;
    if (qCount === 0) {
      runBtn.disabled = true;
      runBtn.textContent = "Select files to start";
      return;
    }
    if (mode === "merge" && qCount < 2) {
      runBtn.disabled = true;
      runBtn.textContent = "Add at least 2 files to merge";
      return;
    }
    runBtn.disabled = false;
    const countLabel = `${qCount} file${qCount === 1 ? "" : "s"}`;
    if (mode === "convert") {
      runBtn.textContent = `Convert ${countLabel} to ${selectedFormat.toUpperCase()}`;
    } else if (mode === "compress") {
      runBtn.textContent =
        compressMethod === "target_size"
          ? `Compress ${countLabel} under ${targetSizeInput.value || "?"} ${targetUnitSelect.value.toUpperCase()}`
          : `Compress ${countLabel}`;
    } else if (mode === "expand") {
      runBtn.textContent =
        expandMethod === "exact_size"
          ? `Expand ${countLabel} to ${expandTargetSizeInput.value || "?"} ${expandTargetUnitSelect.value.toUpperCase()}`
          : `Expand ${countLabel}`;
    } else if (mode === "markdown") {
      runBtn.textContent = `Prepare Markdown from ${countLabel}`;
    } else {
      runBtn.textContent = `Merge ${countLabel} into 1 ${selectedMergeFormat.toUpperCase()}`;
    }
  }

  function addFiles(fileListObj) {
    clearError();
    const allowed = new Set(["jpg", "jpeg", "png", "doc", "docx", "pdf"]);
    const rejected = [];
    for (const f of Array.from(fileListObj)) {
      const ext = getExt(f.name);
      if (!allowed.has(ext)) {
        rejected.push(f.name);
        continue;
      }
      filesQueue.push(f);
    }
    if (rejected.length > 0) {
      showError(`Skipped unsupported file(s): ${rejected.join(", ")}. Allowed: jpg, jpeg, png, doc, docx, pdf.`);
    }
    renderQueue();
  }

  dropZone.addEventListener("click", () => fileInput.click());
  dropZone.addEventListener("keydown", (e) => {
    if (e.key === "Enter" || e.key === " ") {
      e.preventDefault();
      fileInput.click();
    }
  });
  fileInput.addEventListener("change", () => {
    if (fileInput.files.length > 0) addFiles(fileInput.files);
    fileInput.value = "";
  });

  dropZone.addEventListener("dragover", (e) => {
    e.preventDefault();
    dropZone.classList.add("dragover");
  });
  dropZone.addEventListener("dragleave", () => dropZone.classList.remove("dragover"));
  dropZone.addEventListener("drop", (e) => {
    e.preventDefault();
    dropZone.classList.remove("dragover");
    if (e.dataTransfer?.files?.length) addFiles(e.dataTransfer.files);
  });

  clearFilesBtn.addEventListener("click", () => {
    filesQueue = [];
    clearError();
    renderQueue();
  });

  wipeNowBtn.addEventListener("click", () => wipeAllNow());
  bundleBtn.addEventListener("click", () => {
    if (currentBundleUrl) downloadProtectedFile(currentBundleUrl, currentBundleName, bundleBtn);
  });

  function switchMode(nextMode) {
    mode = nextMode;
    document.querySelectorAll(".tab-btn").forEach((b) => {
      const active = b.dataset.mode === mode;
      b.classList.toggle("active", active);
      b.setAttribute("aria-selected", active ? "true" : "false");
    });
    convertPanel.classList.toggle("hidden", mode !== "convert");
    compressPanel.classList.toggle("hidden", mode !== "compress");
    expandPanel.classList.toggle("hidden", mode !== "expand");
    mergePanel.classList.toggle("hidden", mode !== "merge");
    if (scanPanel) scanPanel.classList.toggle("hidden", mode !== "scan");
    if (markdownPanel) markdownPanel.classList.toggle("hidden", mode !== "markdown");
    dropZone.classList.toggle("hidden", mode === "scan");
    fileQueueWrap.classList.toggle("hidden", mode === "scan" || filesQueue.length === 0);
    if (mode !== "scan") stopScanCamera();
    if (window.LFCScanner && typeof window.LFCScanner.onModeChange === "function") {
      window.LFCScanner.onModeChange(mode);
    }
    if (TOOL_META[mode]) {
      if (toolHeading) toolHeading.textContent = TOOL_META[mode].title;
      if (toolSubheading) toolSubheading.textContent = TOOL_META[mode].sub;
    }
    clearError();
    updateContextualOptions();
    updateRunButton();
  }

  document.querySelectorAll(".tab-btn").forEach((btn) => {
    btn.addEventListener("click", () => switchMode(btn.dataset.mode));
  });

  fmtPills.forEach((pill) => {
    pill.addEventListener("click", () => {
      selectedFormat = pill.dataset.fmt;
      fmtPills.forEach((p) => p.classList.toggle("active", p === pill));
      updateContextualOptions();
      updateRunButton();
    });
  });

  mergeFmtPills.forEach((pill) => {
    pill.addEventListener("click", () => {
      selectedMergeFormat = pill.dataset.mfmt;
      mergeFmtPills.forEach((p) => p.classList.toggle("active", p === pill));
      updateContextualOptions();
      updateRunButton();
    });
  });

  subTabBtns.forEach((btn) => {
    btn.addEventListener("click", () => {
      compressMethod = btn.dataset.cmode;
      subTabBtns.forEach((b) => {
        const active = b === btn;
        b.classList.toggle("active", active);
        b.setAttribute("aria-selected", active ? "true" : "false");
      });
      presetCompBox.classList.toggle("hidden", compressMethod !== "preset");
      targetSizeBox.classList.toggle("hidden", compressMethod !== "target_size");
      updateRunButton();
    });
  });

  presetCards.forEach((card) => {
    card.addEventListener("click", () => {
      selectedPreset = card.dataset.preset;
      customModeToggle.checked = false;
      presetCards.forEach((c) => c.classList.toggle("active", c === card));
    });
  });

  customQualityRange.addEventListener("input", () => {
    customQualityVal.textContent = `${customQualityRange.value}%`;
    customModeToggle.checked = true;
  });

  targetSizeInput.addEventListener("input", updateRunButton);
  targetUnitSelect.addEventListener("change", updateRunButton);

  chipBtns.forEach((chip) => {
    chip.addEventListener("click", () => {
      targetSizeInput.value = chip.dataset.val;
      targetUnitSelect.value = chip.dataset.unit;
      updateRunButton();
    });
  });

  expandSubTabBtns.forEach((btn) => {
    btn.addEventListener("click", () => {
      expandMethod = btn.dataset.emode;
      expandSubTabBtns.forEach((b) => {
        const active = b === btn;
        b.classList.toggle("active", active);
        b.setAttribute("aria-selected", active ? "true" : "false");
      });
      expandExactBox.classList.toggle("hidden", expandMethod !== "exact_size");
      expandPresetBox.classList.toggle("hidden", expandMethod !== "preset");
      updateRunButton();
    });
  });

  expandPresetCards.forEach((card) => {
    card.addEventListener("click", () => {
      selectedExpandPreset = card.dataset.epreset;
      expandCustomToggle.checked = false;
      expandPresetCards.forEach((c) => c.classList.toggle("active", c === card));
    });
  });

  expandScaleRange.addEventListener("input", () => {
    expandScaleVal.textContent = `${parseFloat(expandScaleRange.value).toFixed(1)}×`;
    expandCustomToggle.checked = true;
  });

  expandQualityRange.addEventListener("input", () => {
    expandQualityVal.textContent = `${expandQualityRange.value}%`;
    expandCustomToggle.checked = true;
  });

  expandPdfRasterToggle.addEventListener("change", () => {
    expandCustomToggle.checked = true;
  });

  expandTargetSizeInput.addEventListener("input", updateRunButton);
  expandTargetUnitSelect.addEventListener("change", updateRunButton);

  expandChipBtns.forEach((chip) => {
    chip.addEventListener("click", () => {
      expandTargetSizeInput.value = chip.dataset.val;
      expandTargetUnitSelect.value = chip.dataset.unit;
      updateRunButton();
    });
  });

  infoBtn.addEventListener("click", () => infoDialog.showModal());
  closeDialogBtn.addEventListener("click", () => infoDialog.close());

  if (scanCamToggleBtn) {
    scanCamToggleBtn.addEventListener("click", async () => {
      clearError();
      if (scanStream) {
        stopScanCamera();
        return;
      }
      if (!navigator.mediaDevices || !navigator.mediaDevices.getUserMedia) {
        scanCamStatus.textContent = "Camera preview unavailable — use Add photo";
        showError("Your browser does not support live camera capture here. Use Add photo instead.");
        return;
      }
      scanCamStatus.textContent = "Waiting for camera permission...";
      try {
        const camSelect = document.getElementById("scanCamDeviceSelect");
        const selectedId = camSelect ? camSelect.value : "";
        const videoConstraints = selectedId
          ? { deviceId: { exact: selectedId }, width: { ideal: 1920 }, height: { ideal: 1440 } }
          : { facingMode: { ideal: "environment" }, width: { ideal: 1920 }, height: { ideal: 1440 } };
        scanStream = await navigator.mediaDevices.getUserMedia({ video: videoConstraints, audio: false });
        scanVideo.srcObject = scanStream;
        scanViewfinderWrap.classList.remove("hidden");
        scanCamToggleBtn.textContent = "Stop camera";
        scanCamStatus.textContent = "Camera active";
        if (window.LFCScanner && typeof window.LFCScanner.refreshCameras === "function") {
          window.LFCScanner.refreshCameras(scanStream);
        }
      } catch {
        scanCamStatus.textContent = "Permission denied or camera unavailable";
        showError("Camera access was denied or unavailable. You can still scan from a Scanner machine, USB/Bluetooth, or Import / Folder.");
      }
    });
  }

  if (scanStopCamBtn) scanStopCamBtn.addEventListener("click", () => stopScanCamera());

  if (scanCaptureBtn) {
    scanCaptureBtn.addEventListener("click", () => {
      if (!scanStream || !scanVideo.videoWidth || !scanVideo.videoHeight) return;
      const canvas = document.createElement("canvas");
      canvas.width = scanVideo.videoWidth;
      canvas.height = scanVideo.videoHeight;
      canvas.getContext("2d").drawImage(scanVideo, 0, 0, canvas.width, canvas.height);
      if (scanFlash) {
        scanFlash.classList.add("active");
        setTimeout(() => scanFlash.classList.remove("active"), 160);
      }
      canvas.toBlob((blob) => {
        if (!blob) return;
        const fname = `scan_page_${scanPages.length + 1}.jpg`;
        addScanPages([{ file: new File([blob], fname, { type: "image/jpeg" }), source: "Camera" }]);
      }, "image/jpeg", 0.92);
    });
  }

  if (scanPickPhotoBtn && scanFileInput) {
    scanPickPhotoBtn.addEventListener("click", () => scanFileInput.click());
    scanFileInput.addEventListener("change", () => {
      clearError();
      const files = Array.from(scanFileInput.files || []).map((f) => ({ file: f, source: "File" }));
      scanFileInput.value = "";
      addScanPages(files);
    });
  }

  if (scanClearPagesBtn) scanClearPagesBtn.addEventListener("click", () => clearScanPages());

  scanFilterPills.forEach((pill) => {
    pill.addEventListener("click", () => {
      scanFilter = pill.dataset.sfilter;
      scanFilterPills.forEach((p) => p.classList.toggle("active", p === pill));
    });
  });

  if (scanLocToggle) {
    scanLocToggle.addEventListener("change", () => {
      if (!scanLocToggle.checked) {
        scanLocationLabel = "";
        scanLocStatus.textContent = "Not included";
        scanLocClearBtn.classList.add("hidden");
        return;
      }
      if (!navigator.geolocation) {
        scanLocToggle.checked = false;
        scanLocStatus.textContent = "Location unavailable on this device";
        return;
      }
      scanLocStatus.textContent = "Waiting for location permission...";
      navigator.geolocation.getCurrentPosition(
        (pos) => {
          scanLocationLabel = `${pos.coords.latitude.toFixed(4)}, ${pos.coords.longitude.toFixed(4)}`;
          scanLocStatus.textContent = `Tagged: ${scanLocationLabel}`;
          scanLocClearBtn.classList.remove("hidden");
        },
        () => {
          scanLocToggle.checked = false;
          scanLocationLabel = "";
          scanLocStatus.textContent = "Location permission declined";
          scanLocClearBtn.classList.add("hidden");
        },
        { enableHighAccuracy: false, timeout: 10000, maximumAge: 60000 }
      );
    });
  }

  if (scanLocClearBtn) {
    scanLocClearBtn.addEventListener("click", () => {
      scanLocationLabel = "";
      scanLocToggle.checked = false;
      scanLocStatus.textContent = "Not included";
      scanLocClearBtn.classList.add("hidden");
    });
  }

  mdPresetCards.forEach((card) => {
    card.addEventListener("click", () => {
      selectedMdPreset = card.dataset.mpreset;
      mdPresetCards.forEach((c) => c.classList.toggle("active", c === card));
    });
  });

  if (mdCopyBtn) {
    mdCopyBtn.addEventListener("click", async () => {
      if (!lastMarkdownPreview) return;
      try {
        await navigator.clipboard.writeText(lastMarkdownPreview);
        const orig = mdCopyBtn.textContent;
        mdCopyBtn.textContent = "Copied";
        setTimeout(() => { mdCopyBtn.textContent = orig; }, 1600);
      } catch {
        showError("Could not copy automatically. Select the preview text to copy.");
      }
    });
  }

  runBtn.addEventListener("click", async () => {
    if (mode === "scan" ? scanPages.length === 0 : filesQueue.length === 0) return;
    if (isBusy) return;
    clearError();
    resultsCard.classList.add("hidden");
    isBusy = true;
    updateRunButton();

    try {
      const fd = new FormData();
      if (mode === "scan") {
        scanPages.forEach((p) => fd.append("files", p.file));
      } else {
        filesQueue.forEach((f) => fd.append("files", f));
      }
      const jt = jobTitleInput ? jobTitleInput.value.trim() : "";
      if (jt) fd.append("job_title", jt);

      let endpoint = "/api/convert";
      if (mode === "scan") {
        endpoint = "/api/scan-pdf";
        fd.append("page_size", scanPageSizeSelect.value);
        fd.append("filter_mode", scanFilter);
        fd.append("quality", scanQualitySelect.value);
        fd.append("rotations", JSON.stringify(scanPages.map((p) => p.rotation)));
        const sources = Array.from(new Set(scanPages.map((p) => p.source).filter(Boolean)));
        if (sources.length > 0) fd.append("source_label", sources.join(", ").slice(0, 60));
        if (scanLocToggle && scanLocToggle.checked && scanLocationLabel) {
          fd.append("include_location", "true");
          fd.append("location_label", scanLocationLabel);
        }
      } else if (mode === "markdown") {
        endpoint = "/api/markdown";
        fd.append("preset", selectedMdPreset);
        fd.append("tokenizer", mdTokenizerSelect.value);
        fd.append("combine", mdCombineToggle.checked ? "true" : "false");
      } else if (mode === "convert") {
        fd.append("target_format", selectedFormat);
        fd.append("merge", mergeToggle.checked ? "true" : "false");
        fd.append("page_size", pageSizeSelect.value);
        fd.append("dpi", dpiSelect.value);
        fd.append("quality", convQualitySelect.value);
      } else if (mode === "compress") {
        endpoint = "/api/compress";
        fd.append("compress_mode", compressMethod);
        if (compressMethod === "target_size") {
          const val = parseFloat(targetSizeInput.value);
          if (!Number.isFinite(val) || val <= 0) {
            throw new Error("Please enter a valid positive number for the target size.");
          }
          fd.append("target_size", String(val));
          fd.append("target_unit", targetUnitSelect.value);
          if (allowRasterizeToggle && allowRasterizeToggle.checked) {
            fd.append("allow_rasterize", "true");
          }
        } else {
          const useCustom = customModeToggle.checked;
          fd.append("preset", useCustom ? "custom" : selectedPreset);
          if (useCustom) {
            fd.append("quality", customQualityRange.value);
            fd.append("max_dim", maxDimSelect.value);
          }
        }
      } else if (mode === "expand") {
        endpoint = "/api/expand";
        fd.append("expand_mode", expandMethod);
        if (expandMethod === "exact_size") {
          const val = parseFloat(expandTargetSizeInput.value);
          if (!Number.isFinite(val) || val <= 0) {
            throw new Error("Please enter a valid positive number for the exact size required.");
          }
          fd.append("target_size", String(val));
          fd.append("target_unit", expandTargetUnitSelect.value);
          fd.append("match_mode", expandMatchModeSelect.value);
          fd.append("preserve_dims", expandContentModeSelect.value === "preserve" ? "true" : "false");
          fd.append("shrink_if_larger", expandShrinkToggle.checked ? "true" : "false");
        } else {
          const useCustom = expandCustomToggle.checked;
          fd.append("preset", useCustom ? "custom" : selectedExpandPreset);
          if (useCustom) {
            fd.append("scale", expandScaleRange.value);
            fd.append("quality", expandQualityRange.value);
            fd.append("pdf_raster_dpi", expandPdfRasterToggle.checked ? "300" : "0");
          }
        }
      } else {
        endpoint = "/api/merge";
        fd.append("target_format", selectedMergeFormat);
        fd.append("layout", mergeLayoutSelect.value);
        fd.append("match_scale", mergeScaleSelect.value);
        fd.append("gap", mergeGapSelect.value);
        fd.append("dpi", mergeDpiSelect.value);
        fd.append("page_size", mergePageSizeSelect.value);
        fd.append("page_break", mergePageBreakToggle.checked ? "true" : "false");
      }

      await ensureSession();

      const setProgress = (pct) => {
        if (!uploadProgressWrap || !uploadProgressBar) return;
        const clamped = Math.max(0, Math.min(100, Math.round(pct)));
        uploadProgressWrap.classList.remove("hidden");
        uploadProgressWrap.setAttribute("aria-valuenow", String(clamped));
        uploadProgressBar.style.width = `${clamped}%`;
      };
      if (cancelRunBtn) cancelRunBtn.classList.remove("hidden");
      setProgress(4);

      const { status, rawText } = await new Promise((resolve, reject) => {
        const xhr = new XMLHttpRequest();
        activeRunXhr = xhr;
        xhr.open("POST", endpoint, true);
        xhr.timeout = 180000;
        const hdrs = authHeaders();
        Object.keys(hdrs).forEach((k) => xhr.setRequestHeader(k, hdrs[k]));
        xhr.upload.onprogress = (ev) => {
          if (ev.lengthComputable && ev.total > 0) {
            setProgress((ev.loaded / ev.total) * 90);
          }
        };
        xhr.onload = () => {
          setProgress(100);
          resolve({ status: xhr.status, rawText: xhr.responseText || "" });
        };
        xhr.onerror = () => reject(new TypeError("Failed to fetch"));
        xhr.ontimeout = () => reject(new Error("Request timed out. Try fewer or smaller files."));
        xhr.onabort = () => reject(Object.assign(new Error("Processing cancelled."), { name: "AbortError" }));
        xhr.send(fd);
      });
      activeRunXhr = null;

      let data = {};
      try { data = JSON.parse(rawText); } catch {
        throw new Error(status >= 200 && status < 300 ? "Invalid server response." : `Server error (${status}).`);
      }
      if (status === 401) {
        tabSessionId = null;
        tabSessionToken = null;
        closeTicketWebSocket();
        await ensureSession();
        throw new Error("Session was wiped or expired. Please click Run again.");
      }
      if (status < 200 || status >= 300) throw new Error(data.error || "Processing failed.");
      renderResults(data);
    } catch (err) {
      activeRunXhr = null;
      const msg = err?.message || "";
      if (err?.name === "AbortError") {
        if (suppressNextAbortError) {
          suppressNextAbortError = false;
        } else {
          showError("Cancelled.");
        }
      } else if (err?.name === "TypeError" || /failed to fetch|networkerror/i.test(msg)) {
        await checkBackendHealth();
        showError(BACKEND_MISSING_MSG);
      } else {
        showError(msg || "Unexpected error during processing.");
      }
    } finally {
      activeRunXhr = null;
      if (cancelRunBtn) cancelRunBtn.classList.add("hidden");
      if (uploadProgressWrap) {
        uploadProgressWrap.classList.add("hidden");
        uploadProgressWrap.setAttribute("aria-valuenow", "0");
      }
      if (uploadProgressBar) uploadProgressBar.style.width = "0%";
      isBusy = false;
      updateRunButton();
    }
  });

  if (cancelRunBtn) {
    cancelRunBtn.addEventListener("click", () => {
      if (activeRunXhr) {
        try { activeRunXhr.abort(); } catch {}
      }
    });
  }

  function renderResults(data, opts = {}) {
    currentResultData = data;
    if (!opts.preserveNotice) clearResultsNotice();
    resultsList.innerHTML = "";
    const items = data.items || [];

    let totalIn = 0;
    let totalOut = 0;
    items.forEach((item) => {
      totalIn += item.original_bytes || 0;
      totalOut += item.output_bytes || 0;

      const li = document.createElement("li");
      li.className = "result-item";

      const info = document.createElement("div");
      info.className = "result-info";

      const title = document.createElement("div");
      title.className = "result-name";
      title.textContent = item.output_name;
      if (item.is_locked) {
        const lockBadge = document.createElement("span");
        lockBadge.className = "locked-badge";
        lockBadge.textContent = "Locked";
        title.appendChild(lockBadge);
      }

      const sub = document.createElement("div");
      sub.className = "result-sub";
      sub.textContent = `${fmtBytes(item.original_bytes)} -> ${fmtBytes(item.output_bytes)} • ${item.note}`;

      if (typeof item.saved_percent === "number") {
        const badge = document.createElement("span");
        badge.className = "saved-badge";
        badge.textContent = item.saved_percent > 0 ? `-${item.saved_percent}%` : "0% (already minimal)";
        sub.appendChild(badge);
      } else if (typeof item.expanded_percent === "number") {
        const badge = document.createElement("span");
        badge.className = item.exact_match ? "expanded-badge exact" : "expanded-badge";
        const sign = item.expanded_percent > 0 ? "+" : "";
        const pctLabel = item.expanded_percent === 0 ? "0% (unchanged)" : `${sign}${item.expanded_percent}%`;
        badge.textContent = item.exact_match ? `${pctLabel} • Exact Size` : pctLabel;
        sub.appendChild(badge);
      }

      const acts = document.createElement("div");
      acts.className = "history-file-actions";

      const renameBtn = document.createElement("button");
      renameBtn.type = "button";
      renameBtn.className = "ghost-dark-btn";
      renameBtn.textContent = "Rename";
      renameBtn.addEventListener("click", () => {
        if (info.querySelector(".rename-inline-form")) return;
        title.classList.add("hidden");
        const form = buildInlineRenameForm(
          item.output_name,
          async (fullNewName) => {
            const { res, data: rData } = await sessionFilePost("/api/session/files/rename", {
              job_id: data.job_id,
              download_url: item.download_url,
              name: fullNewName,
            });
            if (!res.ok) throw new Error(rData.error || "Could not rename file.");
            item.output_name = rData.output_name;
            showResultsNotice(`Renamed to "${item.output_name}".`);
            renderResults(currentResultData, { preserveNotice: true });
          },
          () => {
            form.remove();
            title.classList.remove("hidden");
          }
        );
        info.insertBefore(form, sub);
      });
      acts.appendChild(renameBtn);

      const lockBtn = document.createElement("button");
      lockBtn.type = "button";
      lockBtn.className = "lock-btn";
      lockBtn.textContent = item.is_locked ? "Unlock" : "Set password";
      lockBtn.addEventListener("click", () => {
        openFileLockDialog({
          mode: item.is_locked ? "unlock" : "lock",
          filename: item.output_name,
          onSubmit: async (pw) => {
            const isUnlock = Boolean(item.is_locked);
            const endpoint = isUnlock ? "/api/session/files/unlock" : "/api/session/files/lock";
            const { res, data: lData } = await sessionFilePost(endpoint, {
              job_id: data.job_id,
              download_url: item.download_url,
              password: pw,
            });
            if (!res.ok) throw new Error(lData.error || (isUnlock ? "Could not unlock file." : "Could not lock file."));
            item.output_name = lData.output_name;
            item.output_bytes = lData.output_bytes;
            item.is_locked = Boolean(lData.is_locked);
            const cleanNote = String(item.note || "").replace(/\s*·?\s*Password-locked(?:\s*\([^)]*\))?/i, "").trim().replace(/[·\s]+$/, "");
            if (item.is_locked) {
              const tag = lData.lock_format === "pdf_aes256" ? "Password-locked (AES-256 PDF)" : "Password-locked (AES-256-GCM)";
              item.note = cleanNote ? `${cleanNote} · ${tag}` : tag;
            } else {
              item.note = cleanNote || "Unlocked";
            }
            showResultsNotice(item.is_locked ? `Password-locked "${item.output_name}".` : `Unlocked "${item.output_name}".`);
            renderResults(currentResultData, { preserveNotice: true });
          },
        });
      });
      acts.appendChild(lockBtn);

      const dl = document.createElement("button");
      dl.type = "button";
      dl.className = "dl-btn";
      dl.textContent = "Download";
      dl.addEventListener("click", () => downloadProtectedFile(item.download_url, item.output_name, dl));
      acts.appendChild(dl);

      info.appendChild(title);
      info.appendChild(sub);
      li.appendChild(info);
      li.appendChild(acts);
      resultsList.appendChild(li);
    });

    if (mode === "convert") resultsTitle.textContent = "Conversion ready";
    else if (mode === "compress") resultsTitle.textContent = "Compression complete";
    else if (mode === "expand") resultsTitle.textContent = "Expansion complete";
    else if (mode === "scan") resultsTitle.textContent = "Scanned PDF ready";
    else if (mode === "markdown") resultsTitle.textContent = "Markdown ready";
    else resultsTitle.textContent = "Merge complete";

    if (mode === "compress" && totalIn > 0) {
      const pct = (((totalIn - totalOut) / totalIn) * 100).toFixed(1);
      resultsSummary.textContent = `Total: ${fmtBytes(totalIn)} -> ${fmtBytes(totalOut)} (${pct}% saved)`;
    } else if (mode === "expand" && totalIn > 0) {
      const pct = (((totalOut - totalIn) / totalIn) * 100).toFixed(1);
      const sign = totalOut >= totalIn ? "+" : "";
      resultsSummary.textContent = `Total: ${fmtBytes(totalIn)} -> ${fmtBytes(totalOut)} (${sign}${pct}%)`;
    } else {
      resultsSummary.textContent = `${items.length} output item${items.length === 1 ? "" : "s"} ready`;
    }

    if (data.bundle_url) {
      currentBundleUrl = data.bundle_url;
      currentBundleName = data.bundle_url.split("/").pop() || "batch_files.zip";
      bundleBtn.classList.remove("hidden");
    } else {
      currentBundleUrl = null;
      bundleBtn.classList.add("hidden");
    }

    if (data.markdown_metrics && mdMetricsBox) {
      const m = data.markdown_metrics;
      mdTokenizerBadge.textContent = m.tokenizer_standard || "o200k_base";
      mdOrigTokens.textContent = Number(m.original_tokens || 0).toLocaleString();
      mdOutTokens.textContent = Number(m.markdown_tokens || 0).toLocaleString();
      mdSavedTokens.textContent = Number(m.tokens_saved || 0).toLocaleString();
      mdReductionPct.textContent = `${m.reduction_percent || 0}%`;
      const parts = [
        `${Number(m.original_words || 0).toLocaleString()} → ${Number(m.markdown_words || 0).toLocaleString()} words`,
        `File size: ${fmtBytes(m.original_bytes || 0)} → ${fmtBytes(m.output_bytes || 0)} (${m.file_size_reduction_percent || 0}% smaller)`,
      ];
      if (m.image_only_pages > 0) {
        parts.push(`${m.image_only_pages} image-only page(s) had no selectable text.`);
      }
      mdDetailLine.textContent = parts.join(" · ");
      lastMarkdownPreview = data.markdown_preview || "";
      mdPreviewCode.textContent = lastMarkdownPreview || "(No selectable text found)";
      mdMetricsBox.classList.remove("hidden");
    } else if (mdMetricsBox) {
      lastMarkdownPreview = "";
      mdMetricsBox.classList.add("hidden");
    }

    resultsCard.classList.remove("hidden");
    if (!opts.preserveNotice) {
      resultsCard.scrollIntoView({ behavior: "smooth", block: "nearest" });
    }
  }

  window.LFC = {
    authHeaders,
    switchMode,
    addScanPages,
    getScanPageCount: () => scanPages.length,
    isScanMode: () => mode === "scan",
    showError,
    clearError,
    isCameraActive: () => Boolean(scanStream),
    restartCameraWithDevice: async (deviceId) => {
      if (!scanStream || !navigator.mediaDevices || !navigator.mediaDevices.getUserMedia) return;
      try { scanStream.getTracks().forEach((t) => t.stop()); } catch {}
      try {
        const videoConstraints = deviceId
          ? { deviceId: { exact: deviceId }, width: { ideal: 1920 }, height: { ideal: 1440 } }
          : { facingMode: { ideal: "environment" }, width: { ideal: 1920 }, height: { ideal: 1440 } };
        scanStream = await navigator.mediaDevices.getUserMedia({ video: videoConstraints, audio: false });
        scanVideo.srcObject = scanStream;
        scanViewfinderWrap.classList.remove("hidden");
        scanCamToggleBtn.textContent = "Stop camera";
        scanCamStatus.textContent = "Camera active";
      } catch {
        stopScanCamera();
        showError("Could not switch to the selected camera.");
      }
    },
  };
  // scanner.js resolves the host bridge via window.LFCAppBridge
  window.LFCAppBridge = window.LFC;

  window.addEventListener("pagehide", (e) => {
    stopScanCamera();
    if (!e.persisted) wipeSessionOnUnload();
  });
  window.addEventListener("pageshow", (e) => {
    if (e.persisted) {
      filesQueue = [];
      clearScanPages();
      currentResultData = null;
      currentBundleUrl = null;
      resultsCard.classList.add("hidden");
      resultsList.replaceChildren();
      renderQueue();
      checkBackendHealth();
    }
  });
  document.addEventListener("visibilitychange", () => {
    if (document.visibilityState === "visible") pingSession();
  });
  window.addEventListener("focus", () => {
    checkBackendHealth();
    pingSession();
  });
  setInterval(checkBackendHealth, 5000);
  setInterval(pingSession, 10000);
  checkBackendHealth();
  renderQueue();
})();
