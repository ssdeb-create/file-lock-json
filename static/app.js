(() => {
  const IMAGE_EXTS = new Set(["jpg", "jpeg", "png"]);
  let mode = "convert";
  let selectedFormat = "pdf";
  let selectedMergeFormat = "pdf";
  let compressMethod = "preset";
  let selectedPreset = "balanced";
  let expandMethod = "exact_size";
  let selectedExpandPreset = "high";
  let filesQueue = [];
  let isBusy = false;
  let tabSessionId = null;
  let tabSessionToken = null;
  let sessionInitPromise = null;
  let ticketWs = null;
  let wsPingTimer = null;
  let currentBundleUrl = null;
  let currentBundleName = "batch_files.zip";

  const dropZone = document.getElementById("dropZone");
  const fileInput = document.getElementById("fileInput");
  const fileQueueWrap = document.getElementById("fileQueueWrap");
  const queueCount = document.getElementById("queueCount");
  const fileList = document.getElementById("fileList");
  const clearFilesBtn = document.getElementById("clearFilesBtn");

  const convertPanel = document.getElementById("convertPanel");
  const compressPanel = document.getElementById("compressPanel");
  const expandPanel = document.getElementById("expandPanel");
  const mergePanel = document.getElementById("mergePanel");
  const tabBtns = document.querySelectorAll(".tab-btn");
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

  const runBtn = document.getElementById("runBtn");
  const errorBox = document.getElementById("errorBox");
  const resultsCard = document.getElementById("resultsCard");
  const resultsTitle = document.getElementById("resultsTitle");
  const resultsSummary = document.getElementById("resultsSummary");
  const resultsList = document.getElementById("resultsList");
  const bundleBtn = document.getElementById("bundleBtn");
  const wipeNowBtn = document.getElementById("wipeNowBtn");

  const infoBtn = document.getElementById("infoBtn");
  const infoDialog = document.getElementById("infoDialog");
  const closeDialogBtn = document.getElementById("closeDialogBtn");
  const offlineBadge = document.getElementById("offlineBadge");

  const BACKEND_MISSING_MSG =
    "Backend server is not running. Double-click C:\\LocalFileConverter\\Start-LocalFileConverter.bat (or Start-LAN.bat) and keep that window open while converting.";

  function setOfflineBadge(isOffline, text) {
    offlineBadge.classList.toggle("offline", isOffline);
    const dot = document.createElement("span");
    dot.className = "dot";
    offlineBadge.replaceChildren(dot, document.createTextNode(` ${text}`));
  }

  function authHeaders(extra = {}) {
    const h = { "X-Requested-With": "LocalFileStudio", ...extra };
    if (tabSessionId && tabSessionToken) {
      h["X-Session-Id"] = tabSessionId;
      h["X-Session-Token"] = tabSessionToken;
    }
    return h;
  }

  function ticketBadgeText(sid) {
    const isLocal = ["127.0.0.1", "localhost", "::1"].includes(window.location.hostname);
    const prefix = isLocal ? "100% Offline" : "Zero-Retention";
    return sid ? `${prefix} • Ticket #${sid.slice(0, 8)} LIVE` : `${prefix} • Encrypted`;
  }

  function closeTicketWebSocket() {
    if (wsPingTimer) {
      clearInterval(wsPingTimer);
      wsPingTimer = null;
    }
    if (ticketWs) {
      const ws = ticketWs;
      ticketWs = null;
      try {
        ws.close(1000, "ticket_closed");
      } catch {}
    }
  }

  function connectTicketWebSocket() {
    if (!tabSessionId || !tabSessionToken || window.location.protocol === "file:") return;
    if (ticketWs && (ticketWs.readyState === WebSocket.OPEN || ticketWs.readyState === WebSocket.CONNECTING)) return;
    try {
      const proto = window.location.protocol === "https:" ? "wss://" : "ws://";
      const ws = new WebSocket(`${proto}${window.location.host}/api/ws/ticket`);
      ticketWs = ws;
      ws.addEventListener("open", () => {
        if (!tabSessionId || !tabSessionToken) {
          ws.close(1000, "no_session");
          return;
        }
        ws.send(JSON.stringify({ session_id: tabSessionId, session_token: tabSessionToken }));
        if (wsPingTimer) clearInterval(wsPingTimer);
        wsPingTimer = setInterval(() => {
          if (ws.readyState === WebSocket.OPEN) {
            ws.send(JSON.stringify({ type: "ping" }));
          }
        }, 18000);
      });
      ws.addEventListener("message", (ev) => {
        try {
          const msg = JSON.parse(ev.data);
          if (msg.type === "ticket_live" && tabSessionId) {
            setOfflineBadge(false, ticketBadgeText(tabSessionId));
          } else if (msg.type === "ping" && ws.readyState === WebSocket.OPEN) {
            ws.send(JSON.stringify({ type: "pong" }));
          }
        } catch {}
      });
      ws.addEventListener("close", () => {
        if (wsPingTimer) {
          clearInterval(wsPingTimer);
          wsPingTimer = null;
        }
        if (ticketWs === ws) ticketWs = null;
      });
      ws.addEventListener("error", () => {
        // Fallback HTTP heartbeat remains active if WS blocked
      });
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
      setOfflineBadge(false, ticketBadgeText(tabSessionId));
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
        tabSessionId = null;
        tabSessionToken = null;
        closeTicketWebSocket();
      } else if (res.ok) {
        connectTicketWebSocket();
      }
    } catch {
      // ignore transient network check
    }
  }

  function wipeSessionOnUnload() {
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
    const sid = tabSessionId;
    const tok = tabSessionToken;
    tabSessionId = null;
    tabSessionToken = null;
    filesQueue = [];
    currentBundleUrl = null;
    closeTicketWebSocket();
    fileInput.value = "";
    resultsCard.classList.add("hidden");
    resultsList.replaceChildren();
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
    try {
      await ensureSession();
    } catch {}
  }

  async function downloadProtectedFile(url, filename, btnEl) {
    if (!url) return;
    const origText = btnEl ? btnEl.textContent : "";
    if (btnEl) {
      btnEl.disabled = true;
      btnEl.textContent = "Decrypting...";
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
      setOfflineBadge(true, "Open via Start-LocalFileConverter.bat");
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
      setOfflineBadge(false, ticketBadgeText(tabSessionId));
      return true;
    } catch {
      setOfflineBadge(true, "Backend Stopped — Run .bat File");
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

    // Merge tab contextual options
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
      mergeQualityNote.textContent = "Word documents are combined via Microsoft Word preserving original formatting, tables, and images.";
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

      const sizeSpan = document.createElement("span");
      sizeSpan.className = "file-size";
      sizeSpan.textContent = fmtBytes(file.size);

      meta.appendChild(badge);
      meta.appendChild(nameSpan);

      const right = document.createElement("div");
      right.className = "file-right";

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

  function updateRunButton() {
    if (isBusy) {
      runBtn.disabled = true;
      if (mode === "convert") runBtn.textContent = "Converting locally...";
      else if (mode === "compress") runBtn.textContent = "Compressing locally...";
      else if (mode === "expand") runBtn.textContent = "Expanding locally...";
      else runBtn.textContent = "Merging locally...";
      return;
    }
    if (filesQueue.length === 0) {
      runBtn.disabled = true;
      runBtn.textContent = "Select files to start";
      return;
    }
    if (mode === "merge" && filesQueue.length < 2) {
      runBtn.disabled = true;
      runBtn.textContent = "Add at least 2 files to merge";
      return;
    }
    runBtn.disabled = false;
    const countLabel = `${filesQueue.length} file${filesQueue.length === 1 ? "" : "s"}`;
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

  wipeNowBtn.addEventListener("click", () => {
    wipeAllNow();
  });

  bundleBtn.addEventListener("click", () => {
    if (currentBundleUrl) {
      downloadProtectedFile(currentBundleUrl, currentBundleName, bundleBtn);
    }
  });

  tabBtns.forEach((btn) => {
    btn.addEventListener("click", () => {
      mode = btn.dataset.mode;
      tabBtns.forEach((b) => {
        const active = b === btn;
        b.classList.toggle("active", active);
        b.setAttribute("aria-selected", active ? "true" : "false");
      });
      convertPanel.classList.toggle("hidden", mode !== "convert");
      compressPanel.classList.toggle("hidden", mode !== "compress");
      expandPanel.classList.toggle("hidden", mode !== "expand");
      mergePanel.classList.toggle("hidden", mode !== "merge");
      clearError();
      updateContextualOptions();
      updateRunButton();
    });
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
      subTabBtns.forEach((b) => b.classList.toggle("active", b === btn));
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
      expandSubTabBtns.forEach((b) => b.classList.toggle("active", b === btn));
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

  runBtn.addEventListener("click", async () => {
    if (filesQueue.length === 0 || isBusy) return;
    clearError();
    resultsCard.classList.add("hidden");
    isBusy = true;
    updateRunButton();

    try {
      const fd = new FormData();
      filesQueue.forEach((f) => fd.append("files", f));

      let endpoint = "/api/convert";
      if (mode === "convert") {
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

      const res = await fetch(endpoint, {
        method: "POST",
        headers: authHeaders(),
        body: fd,
        cache: "no-store",
      });
      const rawText = await res.text();
      let data = {};
      try {
        data = JSON.parse(rawText);
      } catch {
        throw new Error(res.ok ? "Invalid server response." : `Server error (${res.status}).`);
      }
      if (res.status === 401) {
        tabSessionId = null;
        tabSessionToken = null;
        await ensureSession();
        throw new Error("Session was wiped or expired. Please click Run again.");
      }
      if (!res.ok) {
        throw new Error(data.error || "Processing failed.");
      }
      renderResults(data);
    } catch (err) {
      const msg = err?.message || "";
      if (err?.name === "TypeError" || /failed to fetch|networkerror/i.test(msg)) {
        await checkBackendHealth();
        showError(BACKEND_MISSING_MSG);
      } else {
        showError(msg || "Unexpected error during processing.");
      }
    } finally {
      isBusy = false;
      updateRunButton();
    }
  });

  function renderResults(data) {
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

      const dl = document.createElement("button");
      dl.type = "button";
      dl.className = "dl-btn";
      dl.textContent = "Download";
      dl.addEventListener("click", () => downloadProtectedFile(item.download_url, item.output_name, dl));

      info.appendChild(title);
      info.appendChild(sub);
      li.appendChild(info);
      li.appendChild(dl);
      resultsList.appendChild(li);
    });

    if (mode === "convert") resultsTitle.textContent = "Conversion Ready";
    else if (mode === "compress") resultsTitle.textContent = "Compression Complete";
    else if (mode === "expand") resultsTitle.textContent = "Expansion Complete";
    else resultsTitle.textContent = "Merge Complete";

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

    resultsCard.classList.remove("hidden");
    resultsCard.scrollIntoView({ behavior: "smooth", block: "nearest" });
  }

  window.addEventListener("pagehide", wipeSessionOnUnload);
  window.addEventListener("beforeunload", wipeSessionOnUnload);
  window.addEventListener("pageshow", (e) => {
    if (e.persisted || !tabSessionId) {
      filesQueue = [];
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
