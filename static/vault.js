(() => {
  const vaultMetaLine = document.getElementById("vaultMetaLine");
  const vaultNoticeBox = document.getElementById("vaultNoticeBox");
  const vaultErrorBox = document.getElementById("vaultErrorBox");
  const vaultFolderList = document.getElementById("vaultFolderList");
  const vaultNewFolderToggle = document.getElementById("vaultNewFolderToggle");
  const vaultNewFolderBox = document.getElementById("vaultNewFolderBox");
  const vaultNewFolderInput = document.getElementById("vaultNewFolderInput");
  const vaultCreateFolderBtn = document.getElementById("vaultCreateFolderBtn");
  const vaultCancelFolderBtn = document.getElementById("vaultCancelFolderBtn");
  const vaultNavBtns = document.querySelectorAll(".vault-nav-btn");
  const vCountAll = document.getElementById("vCountAll");
  const vCountStarred = document.getElementById("vCountStarred");
  const vCountRecent = document.getElementById("vCountRecent");
  const vCountDup = document.getElementById("vCountDup");
  const vCountTrash = document.getElementById("vCountTrash");

  const vaultSearchInput = document.getElementById("vaultSearchInput");
  const vaultAutoSortToggle = document.getElementById("vaultAutoSortToggle");
  const vaultGridBtn = document.getElementById("vaultGridBtn");
  const vaultListBtn = document.getElementById("vaultListBtn");
  const vaultDropZone = document.getElementById("vaultDropZone");
  const vaultUploadBtn = document.getElementById("vaultUploadBtn");
  const vaultFileInput = document.getElementById("vaultFileInput");
  const vaultTrashBanner = document.getElementById("vaultTrashBanner");
  const vaultEmptyTrashBtn = document.getElementById("vaultEmptyTrashBtn");
  const vaultSelectionBar = document.getElementById("vaultSelectionBar");
  const vaultSelCount = document.getElementById("vaultSelCount");
  const vaultSelClearBtn = document.getElementById("vaultSelClearBtn");
  const vaultBulkMoveSelect = document.getElementById("vaultBulkMoveSelect");
  const vaultBulkResortBtn = document.getElementById("vaultBulkResortBtn");
  const vaultBulkDigiLockerBtn = document.getElementById("vaultBulkDigiLockerBtn");
  const vaultBulkZipBtn = document.getElementById("vaultBulkZipBtn");
  const vaultBulkTrashBtn = document.getElementById("vaultBulkTrashBtn");
  const vaultEmptyState = document.getElementById("vaultEmptyState");
  const vaultFilesContainer = document.getElementById("vaultFilesContainer");

  const vaultDeviceBtn = document.getElementById("vaultDeviceBtn");
  const vaultResortAllBtn = document.getElementById("vaultResortAllBtn");
  const vaultDuplicatesBtn = document.getElementById("vaultDuplicatesBtn");
  const vaultActivityBtn = document.getElementById("vaultActivityBtn");
  const vaultDigiLockerBtn = document.getElementById("vaultDigiLockerBtn");
  const vaultZipBtn = document.getElementById("vaultZipBtn");

  // Preview dialog
  const vpDialog = document.getElementById("vaultPreviewDialog");
  const vpTitle = document.getElementById("vpTitle");
  const vpMeta = document.getElementById("vpMeta");
  const vpCloseBtn = document.getElementById("vpCloseBtn");
  const vpNoticeBox = document.getElementById("vpNoticeBox");
  const vpErrorBox = document.getElementById("vpErrorBox");
  const vpCanvas = document.getElementById("vpCanvas");
  const vpSummarizeBtn = document.getElementById("vpSummarizeBtn");
  const vpSummaryText = document.getElementById("vpSummaryText");
  const vpKeyPoints = document.getElementById("vpKeyPoints");
  const vpTags = document.getElementById("vpTags");
  const vpRenameInput = document.getElementById("vpRenameInput");
  const vpRenameBtn = document.getElementById("vpRenameBtn");
  const vpMoveSelect = document.getElementById("vpMoveSelect");
  const vpResortBtn = document.getElementById("vpResortBtn");
  const vpSendToolsBlock = document.getElementById("vpSendToolsBlock");
  const vpProtectPdfBlock = document.getElementById("vpProtectPdfBlock");
  const vpLockTitle = document.getElementById("vpLockTitle");
  const vpLockHint = document.getElementById("vpLockHint");
  const vpPdfPwInput = document.getElementById("vpPdfPwInput");
  const vpProtectPdfBtn = document.getElementById("vpProtectPdfBtn");
  const vpQrModeSelect = document.getElementById("vpQrModeSelect");
  const vpQrPwInput = document.getElementById("vpQrPwInput");
  const vpQrBtn = document.getElementById("vpQrBtn");
  const vpQrPreview = document.getElementById("vpQrPreview");
  const vpShareBtn = document.getElementById("vpShareBtn");
  const vpDownloadBtn = document.getElementById("vpDownloadBtn");
  const vpRestoreDupBtn = document.getElementById("vpRestoreDupBtn");
  const vpTrashBtn = document.getElementById("vpTrashBtn");
  const vpDeleteForeverBtn = document.getElementById("vpDeleteForeverBtn");

  // Save-to-Vault dialog
  const vsDialog = document.getElementById("vaultSaveDialog");

  // DigiLocker Share dialog
  const vdlDialog = document.getElementById("vaultDigiLockerDialog");
  const vdlScopeMeta = document.getElementById("vdlScopeMeta");
  const vdlCloseBtn = document.getElementById("vdlCloseBtn");
  const vdlNoticeBox = document.getElementById("vdlNoticeBox");
  const vdlErrorBox = document.getElementById("vdlErrorBox");
  const vdlSummaryText = document.getElementById("vdlSummaryText");
  const vdlSelectAllBtn = document.getElementById("vdlSelectAllBtn");
  const vdlClearSelBtn = document.getElementById("vdlClearSelBtn");
  const vdlList = document.getElementById("vdlList");
  const vdlSendBtn = document.getElementById("vdlSendBtn");
  const DIGILOCKER_MAX_BYTES = 10 * 1024 * 1024;
  const DIGILOCKER_ALLOWED_EXTS = new Set(["pdf", "jpg", "jpeg", "png"]);
  let vdlScopeFiles = [];
  let vdlCheckedIds = new Set();
  const vsFileName = document.getElementById("vsFileName");
  const vsCloseBtn = document.getElementById("vsCloseBtn");
  const vsNoticeBox = document.getElementById("vsNoticeBox");
  const vsErrorBox = document.getElementById("vsErrorBox");
  const vsAutoSortBtn = document.getElementById("vsAutoSortBtn");
  const vsFolderSelect = document.getElementById("vsFolderSelect");
  const vsNewFolderInput = document.getElementById("vsNewFolderInput");
  const vsSaveManualBtn = document.getElementById("vsSaveManualBtn");

  // Sort Activity dialog
  const vaDialog = document.getElementById("vaultActivityDialog");
  const vaCloseBtn = document.getElementById("vaCloseBtn");
  const vaEmpty = document.getElementById("vaEmpty");
  const vaList = document.getElementById("vaList");

  // Local PC folder sorter dialog
  const vdDialog = document.getElementById("vaultDeviceDialog");
  const vdCloseBtn = document.getElementById("vdCloseBtn");
  const vdNoticeBox = document.getElementById("vdNoticeBox");
  const vdErrorBox = document.getElementById("vdErrorBox");
  const vdPickBtn = document.getElementById("vdPickBtn");
  const vdRunBtn = document.getElementById("vdRunBtn");
  const vdList = document.getElementById("vdList");

  const COLOR_MAP = {
    sage: "#2e6f5e",
    amber: "#b87a1c",
    cyan: "#1c7a8d",
    violet: "#6b4fb8",
    rose: "#b84b68",
    emerald: "#228559",
    sky: "#2d6fb8",
    orange: "#c96228",
  };
  const TEXT_EXT_RE = /\.(txt|md|markdown|csv|tsv|json|ya?ml|toml|log|ini|cfg|xml|html?|css|jsx?|tsx?|mjs|py|rb|go|rs|java|c|h|cpp|hpp|cs|sh|ps1|sql|rtf)$/i;

  let folders = [];
  let files = [];
  let activity = [];
  let storageInfo = null;
  let aiInfo = null;
  let activeView = { kind: "all", folderId: null };
  let searchQuery = "";
  let layout = "grid";
  let selectedIds = new Set();
  let activePreviewFile = null;
  let activePreviewObjectUrl = null;
  let activeQrObjectUrl = null;
  let previewLoadSeq = 0;
  let previewAbortController = null;
  let pendingRetainedSave = null; // { fileId, filename }
  let localDirHandle = null;
  let localEntries = [];

  function openConfirmModal(message, { title = "Confirm action", okText = "Confirm" } = {}) {
    const dlg = document.getElementById("lfcConfirmDialog");
    if (!dlg || typeof dlg.showModal !== "function" || dlg.open) {
      return Promise.resolve(false);
    }
    const titleEl = document.getElementById("lfcConfirmTitle");
    const msgEl = document.getElementById("lfcConfirmMessage");
    const okBtn = document.getElementById("lfcConfirmOkBtn");
    const cancelBtn = document.getElementById("lfcConfirmCancelBtn");
    const closeBtn = document.getElementById("lfcConfirmCloseBtn");
    if (titleEl) titleEl.textContent = title;
    if (msgEl) msgEl.textContent = message;
    if (okBtn) okBtn.textContent = okText;
    return new Promise((resolve) => {
      let done = false;
      const finish = (val) => {
        if (done) return;
        done = true;
        okBtn?.removeEventListener("click", onOk);
        cancelBtn?.removeEventListener("click", onCancel);
        closeBtn?.removeEventListener("click", onCancel);
        dlg.removeEventListener("cancel", onCancel);
        dlg.removeEventListener("close", onClose);
        try { if (dlg.open) dlg.close(); } catch {}
        resolve(val);
      };
      const onOk = () => finish(true);
      const onCancel = () => finish(false);
      const onClose = () => finish(false);
      okBtn?.addEventListener("click", onOk);
      cancelBtn?.addEventListener("click", onCancel);
      closeBtn?.addEventListener("click", onCancel);
      dlg.addEventListener("cancel", onCancel);
      dlg.addEventListener("close", onClose);
      dlg.showModal();
    });
  }

  function openPromptModal(label, defaultValue = "", { title = "Rename", okText = "Save" } = {}) {
    const dlg = document.getElementById("lfcPromptDialog");
    if (!dlg || typeof dlg.showModal !== "function" || dlg.open) {
      return Promise.resolve(null);
    }
    const titleEl = document.getElementById("lfcPromptTitle");
    const lblEl = document.getElementById("lfcPromptLabel");
    const inputEl = document.getElementById("lfcPromptInput");
    const formEl = document.getElementById("lfcPromptForm");
    const okBtn = document.getElementById("lfcPromptOkBtn");
    const cancelBtn = document.getElementById("lfcPromptCancelBtn");
    const closeBtn = document.getElementById("lfcPromptCloseBtn");
    if (titleEl) titleEl.textContent = title;
    if (lblEl) lblEl.textContent = label;
    if (okBtn) okBtn.textContent = okText;
    if (inputEl) inputEl.value = defaultValue || "";
    return new Promise((resolve) => {
      let done = false;
      const finish = (val) => {
        if (done) return;
        done = true;
        formEl?.removeEventListener("submit", onSubmit);
        cancelBtn?.removeEventListener("click", onCancel);
        closeBtn?.removeEventListener("click", onCancel);
        dlg.removeEventListener("cancel", onCancel);
        dlg.removeEventListener("close", onClose);
        try { if (dlg.open) dlg.close(); } catch {}
        resolve(val);
      };
      const onSubmit = (ev) => {
        ev.preventDefault();
        finish(inputEl ? inputEl.value : "");
      };
      const onCancel = () => finish(null);
      const onClose = () => finish(null);
      formEl?.addEventListener("submit", onSubmit);
      cancelBtn?.addEventListener("click", onCancel);
      closeBtn?.addEventListener("click", onCancel);
      dlg.addEventListener("cancel", onCancel);
      dlg.addEventListener("close", onClose);
      dlg.showModal();
      setTimeout(() => { inputEl?.focus(); inputEl?.select(); }, 0);
    });
  }

  const bridge = () => window.LFCAppBridge;
  const fmtBytes = (n) => (bridge()?.fmtBytes ? bridge().fmtBytes(n) : `${n || 0} B`);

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
  function clearAlerts() {
    hideMsg(vaultNoticeBox);
    hideMsg(vaultErrorBox);
  }
  function setNotice(msg) {
    hideMsg(vaultErrorBox);
    showMsg(vaultNoticeBox, msg);
  }
  function setError(msg) {
    hideMsg(vaultNoticeBox);
    showMsg(vaultErrorBox, msg);
  }

  async function api(url, opts = {}) {
    const headers = { "X-Requested-With": "LocalFileStudio", ...(opts.headers || {}) };
    if (opts.body && !(opts.body instanceof FormData) && !headers["Content-Type"]) {
      headers["Content-Type"] = "application/json";
    }
    const res = await fetch(url, { ...opts, headers, cache: "no-store" });
    const data = await res.json().catch(() => ({}));
    return { res, data };
  }

  async function directVaultPost(path, bodyObj) {
    // Bypass Vercel proxy hop using cached X-Upload-Auth token for sub-2s response!
    let targetUrl = path;
    const headers = { "X-Requested-With": "LocalFileStudio" };
    if (bodyObj !== undefined) headers["Content-Type"] = "application/json";
    if (bridge()?.hasDirectBackend?.() && bridge()?.getUploadToken) {
      const tok = await bridge().getUploadToken();
      if (tok) {
        targetUrl = bridge().directUrl(path);
        headers["X-Upload-Auth"] = tok;
      }
    }
    const res = await fetch(targetUrl, {
      method: "POST",
      headers,
      body: bodyObj !== undefined ? JSON.stringify(bodyObj) : undefined,
      cache: "no-store",
    });
    if (res.status === 401 && targetUrl !== path) {
      bridge()?.clearUploadToken?.();
      return api(path, { method: "POST", body: bodyObj !== undefined ? JSON.stringify(bodyObj) : undefined });
    }
    const data = await res.json().catch(() => ({}));
    return { res, data };
  }

  function applyLocalVaultUpdate(data) {
    if (data.folder && !folders.some((f) => f.id === data.folder.id)) {
      folders.push(data.folder);
      folders.sort((a, b) => a.name.toLowerCase().localeCompare(b.name.toLowerCase()));
    }
    if (data.file) {
      const idx = files.findIndex((x) => x.id === data.file.id);
      if (idx >= 0) files[idx] = data.file;
      else files.unshift(data.file);
    }
    if (data.event) {
      activity.unshift(data.event);
    }
  }

  function syncVaultUI() {
    renderMeta();
    renderSidebar();
    renderFiles();
    renderSelectionBar();
    populateFolderSelect(vaultBulkMoveSelect, true, "Move to...");
    populateFolderSelect(vsFolderSelect, true, "Select folder...");
  }

  function folderNameById(fid) {
    if (!fid) return "Unfiled";
    const found = folders.find((f) => f.id === fid);
    return found ? found.name : "Unfiled";
  }

  function extOf(name) {
    const idx = String(name || "").lastIndexOf(".");
    return idx >= 0 ? name.slice(idx + 1).toLowerCase() : "";
  }

  function populateFolderSelect(sel, includeUnfiled = true, placeholder = null) {
    if (!sel) return;
    sel.replaceChildren();
    if (placeholder) {
      const opt = document.createElement("option");
      opt.value = "";
      opt.textContent = placeholder;
      sel.appendChild(opt);
    }
    if (includeUnfiled) {
      const opt = document.createElement("option");
      opt.value = "__UNFILED__";
      opt.textContent = "Unfiled (no folder)";
      sel.appendChild(opt);
    }
    folders.forEach((f) => {
      const opt = document.createElement("option");
      opt.value = f.id;
      opt.textContent = f.name;
      sel.appendChild(opt);
    });
  }

  async function refresh() {
    if (!bridge()?.getUser?.()) return;
    try {
      const { res, data } = await api("/api/vault/overview", { method: "GET" });
      if (!res.ok) {
        if (res.status !== 401) setError(data.error || "Could not load Vault.");
        return;
      }
      folders = data.folders || [];
      files = data.files || [];
      activity = data.activity || [];
      storageInfo = data.storage || null;
      aiInfo = data.ai || null;
      // Drop selections that no longer exist
      const alive = new Set(files.map((f) => f.id));
      selectedIds.forEach((id) => {
        if (!alive.has(id)) selectedIds.delete(id);
      });
      renderMeta();
      renderSidebar();
      renderFiles();
      renderSelectionBar();
      populateFolderSelect(vaultBulkMoveSelect, true, "Move to...");
      populateFolderSelect(vsFolderSelect, true, "Select folder...");
      // Pre-warm direct upload token in background so the first click has zero token fetch lag
      if (bridge()?.hasDirectBackend?.() && bridge()?.getUploadToken) {
        bridge().getUploadToken().catch(() => {});
      }
    } catch {
      setError("Network error while loading Vault.");
    }
  }

  function renderMeta() {
    if (!vaultMetaLine) return;
    const totalBytes = files.reduce((acc, f) => acc + (f.size || 0), 0);
    const parts = [];
    if (storageInfo?.label) parts.push(storageInfo.label);
    if (aiInfo?.label) parts.push(aiInfo.label);
    parts.push(`${fmtBytes(totalBytes)} stored · Never expires`);
    vaultMetaLine.textContent = parts.join(" · ");
  }

  function renderSidebar() {
    const activeFiles = files.filter((f) => !f.trashed);
    const trashedFiles = files.filter((f) => f.trashed);
    const starredFiles = activeFiles.filter((f) => f.starred);
    const dupFiles = activeFiles.filter((f) => Boolean(f.duplicate_of));
    const weekAgo = Date.now() / 1000 - 7 * 86400;
    const recentFiles = activeFiles.filter((f) => (f.created_at || 0) >= weekAgo);

    if (vCountAll) vCountAll.textContent = String(activeFiles.length);
    if (vCountStarred) vCountStarred.textContent = String(starredFiles.length);
    if (vCountRecent) vCountRecent.textContent = String(recentFiles.length);
    if (vCountDup) vCountDup.textContent = String(dupFiles.length);
    if (vCountTrash) vCountTrash.textContent = String(trashedFiles.length);

    vaultNavBtns.forEach((btn) => {
      btn.classList.toggle("active", activeView.kind === btn.dataset.vview);
    });

    if (!vaultFolderList) return;
    vaultFolderList.replaceChildren();
    folders.forEach((folder) => {
      const count = activeFiles.filter((f) => f.folder_id === folder.id).length;
      const li = document.createElement("li");
      li.className = "vault-folder-row";

      const navBtn = document.createElement("button");
      navBtn.type = "button";
      navBtn.className = `vault-nav-btn vault-folder-btn${activeView.kind === "folder" && activeView.folderId === folder.id ? " active" : ""}`;

      const left = document.createElement("span");
      left.className = "vault-folder-label";
      const dot = document.createElement("span");
      dot.className = "vault-color-dot";
      dot.style.background = COLOR_MAP[folder.color] || COLOR_MAP.sage;
      const nm = document.createElement("span");
      nm.className = "vault-folder-name";
      nm.textContent = folder.name;
      left.appendChild(dot);
      left.appendChild(nm);
      if (folder.created_by_ai) {
        const aiBadge = document.createElement("span");
        aiBadge.className = "vault-ai-badge";
        aiBadge.textContent = "AI";
        left.appendChild(aiBadge);
      }

      const cnt = document.createElement("span");
      cnt.className = "vault-count";
      cnt.textContent = String(count);

      navBtn.appendChild(left);
      navBtn.appendChild(cnt);
      navBtn.addEventListener("click", () => {
        activeView = { kind: "folder", folderId: folder.id };
        renderSidebar();
        renderFiles();
      });

      const actions = document.createElement("div");
      actions.className = "vault-folder-actions";

      const renBtn = document.createElement("button");
      renBtn.type = "button";
      renBtn.className = "vault-mini-btn";
      renBtn.title = "Rename folder";
      renBtn.textContent = "✎";
      renBtn.addEventListener("click", async (e) => {
        e.stopPropagation();
        try {
          const next = await openPromptModal("Folder name:", folder.name, { title: "Rename folder", okText: "Rename" });
          if (!next || !next.trim() || next.trim() === folder.name) return;
          const { res, data } = await api(`/api/vault/folders/${encodeURIComponent(folder.id)}`, {
            method: "PATCH",
            body: JSON.stringify({ name: next.trim() }),
          });
          if (!res.ok) setError(data.error || "Rename failed.");
          else {
            setNotice(`Renamed folder to "${data.folder.name}".`);
            await refresh();
          }
        } catch (err) {
          setError(err?.message || "Rename failed.");
        }
      });

      const delBtn = document.createElement("button");
      delBtn.type = "button";
      delBtn.className = "vault-mini-btn danger";
      delBtn.title = "Delete folder (files stay unfiled)";
      delBtn.textContent = "×";
      delBtn.addEventListener("click", async (e) => {
        e.stopPropagation();
        try {
          const confirmed = await openConfirmModal(
            `Delete folder "${folder.name}"? Its files will remain safely in All files.`,
            { title: "Delete folder", okText: "Delete folder" }
          );
          if (!confirmed) return;
          const { res, data } = await api(`/api/vault/folders/${encodeURIComponent(folder.id)}`, { method: "DELETE" });
          if (!res.ok) setError(data.error || "Could not delete folder.");
          else {
            if (activeView.kind === "folder" && activeView.folderId === folder.id) {
              activeView = { kind: "all", folderId: null };
            }
            setNotice(`Deleted folder "${folder.name}". Files kept in All files.`);
            await refresh();
          }
        } catch (err) {
          setError(err?.message || "Could not delete folder.");
        }
      });

      actions.appendChild(renBtn);
      actions.appendChild(delBtn);
      li.appendChild(navBtn);
      li.appendChild(actions);
      vaultFolderList.appendChild(li);
    });
  }

  function filteredFiles() {
    let rows = files.slice();
    if (activeView.kind === "trash") {
      rows = rows.filter((f) => f.trashed);
    } else {
      rows = rows.filter((f) => !f.trashed);
      if (activeView.kind === "starred") rows = rows.filter((f) => f.starred);
      else if (activeView.kind === "duplicates") rows = rows.filter((f) => Boolean(f.duplicate_of));
      else if (activeView.kind === "recent") {
        const weekAgo = Date.now() / 1000 - 7 * 86400;
        rows = rows.filter((f) => (f.created_at || 0) >= weekAgo);
      } else if (activeView.kind === "folder") {
        rows = rows.filter((f) => f.folder_id === activeView.folderId);
      }
    }
    const q = searchQuery.trim().toLowerCase();
    if (q) {
      rows = rows.filter((f) => {
        const hay = `${f.name} ${f.summary || ""} ${(f.tags || []).join(" ")} ${folderNameById(f.folder_id)}`.toLowerCase();
        return hay.includes(q);
      });
    }
    return rows;
  }

  function renderFiles() {
    if (!vaultFilesContainer) return;
    const rows = filteredFiles();
    vaultTrashBanner.classList.toggle("hidden", activeView.kind !== "trash");
    vaultFilesContainer.className = layout === "grid" ? "vault-files-grid" : "vault-files-list";
    vaultFilesContainer.replaceChildren();
    vaultEmptyState.classList.toggle("hidden", rows.length > 0);

    rows.forEach((f) => {
      const card = document.createElement("article");
      card.className = `vault-file-card${selectedIds.has(f.id) ? " selected" : ""}`;

      const top = document.createElement("div");
      top.className = "vault-file-top";

      const check = document.createElement("input");
      check.type = "checkbox";
      check.className = "vault-check";
      check.checked = selectedIds.has(f.id);
      check.ariaLabel = `Select ${f.name}`;
      check.addEventListener("change", () => {
        if (check.checked) selectedIds.add(f.id);
        else selectedIds.delete(f.id);
        card.classList.toggle("selected", check.checked);
        renderSelectionBar();
      });

      const ext = extOf(f.name) || "file";
      const badge = document.createElement("span");
      badge.className = `ext-badge ${ext}`;
      badge.textContent = ext.slice(0, 4);

      const starBtn = document.createElement("button");
      starBtn.type = "button";
      starBtn.className = `vault-star-btn${f.starred ? " active" : ""}`;
      starBtn.title = f.starred ? "Unstar" : "Star";
      starBtn.textContent = f.starred ? "★" : "☆";
      starBtn.addEventListener("click", async () => {
        starBtn.disabled = true;
        try {
          const { res, data } = await api(`/api/vault/files/${encodeURIComponent(f.id)}`, {
            method: "PATCH",
            body: JSON.stringify({ starred: !f.starred }),
          });
          if (res.ok) refresh();
          else setError(data?.error || "Could not update star.");
        } catch {
          setError("Network error while updating star.");
        } finally {
          starBtn.disabled = false;
        }
      });

      top.appendChild(check);
      top.appendChild(badge);
      top.appendChild(starBtn);

      const titleBtn = document.createElement("button");
      titleBtn.type = "button";
      titleBtn.className = "vault-file-title";
      titleBtn.textContent = f.name;
      titleBtn.addEventListener("click", () => openPreview(f));

      const meta = document.createElement("div");
      meta.className = "vault-file-meta";
      meta.textContent = `${folderNameById(f.folder_id)} · ${fmtBytes(f.size)}`;

      const body = document.createElement("div");
      body.className = "vault-file-body";
      body.appendChild(titleBtn);
      body.appendChild(meta);

      if (f.summary) {
        const sum = document.createElement("p");
        sum.className = "vault-file-summary";
        sum.textContent = f.summary;
        body.appendChild(sum);
      }

      if ((f.tags || []).length > 0 && layout === "grid") {
        const tagsWrap = document.createElement("div");
        tagsWrap.className = "vp-tags";
        f.tags.slice(0, 3).forEach((t) => {
          const pill = document.createElement("span");
          pill.className = "vault-tag";
          pill.textContent = `#${t}`;
          tagsWrap.appendChild(pill);
        });
        body.appendChild(tagsWrap);
      }

      const foot = document.createElement("div");
      foot.className = "vault-file-foot";

      const prevBtn = document.createElement("button");
      prevBtn.type = "button";
      prevBtn.className = "ghost-dark-btn";
      prevBtn.textContent = "Open";
      prevBtn.addEventListener("click", () => openPreview(f));
      foot.appendChild(prevBtn);

      if (f.trashed) {
        const resBtn = document.createElement("button");
        resBtn.type = "button";
        resBtn.className = "ghost-dark-btn";
        resBtn.textContent = "Restore";
        resBtn.addEventListener("click", async () => {
          resBtn.disabled = true;
          try {
            const { res, data } = await api(`/api/vault/files/${encodeURIComponent(f.id)}`, {
              method: "PATCH",
              body: JSON.stringify({ trashed: false }),
            });
            if (res.ok) {
              setNotice(`Restored "${f.name}".`);
              refresh();
            } else {
              setError(data?.error || "Could not restore file.");
            }
          } catch {
            setError("Network error while restoring file.");
          } finally {
            resBtn.disabled = false;
          }
        });
        const delBtn = document.createElement("button");
        delBtn.type = "button";
        delBtn.className = "del-small-btn";
        delBtn.textContent = "Delete";
        delBtn.addEventListener("click", async () => {
          try {
            const confirmed = await openConfirmModal(
              `Permanently delete "${f.name}"? This cannot be undone.`,
              { title: "Delete file", okText: "Delete forever" }
            );
            if (!confirmed) return;
            const { res, data } = await api(`/api/vault/files/${encodeURIComponent(f.id)}`, { method: "DELETE" });
            if (res.ok) {
              setNotice(`Permanently deleted "${f.name}".`);
              await refresh();
            } else {
              setError(data?.error || "Could not delete file.");
            }
          } catch (err) {
            setError(err?.message || "Could not delete file.");
          }
        });
        foot.appendChild(resBtn);
        foot.appendChild(delBtn);
      } else {
        const resortBtn = document.createElement("button");
        resortBtn.type = "button";
        resortBtn.className = "ghost-dark-btn";
        resortBtn.textContent = "Re-sort";
        resortBtn.title = "Re-run smart sorter on this file";
        resortBtn.addEventListener("click", async () => {
          resortBtn.disabled = true;
          resortBtn.textContent = "Sorting…";
          const t0 = performance.now();
          try {
            const { res, data } = await directVaultPost(`/api/vault/files/${encodeURIComponent(f.id)}/resort`);
            if (!res.ok) setError(data.error || "Re-sort failed.");
            else {
              applyLocalVaultUpdate(data);
              syncVaultUI();
              const sec = ((performance.now() - t0) / 1000).toFixed(1);
              setNotice(`Re-sorted "${f.name}" → "${data.folder_name}" in ${sec}s. ${data.reason || ""}`);
            }
          } catch {
            setError("Network error while re-sorting file.");
          } finally {
            resortBtn.disabled = false;
            resortBtn.textContent = "Re-sort";
          }
        });
        const trBtn = document.createElement("button");
        trBtn.type = "button";
        trBtn.className = "text-btn";
        trBtn.textContent = "Trash";
        trBtn.addEventListener("click", async () => {
          trBtn.disabled = true;
          try {
            const { res, data } = await api(`/api/vault/files/${encodeURIComponent(f.id)}`, {
              method: "PATCH",
              body: JSON.stringify({ trashed: true }),
            });
            if (res.ok) {
              selectedIds.delete(f.id);
              setNotice(`Moved "${f.name}" to Trash.`);
              refresh();
            } else {
              setError(data?.error || "Could not move file to Trash.");
            }
          } catch {
            setError("Network error while moving file to Trash.");
          } finally {
            trBtn.disabled = false;
          }
        });
        foot.appendChild(resortBtn);
        foot.appendChild(trBtn);
      }

      card.appendChild(top);
      card.appendChild(body);
      card.appendChild(foot);
      vaultFilesContainer.appendChild(card);
    });
  }

  function renderSelectionBar() {
    if (!vaultSelectionBar) return;
    const count = selectedIds.size;
    vaultSelectionBar.classList.toggle("hidden", count === 0);
    if (vaultSelCount) vaultSelCount.textContent = `${count} selected`;
  }

  function postFormWithProgress(url, fd, headers, onProgress) {
    return new Promise((resolve, reject) => {
      const xhr = new XMLHttpRequest();
      xhr.open("POST", url, true);
      xhr.timeout = 120000;
      Object.entries(headers || {}).forEach(([k, v]) => {
        if (v) xhr.setRequestHeader(k, v);
      });
      xhr.upload.addEventListener("progress", (ev) => {
        if (ev.lengthComputable && typeof onProgress === "function") {
          onProgress(Math.min(100, Math.round((ev.loaded / ev.total) * 100)));
        }
      });
      xhr.upload.addEventListener("load", () => {
        if (typeof onProgress === "function") onProgress(100);
      });
      xhr.addEventListener("load", () => {
        let data = {};
        try {
          data = JSON.parse(xhr.responseText || "{}");
        } catch {}
        resolve({ ok: xhr.status >= 200 && xhr.status < 300, status: xhr.status, data });
      });
      xhr.addEventListener("error", () => reject(new Error("Network error during upload.")));
      xhr.addEventListener("timeout", () => reject(new Error("Upload timed out.")));
      xhr.send(fd);
    });
  }

  async function uploadFilesToVault(fileListObj) {
    const arr = Array.from(fileListObj || []);
    if (!arr.length) return;
    clearAlerts();
    const t0 = performance.now();
    const autoSort = vaultAutoSortToggle ? vaultAutoSortToggle.checked : true;
    const fd = new FormData();
    arr.forEach((f) => fd.append("files", f));
    fd.append("auto_sort", autoSort ? "true" : "false");
    if (!autoSort && activeView.kind === "folder" && activeView.folderId) {
      fd.append("folder_id", activeView.folderId);
    }

    const label = `${arr.length} file${arr.length === 1 ? "" : "s"}`;
    setNotice(`Preparing ${label}…`);

    // Bypass Vercel proxy hop for direct Browser -> Render upload when configured
    const reqUid = bridge()?.getUser?.()?.id || null;
    let targetUrl = "/api/vault/files";
    const headers = { "X-Requested-With": "LocalFileStudio" };
    if (bridge()?.hasDirectBackend?.() && bridge()?.getUploadToken) {
      const tok = await bridge().getUploadToken();
      if (tok) {
        targetUrl = bridge().directUrl("/api/vault/files");
        headers["X-Upload-Auth"] = tok;
      }
    }

    let resp;
    try {
      resp = await postFormWithProgress(targetUrl, fd, headers, (pct) => {
        if (pct < 100) {
          setNotice(`Uploading ${label}… ${pct}%`);
        } else {
          setNotice(`${autoSort ? "Sorting & saving" : "Saving"} ${label}…`);
        }
      });
      if (resp.status === 401 && targetUrl !== "/api/vault/files") {
        bridge()?.clearUploadToken?.();
        resp = await postFormWithProgress("/api/vault/files", fd, { "X-Requested-With": "LocalFileStudio" }, (pct) => {
          if (pct < 100) setNotice(`Uploading ${label}… ${pct}%`);
          else setNotice(`${autoSort ? "Sorting & saving" : "Saving"} ${label}…`);
        });
      }
    } catch (err) {
      setError(err?.message || "Upload failed.");
      return;
    }

    if ((bridge()?.getUser?.()?.id || null) !== reqUid) return;

    if (!resp.ok) {
      setError(resp.data?.error || `Upload failed (${resp.status}).`);
      return;
    }

    // Apply results straight into local state (zero extra /api/vault/overview round-trip!)
    const results = resp.data.results || [];
    const errors = resp.data.errors || [];
    results.forEach((r) => {
      if (r.folder && !folders.some((f) => f.id === r.folder.id)) {
        folders.push(r.folder);
      }
      if (r.file) {
        files.unshift(r.file);
      }
      if (r.event) {
        activity.unshift(r.event);
      }
    });
    folders.sort((a, b) => a.name.toLowerCase().localeCompare(b.name.toLowerCase()));
    renderMeta();
    renderSidebar();
    renderFiles();
    renderSelectionBar();
    populateFolderSelect(vaultBulkMoveSelect, true, "Move to...");
    populateFolderSelect(vsFolderSelect, true, "Select folder...");

    const elapsedSec = ((performance.now() - t0) / 1000).toFixed(1);
    const createdFolders = results.filter((r) => r.created_folder).length;
    const dupCount = results.filter((r) => r.is_duplicate).length;
    let msg = `Saved ${results.length} file${results.length === 1 ? "" : "s"} in ${elapsedSec}s`;
    if (results.length === 1 && results[0].folder_name) {
      msg += ` → "${results[0].folder_name}"`;
    } else if (createdFolders > 0) {
      msg += ` (created ${createdFolders} new folder${createdFolders === 1 ? "" : "s"})`;
    }
    if (dupCount > 0) msg += ` (${dupCount} moved to Duplicates)`;
    if (errors.length > 0) msg += ` · ${errors.length} skipped: ${errors.map((e) => `${e.file}: ${e.error}`).join("; ")}`;
    setNotice(msg);
  }

  async function downloadBlobFromApi(url, bodyObj, fallbackName) {
    const opts = bodyObj
      ? { method: "POST", headers: { "Content-Type": "application/json", "X-Requested-With": "LocalFileStudio" }, body: JSON.stringify(bodyObj) }
      : { method: "GET", headers: { "X-Requested-With": "LocalFileStudio" } };
    const res = await fetch(url, { ...opts, cache: "no-store" });
    if (!res.ok) {
      const err = await res.json().catch(() => ({}));
      throw new Error(err.error || `Download failed (${res.status})`);
    }
    const blob = await res.blob();
    if (bridge()?.isAndroidApp?.() && bridge()?.sendBlobToAndroid) {
      await bridge().sendBlobToAndroid("save", blob, fallbackName, "");
      return;
    }
    const a = document.createElement("a");
    const objUrl = URL.createObjectURL(blob);
    a.href = objUrl;
    a.download = fallbackName;
    a.click();
    setTimeout(() => URL.revokeObjectURL(objUrl), 5000);
  }

  function revokePreviewUrls() {
    previewLoadSeq += 1;
    if (previewAbortController) {
      try { previewAbortController.abort(); } catch {}
      previewAbortController = null;
    }
    if (activePreviewObjectUrl) {
      URL.revokeObjectURL(activePreviewObjectUrl);
      activePreviewObjectUrl = null;
    }
    if (activeQrObjectUrl) {
      URL.revokeObjectURL(activeQrObjectUrl);
      activeQrObjectUrl = null;
    }
  }

  async function openPreview(file) {
    activePreviewFile = file;
    revokePreviewUrls();
    const mySeq = previewLoadSeq;
    const abortCtrl = new AbortController();
    previewAbortController = abortCtrl;
    hideMsg(vpNoticeBox);
    hideMsg(vpErrorBox);
    if (vpQrPreview) {
      vpQrPreview.replaceChildren();
      vpQrPreview.classList.add("hidden");
    }
    if (vpPdfPwInput) vpPdfPwInput.value = "";
    if (vpQrPwInput) vpQrPwInput.value = "";

    vpTitle.textContent = file.name;
    vpMeta.textContent = `${folderNameById(file.folder_id)} · ${fmtBytes(file.size)} · ${file.source || "upload"}`;
    vpRenameInput.value = file.name;
    populateFolderSelect(vpMoveSelect, true);
    vpMoveSelect.value = file.folder_id || "__UNFILED__";

    const isPdf = (file.mime_type || "").toLowerCase() === "application/pdf" || /\.pdf$/i.test(file.name);
    const isLocked = Boolean(file.is_locked || /\.locked$/i.test(file.name));
    if (vpSendToolsBlock) vpSendToolsBlock.classList.toggle("hidden", Boolean(file.trashed) || isLocked);
    vpProtectPdfBlock.classList.toggle("hidden", Boolean(file.trashed));
    if (vpLockTitle && vpLockHint && vpPdfPwInput && vpProtectPdfBtn) {
      if (isLocked) {
        vpLockTitle.textContent = "Unlock file";
        vpLockHint.textContent = "Enter the password to save an unlocked copy in this folder.";
        vpPdfPwInput.placeholder = "Password to unlock";
        vpProtectPdfBtn.textContent = "Unlock & Save";
      } else if (isPdf) {
        vpLockTitle.textContent = "Set password (AES-256 PDF)";
        vpLockHint.textContent = "Saves a locked PDF copy that opens in any PDF reader.";
        vpPdfPwInput.placeholder = "Password (8+ chars)";
        vpProtectPdfBtn.textContent = "Lock & Save";
      } else {
        vpLockTitle.textContent = "Set password (AES-256-GCM)";
        vpLockHint.textContent = "Saves a .locked copy. Unlock anytime via Unlock file.";
        vpPdfPwInput.placeholder = "Password (8+ chars)";
        vpProtectPdfBtn.textContent = "Lock & Save";
      }
    }
    vpRestoreDupBtn.classList.toggle("hidden", !file.duplicate_of);
    vpTrashBtn.textContent = file.trashed ? "Restore from Trash" : "Move to Trash";
    vpDeleteForeverBtn.classList.toggle("hidden", !file.trashed);

    renderPreviewSummary(file);

    vpCanvas.replaceChildren();
    if (/\.locked$/i.test(file.name)) {
      const ph = document.createElement("div");
      ph.className = "vp-placeholder";
      ph.textContent = "This file is password-locked (AES-256-GCM). Enter its password in the Unlock panel to save an unlocked copy.";
      vpCanvas.appendChild(ph);
      vpDialog.showModal();
      return;
    }
    const loadingEl = document.createElement("div");
    loadingEl.className = "vp-placeholder";
    loadingEl.textContent = "Decrypting preview…";
    vpCanvas.appendChild(loadingEl);
    vpDialog.showModal();

    try {
      const res = await fetch(`/api/vault/files/${encodeURIComponent(file.id)}?inline=1`, {
        method: "GET",
        headers: { "X-Requested-With": "LocalFileStudio" },
        cache: "no-store",
        signal: abortCtrl.signal,
      });
      if (!res.ok) throw new Error("Could not load preview.");
      const blob = await res.blob();
      if (mySeq !== previewLoadSeq || abortCtrl.signal.aborted) return;
      const mime = (file.mime_type || blob.type || "").toLowerCase();
      vpCanvas.replaceChildren();

      if (mime.startsWith("image/")) {
        activePreviewObjectUrl = URL.createObjectURL(blob);
        const img = document.createElement("img");
        img.src = activePreviewObjectUrl;
        img.alt = file.name;
        img.className = "vp-media-img";
        vpCanvas.appendChild(img);
      } else if (isPdf) {
        const pdfBlob = new Blob([blob], { type: "application/pdf" });
        if (bridge()?.isAndroidApp?.() && bridge()?.sendBlobToAndroid) {
          const ph = document.createElement("div");
          ph.className = "vp-placeholder";
          const note = document.createElement("p");
          note.textContent = "PDF preview opens in your phone's PDF viewer for crisp zoom and scrolling.";
          const actions = document.createElement("div");
          actions.style.cssText = "display:flex;gap:10px;justify-content:center;flex-wrap:wrap;margin-top:12px;";
          const openBtn = document.createElement("button");
          openBtn.type = "button";
          openBtn.className = "primary-btn compact-btn";
          openBtn.textContent = "Open PDF";
          openBtn.addEventListener("click", async () => {
            try {
              await bridge().sendBlobToAndroid("open_pdf", pdfBlob, file.name, "");
            } catch (e) {
              showMsg(vpErrorBox, e?.message || "Could not open PDF.");
            }
          });
          const saveBtn = document.createElement("button");
          saveBtn.type = "button";
          saveBtn.className = "ghost-dark-btn";
          saveBtn.textContent = "Save to Downloads";
          saveBtn.addEventListener("click", async () => {
            try {
              await bridge().sendBlobToAndroid("save", pdfBlob, file.name, "");
            } catch (e) {
              showMsg(vpErrorBox, e?.message || "Could not save PDF.");
            }
          });
          actions.appendChild(openBtn);
          actions.appendChild(saveBtn);
          ph.appendChild(note);
          ph.appendChild(actions);
          vpCanvas.appendChild(ph);
        } else {
          activePreviewObjectUrl = URL.createObjectURL(pdfBlob);
          const frame = document.createElement("iframe");
          frame.src = activePreviewObjectUrl;
          frame.title = file.name;
          frame.className = "vp-media-pdf";
          vpCanvas.appendChild(frame);
        }
      } else if (mime.startsWith("audio/")) {
        activePreviewObjectUrl = URL.createObjectURL(blob);
        const audio = document.createElement("audio");
        audio.src = activePreviewObjectUrl;
        audio.controls = true;
        vpCanvas.appendChild(audio);
      } else if (mime.startsWith("video/")) {
        activePreviewObjectUrl = URL.createObjectURL(blob);
        const video = document.createElement("video");
        video.src = activePreviewObjectUrl;
        video.controls = true;
        video.className = "vp-media-img";
        vpCanvas.appendChild(video);
      } else if (mime.startsWith("text/") || TEXT_EXT_RE.test(file.name)) {
        const txt = await blob.text();
        if (mySeq !== previewLoadSeq || abortCtrl.signal.aborted) return;
        const pre = document.createElement("pre");
        pre.className = "vp-media-text";
        pre.textContent = txt.slice(0, 40000);
        vpCanvas.appendChild(pre);
      } else {
        const ph = document.createElement("div");
        ph.className = "vp-placeholder";
        ph.textContent = "Preview not available for this file type. Use Download or Open in tool.";
        vpCanvas.appendChild(ph);
      }
    } catch (err) {
      if (mySeq !== previewLoadSeq || err?.name === "AbortError") return;
      vpCanvas.replaceChildren();
      const ph = document.createElement("div");
      ph.className = "vp-placeholder";
      ph.textContent = err?.message || "Preview failed.";
      vpCanvas.appendChild(ph);
    } finally {
      if (previewAbortController === abortCtrl) previewAbortController = null;
    }
  }

  function renderPreviewSummary(file) {
    vpSummaryText.textContent = file.summary || "No summary yet. Click Summarize to inspect this file.";
    vpKeyPoints.replaceChildren();
    (file.key_points || []).forEach((kp) => {
      const li = document.createElement("li");
      li.textContent = kp;
      vpKeyPoints.appendChild(li);
    });
    vpTags.replaceChildren();
    (file.tags || []).forEach((t) => {
      const pill = document.createElement("span");
      pill.className = "vault-tag";
      pill.textContent = `#${t}`;
      vpTags.appendChild(pill);
    });
  }

  function openSaveDialog(retainedFileId, filename) {
    pendingRetainedSave = { fileId: retainedFileId, filename };
    vsFileName.textContent = filename;
    vsNewFolderInput.value = "";
    hideMsg(vsNoticeBox);
    hideMsg(vsErrorBox);
    vsDialog.showModal();
    refresh().then(() => {
      if (vsDialog.open && pendingRetainedSave?.fileId === retainedFileId) {
        populateFolderSelect(vsFolderSelect, true, "Pick a folder...");
      }
    }).catch(() => {});
  }

  async function saveRetainedToVault(opts) {
    if (!pendingRetainedSave) return;
    hideMsg(vsErrorBox);
    hideMsg(vsNoticeBox);
    vsAutoSortBtn.disabled = true;
    vsSaveManualBtn.disabled = true;
    try {
      const { res, data } = await api("/api/vault/files/from-retained", {
        method: "POST",
        body: JSON.stringify({
          retained_file_id: pendingRetainedSave.fileId,
          ...opts,
        }),
      });
      if (!res.ok) {
        showMsg(vsErrorBox, data.error || "Could not save file to Vault.");
        return;
      }
      showMsg(vsNoticeBox, `Saved to "${data.folder_name}"${data.created_folder ? " (new folder created)" : ""}. ${data.reason || ""}`);
      await refresh();
    } catch {
      showMsg(vsErrorBox, "Network error while saving to Vault.");
    } finally {
      vsAutoSortBtn.disabled = false;
      vsSaveManualBtn.disabled = false;
    }
  }

  function renderActivityDialog() {
    vaList.replaceChildren();
    vaEmpty.classList.toggle("hidden", activity.length > 0);
    activity.forEach((ev) => {
      const li = document.createElement("li");
      li.className = "vault-activity-item";
      const left = document.createElement("div");
      const title = document.createElement("strong");
      title.textContent = `${ev.file_name} → ${ev.folder_name}`;
      const sub = document.createElement("div");
      sub.className = "subtitle-dark";
      const pct = typeof ev.confidence === "number" ? ` · ${Math.round(ev.confidence * 100)}% match` : "";
      const nf = ev.created_folder ? " · New folder" : "";
      sub.textContent = `${ev.reason || "Sorted"}${pct}${nf}`;
      left.appendChild(title);
      left.appendChild(sub);

      const right = document.createElement("div");
      if (ev.undone) {
        const span = document.createElement("span");
        span.className = "ttl-badge expired";
        span.textContent = "Undone";
        right.appendChild(span);
      } else {
        const undoBtn = document.createElement("button");
        undoBtn.type = "button";
        undoBtn.className = "ghost-dark-btn";
        undoBtn.textContent = "Undo";
        undoBtn.addEventListener("click", async () => {
          try {
            const { res, data } = await api(`/api/vault/sort-events/${encodeURIComponent(ev.id)}/undo`, { method: "POST" });
            if (res.ok) {
              await refresh();
              renderActivityDialog();
            } else {
              setError(data.error || "Undo failed.");
            }
          } catch (err) {
            setError(err?.message || "Undo failed.");
          }
        });
        right.appendChild(undoBtn);
      }
      li.appendChild(left);
      li.appendChild(right);
      vaList.appendChild(li);
    });
  }

  function renderDeviceEntries() {
    vdList.replaceChildren();
    localEntries.forEach((en) => {
      const li = document.createElement("li");
      li.className = "vault-activity-item";
      const left = document.createElement("div");
      const st = document.createElement("strong");
      st.textContent = en.name;
      const sub = document.createElement("div");
      sub.className = "subtitle-dark";
      sub.textContent = en.folder ? `→ ${en.folder} (${en.reason || "sorted"})` : fmtBytes(en.size);
      left.appendChild(st);
      left.appendChild(sub);
      const badge = document.createElement("span");
      badge.className = en.status === "done" ? "saved-badge" : en.status === "error" ? "ttl-badge expired" : "ttl-badge";
      badge.textContent = en.status;
      li.appendChild(left);
      li.appendChild(badge);
      vdList.appendChild(li);
    });
  }

  // ---- Event Listeners ----
  vaultNavBtns.forEach((btn) => {
    btn.addEventListener("click", () => {
      activeView = { kind: btn.dataset.vview, folderId: null };
      renderSidebar();
      renderFiles();
    });
  });

  if (vaultNewFolderToggle) {
    vaultNewFolderToggle.addEventListener("click", () => {
      vaultNewFolderBox.classList.toggle("hidden");
      if (!vaultNewFolderBox.classList.contains("hidden")) vaultNewFolderInput.focus();
    });
  }
  if (vaultCancelFolderBtn) {
    vaultCancelFolderBtn.addEventListener("click", () => vaultNewFolderBox.classList.add("hidden"));
  }
  if (vaultCreateFolderBtn) {
    vaultCreateFolderBtn.addEventListener("click", async () => {
      const name = vaultNewFolderInput.value.trim();
      if (!name) return;
      vaultCreateFolderBtn.disabled = true;
      try {
        const { res, data } = await api("/api/vault/folders", { method: "POST", body: JSON.stringify({ name }) });
        if (!res.ok) setError(data.error || "Could not create folder.");
        else {
          vaultNewFolderInput.value = "";
          vaultNewFolderBox.classList.add("hidden");
          setNotice(`Folder "${data.folder.name}" ready.`);
          refresh();
        }
      } catch {
        setError("Network error while creating folder.");
      } finally {
        vaultCreateFolderBtn.disabled = false;
      }
    });
  }

  if (vaultSearchInput) {
    vaultSearchInput.addEventListener("input", () => {
      searchQuery = vaultSearchInput.value;
      renderFiles();
    });
  }
  if (vaultGridBtn) {
    vaultGridBtn.addEventListener("click", () => {
      layout = "grid";
      vaultGridBtn.classList.add("active");
      vaultListBtn.classList.remove("active");
      renderFiles();
    });
  }
  if (vaultListBtn) {
    vaultListBtn.addEventListener("click", () => {
      layout = "list";
      vaultListBtn.classList.add("active");
      vaultGridBtn.classList.remove("active");
      renderFiles();
    });
  }

  if (vaultUploadBtn) vaultUploadBtn.addEventListener("click", () => vaultFileInput.click());
  if (vaultDropZone) {
    vaultDropZone.addEventListener("click", () => vaultFileInput.click());
    vaultDropZone.addEventListener("dragover", (e) => {
      e.preventDefault();
      vaultDropZone.classList.add("dragover");
    });
    vaultDropZone.addEventListener("dragleave", () => vaultDropZone.classList.remove("dragover"));
    vaultDropZone.addEventListener("drop", (e) => {
      e.preventDefault();
      vaultDropZone.classList.remove("dragover");
      if (e.dataTransfer?.files?.length) uploadFilesToVault(e.dataTransfer.files);
    });
  }
  if (vaultFileInput) {
    vaultFileInput.addEventListener("change", () => {
      if (vaultFileInput.files.length) uploadFilesToVault(vaultFileInput.files);
      vaultFileInput.value = "";
    });
  }

  if (vaultEmptyTrashBtn) {
    vaultEmptyTrashBtn.addEventListener("click", async () => {
      try {
        const confirmed = await openConfirmModal(
          "Permanently delete everything in Trash? This cannot be undone.",
          { title: "Empty Trash", okText: "Empty Trash" }
        );
        if (!confirmed) return;
        const { res, data } = await api("/api/vault/trash/empty", { method: "POST" });
        if (res.ok) {
          setNotice(`Removed ${data.removed || 0} file(s) from Trash.`);
          await refresh();
        } else {
          setError(data?.error || "Could not empty Trash.");
        }
      } catch (err) {
        setError(err?.message || "Could not empty Trash.");
      }
    });
  }

  async function resortFileIds(ids, btnEl, labelPrefix) {
    if (!ids.length) return;
    if (btnEl) btnEl.disabled = true;
    clearAlerts();
    const reqUid = bridge()?.getUser?.()?.id || null;
    const t0 = performance.now();
    setNotice(`${labelPrefix} ${ids.length} file${ids.length === 1 ? "" : "s"}…`);
    let ok = 0;
    let lastFolder = "";
    let failed = 0;
    let cursor = 0;
    const workers = Array.from({ length: Math.min(4, ids.length) }, async () => {
      while (cursor < ids.length) {
        const id = ids[cursor++];
        try {
          const { res, data } = await directVaultPost(`/api/vault/files/${encodeURIComponent(id)}/resort`);
          if ((bridge()?.getUser?.()?.id || null) !== reqUid) return;
          if (res.ok) {
            ok++;
            lastFolder = data.folder_name || lastFolder;
            applyLocalVaultUpdate(data);
          } else {
            failed++;
          }
        } catch {
          failed++;
        }
      }
    });
    await Promise.all(workers);
    if (btnEl) btnEl.disabled = false;
    if ((bridge()?.getUser?.()?.id || null) !== reqUid) return;
    syncVaultUI();
    const sec = ((performance.now() - t0) / 1000).toFixed(1);
    let msg = `Re-sorted ${ok} file${ok === 1 ? "" : "s"} in ${sec}s`;
    if (ok === 1 && lastFolder) msg += ` → "${lastFolder}"`;
    if (failed > 0) msg += ` (${failed} failed)`;
    setNotice(msg);
  }

  if (vaultResortAllBtn) {
    vaultResortAllBtn.addEventListener("click", async () => {
      const targetIds = files.filter((f) => !f.trashed).map((f) => f.id);
      if (!targetIds.length) {
        setNotice("No files to re-sort yet.");
        return;
      }
      await resortFileIds(targetIds, vaultResortAllBtn, "Re-sorting");
    });
  }

  if (vaultDuplicatesBtn) {
    vaultDuplicatesBtn.addEventListener("click", async () => {
      setNotice("Scanning Vault files for exact SHA-256 duplicates…");
      const { res, data } = await api("/api/vault/duplicates/scan", { method: "POST" });
      if (!res.ok) setError(data.error || "Duplicate scan failed.");
      else {
        setNotice(
          data.moved > 0
            ? `Moved ${data.moved} duplicate(s) to "${data.folder_name}".`
            : `Checked ${data.checked} file(s) — no duplicates found.`
        );
        refresh();
      }
    });
  }

  if (vaultActivityBtn) {
    vaultActivityBtn.addEventListener("click", () => {
      renderActivityDialog();
      vaDialog.showModal();
    });
  }
  if (vaCloseBtn) vaCloseBtn.addEventListener("click", () => vaDialog.close());

  if (vaultZipBtn) {
    vaultZipBtn.addEventListener("click", async () => {
      try {
        const body = selectedIds.size > 0
          ? { file_ids: Array.from(selectedIds), zip_name: "selected_vault_files" }
          : activeView.kind === "folder" && activeView.folderId
            ? { folder_id: activeView.folderId, zip_name: folderNameById(activeView.folderId) }
            : { file_ids: filteredFiles().filter((f) => !f.trashed).map((f) => f.id), zip_name: "vault_files" };
        await downloadBlobFromApi("/api/vault/zip", body, `${body.zip_name}.zip`);
      } catch (err) {
        setError(err?.message || "Could not create ZIP.");
      }
    });
  }

  if (vaultSelClearBtn) {
    vaultSelClearBtn.addEventListener("click", () => {
      selectedIds.clear();
      renderFiles();
      renderSelectionBar();
    });
  }

  document.querySelectorAll(".vault-tool-btn").forEach((btn) => {
    btn.addEventListener("click", () => {
      const picked = files.filter((f) => selectedIds.has(f.id) && !f.trashed);
      if (!picked.length) return;
      bridge()?.loadVaultFilesIntoTool?.(btn.dataset.tool, picked);
    });
  });

  if (vaultBulkMoveSelect) {
    vaultBulkMoveSelect.addEventListener("change", async () => {
      const val = vaultBulkMoveSelect.value;
      const targetIds = Array.from(selectedIds);
      if (!val || targetIds.length === 0) return;
      const targetFid = val === "__UNFILED__" ? null : val;
      vaultBulkMoveSelect.disabled = true;
      let okCount = 0;
      let failCount = 0;
      for (const id of targetIds) {
        try {
          const { res } = await api(`/api/vault/files/${encodeURIComponent(id)}`, {
            method: "PATCH",
            body: JSON.stringify({ folder_id: targetFid }),
          });
          if (res.ok) {
            selectedIds.delete(id);
            okCount += 1;
          } else {
            failCount += 1;
          }
        } catch {
          failCount += 1;
        }
      }
      vaultBulkMoveSelect.value = "";
      vaultBulkMoveSelect.disabled = false;
      if (failCount > 0) setError(`Moved ${okCount} file(s); ${failCount} failed.`);
      else setNotice(`Moved ${okCount} selected file${okCount === 1 ? "" : "s"}.`);
      refresh();
    });
  }

  if (vaultBulkResortBtn) {
    vaultBulkResortBtn.addEventListener("click", async () => {
      const targetIds = Array.from(selectedIds);
      if (!targetIds.length) return;
      await resortFileIds(targetIds, vaultBulkResortBtn, "Re-sorting");
    });
  }

  function digiLockerStatus(file) {
    const name = String(file?.name || "");
    const ext = extOf(name);
    const size = Number(file?.size || 0);
    if (name.toLowerCase().endsWith(".locked")) {
      return {
        ready: false,
        kind: "blocked",
        badge: "Locked (.locked)",
        reason: "Unlock this file first — DigiLocker Drive does not accept .locked containers.",
        action: "unlock",
      };
    }
    if (!DIGILOCKER_ALLOWED_EXTS.has(ext)) {
      const canConvert = ext === "doc" || ext === "docx";
      return {
        ready: false,
        kind: "blocked",
        badge: ext ? `Unsupported (.${ext})` : "Unsupported",
        reason: "DigiLocker Drive accepts PDF, JPG, or PNG files only.",
        action: canConvert ? "convert" : null,
      };
    }
    if (size > DIGILOCKER_MAX_BYTES) {
      return {
        ready: false,
        kind: "warn",
        badge: `Over 10 MB (${fmtBytes(size)})`,
        reason: "DigiLocker Drive limits uploads to 10 MB per file.",
        action: "compress",
      };
    }
    const pdfLockedHint = Boolean(file?.is_locked && ext === "pdf");
    return {
      ready: true,
      kind: pdfLockedHint ? "warn" : "ready",
      badge: pdfLockedHint ? "Ready (PDF locked)" : "Ready",
      reason: pdfLockedHint
        ? "Valid PDF format; unlock if you want DigiLocker to preview it."
        : `${ext.toUpperCase()} · ${fmtBytes(size)} · Meets DigiLocker Drive rules.`,
      action: "send",
    };
  }

  async function fetchVaultFileObject(file) {
    const res = await fetch(`/api/vault/files/${encodeURIComponent(file.id)}`, {
      method: "GET",
      headers: { "X-Requested-With": "LocalFileStudio" },
      cache: "no-store",
    });
    if (!res.ok) {
      const d = await res.json().catch(() => ({}));
      throw new Error(d.error || `Could not read "${file.name}".`);
    }
    const blob = await res.blob();
    return new File([blob], file.name, { type: file.mime_type || blob.type || "application/octet-stream" });
  }

  function triggerBlobSave(blob, filename) {
    const objUrl = URL.createObjectURL(blob);
    const a = document.createElement("a");
    a.href = objUrl;
    a.download = filename;
    a.rel = "noopener";
    document.body.appendChild(a);
    a.click();
    a.remove();
    setTimeout(() => URL.revokeObjectURL(objUrl), 10000);
  }

  async function handoffVaultFileToDigiLocker(file, btnEl) {
    const orig = btnEl ? btnEl.textContent : "";
    if (btnEl) {
      btnEl.disabled = true;
      btnEl.textContent = "Preparing…";
    }
    hideMsg(vdlErrorBox);
    try {
      const f = await fetchVaultFileObject(file);
      if (bridge()?.isAndroidApp?.() && bridge()?.sendBlobToAndroid) {
        await bridge().sendBlobToAndroid("share", f, file.name, `Upload to DigiLocker: ${file.name}`);
        showMsg(vdlNoticeBox, `Opened Android share sheet for "${file.name}" — choose DigiLocker to upload.`);
        return;
      }
      if (navigator.share && navigator.canShare && navigator.canShare({ files: [f] })) {
        try {
          await navigator.share({
            files: [f],
            title: file.name,
            text: `Upload to DigiLocker: ${file.name}`,
          });
          showMsg(vdlNoticeBox, `Shared "${file.name}" via your device share sheet.`);
          return;
        } catch (err) {
          if (err && err.name === "AbortError") return;
        }
      }
      triggerBlobSave(f, file.name);
      showMsg(vdlNoticeBox, `Saved "${file.name}". Tap "Open DigiLocker" below to upload it to your Drive.`);
    } catch (err) {
      showMsg(vdlErrorBox, err?.message || "Could not prepare file for DigiLocker.");
    } finally {
      if (btnEl) {
        btnEl.disabled = false;
        btnEl.textContent = orig;
      }
    }
  }

  function updateVdlFooter() {
    const readyCount = vdlScopeFiles.filter((f) => digiLockerStatus(f).ready).length;
    const prepCount = vdlScopeFiles.length - readyCount;
    const checkedCount = vdlCheckedIds.size;
    if (vdlSummaryText) {
      vdlSummaryText.textContent = `${readyCount} ready · ${prepCount} need prep · ${checkedCount} selected`;
    }
    if (vdlSendBtn) {
      vdlSendBtn.disabled = checkedCount === 0;
      const isAndroid = Boolean(bridge()?.isAndroidApp?.());
      if (checkedCount === 1 && isAndroid) {
        vdlSendBtn.textContent = "Send to DigiLocker";
      } else if (isAndroid) {
        vdlSendBtn.textContent = checkedCount > 0 ? `Save ${checkedCount} to Downloads` : "Save ready to Downloads";
      } else {
        vdlSendBtn.textContent = checkedCount > 0 ? `Download ${checkedCount} ready file${checkedCount === 1 ? "" : "s"}` : "Download ready files";
      }
    }
  }

  function renderVdlList() {
    if (!vdlList) return;
    vdlList.replaceChildren();
    if (vdlScopeFiles.length === 0) {
      const li = document.createElement("li");
      li.className = "history-empty";
      li.textContent = "No files in this view yet. Upload documents to your Vault first.";
      vdlList.appendChild(li);
      updateVdlFooter();
      return;
    }

    vdlScopeFiles.forEach((file) => {
      const st = digiLockerStatus(file);
      const li = document.createElement("li");
      li.className = "vdl-row";

      const main = document.createElement("div");
      main.className = "vdl-row-main";

      const cb = document.createElement("input");
      cb.type = "checkbox";
      cb.checked = st.ready && vdlCheckedIds.has(file.id);
      cb.disabled = !st.ready;
      cb.setAttribute("aria-label", `Select ${file.name}`);
      cb.addEventListener("change", () => {
        if (cb.checked) vdlCheckedIds.add(file.id);
        else vdlCheckedIds.delete(file.id);
        updateVdlFooter();
      });

      const info = document.createElement("div");
      info.className = "vdl-row-info";
      const nameLine = document.createElement("div");
      nameLine.className = "vdl-row-name";
      nameLine.textContent = file.name;
      const badge = document.createElement("span");
      badge.className = `vdl-badge ${st.kind}`;
      badge.textContent = st.badge;
      nameLine.appendChild(badge);
      const meta = document.createElement("div");
      meta.className = "vdl-row-meta";
      meta.textContent = st.reason;
      info.appendChild(nameLine);
      info.appendChild(meta);

      main.appendChild(cb);
      main.appendChild(info);

      const acts = document.createElement("div");
      acts.className = "vdl-row-actions";
      if (st.action === "send") {
        const sendBtn = document.createElement("button");
        sendBtn.type = "button";
        sendBtn.className = "ghost-dark-btn";
        sendBtn.textContent = bridge()?.isAndroidApp?.() ? "Send" : "Download";
        sendBtn.addEventListener("click", () => handoffVaultFileToDigiLocker(file, sendBtn));
        acts.appendChild(sendBtn);
      } else if (st.action === "compress") {
        const compBtn = document.createElement("button");
        compBtn.type = "button";
        compBtn.className = "ghost-dark-btn";
        compBtn.textContent = "Compress";
        compBtn.addEventListener("click", () => {
          vdlDialog.close();
          bridge()?.loadVaultFilesIntoTool?.("compress", [file]);
        });
        acts.appendChild(compBtn);
      } else if (st.action === "convert") {
        const convBtn = document.createElement("button");
        convBtn.type = "button";
        convBtn.className = "ghost-dark-btn";
        convBtn.textContent = "Convert to PDF";
        convBtn.addEventListener("click", () => {
          vdlDialog.close();
          bridge()?.loadVaultFilesIntoTool?.("convert", [file]);
        });
        acts.appendChild(convBtn);
      } else if (st.action === "unlock") {
        const unlBtn = document.createElement("button");
        unlBtn.type = "button";
        unlBtn.className = "ghost-dark-btn";
        unlBtn.textContent = "Unlock";
        unlBtn.addEventListener("click", () => {
          vdlDialog.close();
          openPreview(file);
        });
        acts.appendChild(unlBtn);
      }

      li.appendChild(main);
      li.appendChild(acts);
      vdlList.appendChild(li);
    });
    updateVdlFooter();
  }

  function openDigiLockerDialog(scopeFiles, scopeLabel) {
    if (!vdlDialog) return;
    hideMsg(vdlNoticeBox);
    hideMsg(vdlErrorBox);
    vdlScopeFiles = (scopeFiles || []).filter((f) => !f.trashed);
    vdlCheckedIds = new Set(vdlScopeFiles.filter((f) => digiLockerStatus(f).ready).map((f) => f.id));
    if (vdlScopeMeta) {
      vdlScopeMeta.textContent = `${scopeLabel} · ${vdlScopeFiles.length} file${vdlScopeFiles.length === 1 ? "" : "s"}`;
    }
    renderVdlList();
    vdlDialog.showModal();
  }

  if (vdlCloseBtn && vdlDialog) {
    vdlCloseBtn.addEventListener("click", () => vdlDialog.close());
  }
  if (vdlSelectAllBtn) {
    vdlSelectAllBtn.addEventListener("click", () => {
      vdlCheckedIds = new Set(vdlScopeFiles.filter((f) => digiLockerStatus(f).ready).map((f) => f.id));
      renderVdlList();
    });
  }
  if (vdlClearSelBtn) {
    vdlClearSelBtn.addEventListener("click", () => {
      vdlCheckedIds.clear();
      renderVdlList();
    });
  }
  if (vdlSendBtn) {
    vdlSendBtn.addEventListener("click", async () => {
      const targets = vdlScopeFiles.filter((f) => vdlCheckedIds.has(f.id) && digiLockerStatus(f).ready);
      if (!targets.length) return;
      if (targets.length === 1 && bridge()?.isAndroidApp?.()) {
        await handoffVaultFileToDigiLocker(targets[0], vdlSendBtn);
        return;
      }
      hideMsg(vdlErrorBox);
      vdlSendBtn.disabled = true;
      let okCount = 0;
      const failed = [];
      for (let i = 0; i < targets.length; i++) {
        const f = targets[i];
        vdlSendBtn.textContent = `Saving ${i + 1}/${targets.length}…`;
        try {
          const fileObj = await fetchVaultFileObject(f);
          if (bridge()?.isAndroidApp?.() && bridge()?.sendBlobToAndroid) {
            await bridge().sendBlobToAndroid("save", fileObj, f.name, "");
          } else {
            triggerBlobSave(fileObj, f.name);
          }
          okCount++;
        } catch (err) {
          failed.push(`${f.name}: ${err?.message || "failed"}`);
        }
      }
      if (okCount > 0) {
        showMsg(
          vdlNoticeBox,
          `Prepared ${okCount} DigiLocker-ready file${okCount === 1 ? "" : "s"} individually (not zipped). Tap "Open DigiLocker" to upload them to your Drive — or use a row's Send button on Android.`
        );
      }
      if (failed.length > 0) {
        showMsg(vdlErrorBox, `Could not prepare: ${failed.join("; ")}`);
      }
      updateVdlFooter();
    });
  }

  if (vaultDigiLockerBtn) {
    vaultDigiLockerBtn.addEventListener("click", () => {
      if (selectedIds.size > 0) {
        const picked = files.filter((f) => selectedIds.has(f.id) && !f.trashed);
        openDigiLockerDialog(picked, `${picked.length} selected file${picked.length === 1 ? "" : "s"}`);
      } else if (activeView.folderId) {
        const inFolder = files.filter((f) => f.folder_id === activeView.folderId && !f.trashed);
        openDigiLockerDialog(inFolder, `Folder: ${folderNameById(activeView.folderId)}`);
      } else {
        const visible = filteredFiles().filter((f) => !f.trashed);
        openDigiLockerDialog(visible, "Active Vault view");
      }
    });
  }

  if (vaultBulkDigiLockerBtn) {
    vaultBulkDigiLockerBtn.addEventListener("click", () => {
      const picked = files.filter((f) => selectedIds.has(f.id) && !f.trashed);
      openDigiLockerDialog(picked, `${picked.length} selected file${picked.length === 1 ? "" : "s"}`);
    });
  }

  if (vaultBulkZipBtn) {
    vaultBulkZipBtn.addEventListener("click", async () => {
      try {
        await downloadBlobFromApi("/api/vault/zip", { file_ids: Array.from(selectedIds), zip_name: "selected_files" }, "selected_files.zip");
      } catch (err) {
        setError(err?.message || "Could not zip selected files.");
      }
    });
  }

  if (vaultBulkTrashBtn) {
    vaultBulkTrashBtn.addEventListener("click", async () => {
      const targetIds = Array.from(selectedIds);
      if (!targetIds.length) return;
      vaultBulkTrashBtn.disabled = true;
      let okCount = 0;
      let failCount = 0;
      for (const id of targetIds) {
        try {
          const { res } = await api(`/api/vault/files/${encodeURIComponent(id)}`, {
            method: "PATCH",
            body: JSON.stringify({ trashed: true }),
          });
          if (res.ok) {
            selectedIds.delete(id);
            okCount += 1;
          } else {
            failCount += 1;
          }
        } catch {
          failCount += 1;
        }
      }
      vaultBulkTrashBtn.disabled = false;
      if (failCount > 0) setError(`Moved ${okCount} file(s) to Trash; ${failCount} failed.`);
      else setNotice(`Moved ${okCount} selected file${okCount === 1 ? "" : "s"} to Trash.`);
      refresh();
    });
  }

  // Preview dialog actions
  if (vpCloseBtn) {
    vpCloseBtn.addEventListener("click", () => {
      revokePreviewUrls();
      vpDialog.close();
    });
  }
  if (vpDialog) {
    vpDialog.addEventListener("close", revokePreviewUrls);
  }
  if (vpSummarizeBtn) {
    vpSummarizeBtn.addEventListener("click", async () => {
      if (!activePreviewFile) return;
      const snap = activePreviewFile;
      const seq = previewLoadSeq;
      vpSummarizeBtn.disabled = true;
      vpSummarizeBtn.textContent = "Summarizing…";
      const t0 = performance.now();
      try {
        const { res, data } = await directVaultPost(`/api/vault/files/${encodeURIComponent(snap.id)}/summarize`);
        if (seq !== previewLoadSeq || activePreviewFile?.id !== snap.id) return;
        if (!res.ok) showMsg(vpErrorBox, data.error || "Summary failed.");
        else {
          activePreviewFile = data.file;
          applyLocalVaultUpdate(data);
          syncVaultUI();
          renderPreviewSummary(activePreviewFile);
          const sec = ((performance.now() - t0) / 1000).toFixed(1);
          showMsg(vpNoticeBox, `Summary updated in ${sec}s (${data.engine || "local-smart"}).`);
        }
      } catch (err) {
        if (seq === previewLoadSeq && activePreviewFile?.id === snap.id) {
          showMsg(vpErrorBox, err?.message || "Summary failed.");
        }
      } finally {
        vpSummarizeBtn.disabled = false;
        vpSummarizeBtn.textContent = "Summarize";
      }
    });
  }
  if (vpRenameBtn) {
    vpRenameBtn.addEventListener("click", async () => {
      if (!activePreviewFile) return;
      const snap = activePreviewFile;
      const seq = previewLoadSeq;
      const name = vpRenameInput.value.trim();
      if (!name) return;
      try {
        const { res, data } = await api(`/api/vault/files/${encodeURIComponent(snap.id)}`, {
          method: "PATCH",
          body: JSON.stringify({ name }),
        });
        if (seq !== previewLoadSeq || activePreviewFile?.id !== snap.id) return;
        if (!res.ok) showMsg(vpErrorBox, data.error || "Rename failed.");
        else {
          activePreviewFile = data.file;
          vpTitle.textContent = activePreviewFile.name;
          showMsg(vpNoticeBox, "Renamed.");
          refresh();
        }
      } catch (err) {
        if (seq === previewLoadSeq && activePreviewFile?.id === snap.id) {
          showMsg(vpErrorBox, err?.message || "Rename failed.");
        }
      }
    });
  }
  if (vpMoveSelect) {
    vpMoveSelect.addEventListener("change", async () => {
      if (!activePreviewFile) return;
      const snap = activePreviewFile;
      const seq = previewLoadSeq;
      const prevVal = snap.folder_id || "__UNFILED__";
      const val = vpMoveSelect.value === "__UNFILED__" ? null : vpMoveSelect.value;
      try {
        const { res, data } = await api(`/api/vault/files/${encodeURIComponent(snap.id)}`, {
          method: "PATCH",
          body: JSON.stringify({ folder_id: val }),
        });
        if (seq !== previewLoadSeq || activePreviewFile?.id !== snap.id) return;
        if (!res.ok) {
          vpMoveSelect.value = prevVal;
          showMsg(vpErrorBox, data?.error || "Move failed.");
        } else {
          activePreviewFile = data.file;
          showMsg(vpNoticeBox, `Moved to "${folderNameById(activePreviewFile.folder_id)}".`);
          refresh();
        }
      } catch (err) {
        if (seq === previewLoadSeq && activePreviewFile?.id === snap.id) {
          vpMoveSelect.value = prevVal;
          showMsg(vpErrorBox, err?.message || "Move failed.");
        }
      }
    });
  }
  if (vpResortBtn) {
    vpResortBtn.addEventListener("click", async () => {
      if (!activePreviewFile) return;
      const snap = activePreviewFile;
      const seq = previewLoadSeq;
      vpResortBtn.disabled = true;
      vpResortBtn.textContent = "Sorting…";
      const t0 = performance.now();
      try {
        const { res, data } = await directVaultPost(`/api/vault/files/${encodeURIComponent(snap.id)}/resort`);
        if (seq !== previewLoadSeq || activePreviewFile?.id !== snap.id) return;
        if (!res.ok) showMsg(vpErrorBox, data.error || "Re-sort failed.");
        else {
          activePreviewFile = data.file;
          applyLocalVaultUpdate(data);
          syncVaultUI();
          renderPreviewSummary(activePreviewFile);
          populateFolderSelect(vpMoveSelect, true);
          vpMoveSelect.value = activePreviewFile.folder_id || "__UNFILED__";
          const sec = ((performance.now() - t0) / 1000).toFixed(1);
          showMsg(vpNoticeBox, `Moved to "${data.folder_name}" in ${sec}s. ${data.reason || ""}`);
        }
      } catch (err) {
        if (seq === previewLoadSeq && activePreviewFile?.id === snap.id) {
          showMsg(vpErrorBox, err?.message || "Re-sort failed.");
        }
      } finally {
        vpResortBtn.disabled = false;
        vpResortBtn.textContent = "Re-sort";
      }
    });
  }
  document.querySelectorAll(".vp-tool-btn").forEach((btn) => {
    btn.addEventListener("click", () => {
      if (!activePreviewFile) return;
      const item = activePreviewFile;
      revokePreviewUrls();
      vpDialog.close();
      bridge()?.loadVaultFilesIntoTool?.(btn.dataset.tool, [item]);
    });
  });
  if (vpProtectPdfBtn) {
    vpProtectPdfBtn.addEventListener("click", async () => {
      if (!activePreviewFile) return;
      const snap = activePreviewFile;
      const seq = previewLoadSeq;
      const isLocked = Boolean(snap.is_locked || /\.locked$/i.test(snap.name));
      const pw = vpPdfPwInput.value;
      if (isLocked ? !pw : pw.length < 8) {
        showMsg(vpErrorBox, isLocked ? "Enter the password to unlock this file." : "Enter a password of at least 8 characters.");
        return;
      }
      vpProtectPdfBtn.disabled = true;
      try {
        const endpoint = isLocked ? "unlock" : "lock";
        const { res, data } = await api(`/api/vault/files/${encodeURIComponent(snap.id)}/${endpoint}`, {
          method: "POST",
          body: JSON.stringify({ password: pw, save_to_vault: true }),
        });
        if (seq !== previewLoadSeq || activePreviewFile?.id !== snap.id) return;
        if (!res.ok) showMsg(vpErrorBox, data.error || (isLocked ? "Could not unlock file." : "Could not lock file."));
        else {
          vpPdfPwInput.value = "";
          showMsg(
            vpNoticeBox,
            isLocked
              ? `Saved unlocked copy "${data.filename}" to your Vault.`
              : `Saved password-locked copy "${data.filename}" to your Vault.`
          );
          refresh();
        }
      } catch (err) {
        if (seq === previewLoadSeq && activePreviewFile?.id === snap.id) {
          showMsg(vpErrorBox, err?.message || (isLocked ? "Could not unlock file." : "Could not lock file."));
        }
      } finally {
        vpProtectPdfBtn.disabled = false;
      }
    });
  }
  if (vpQrModeSelect) {
    vpQrModeSelect.addEventListener("change", () => {
      vpQrPwInput.classList.toggle("hidden", vpQrModeSelect.value !== "encrypted");
    });
  }
  if (vpQrBtn) {
    vpQrBtn.addEventListener("click", async () => {
      if (!activePreviewFile) return;
      const snap = activePreviewFile;
      const seq = previewLoadSeq;
      hideMsg(vpErrorBox);
      const qMode = vpQrModeSelect.value;
      try {
        const { res, data } = await api(`/api/vault/files/${encodeURIComponent(snap.id)}/qr`, {
          method: "POST",
          body: JSON.stringify({ mode: qMode, password: vpQrPwInput.value }),
        });
        if (seq !== previewLoadSeq || !vpDialog.open || activePreviewFile?.id !== snap.id) return;
        if (!res.ok) {
          if (vpQrPreview) {
            vpQrPreview.replaceChildren();
            vpQrPreview.classList.add("hidden");
          }
          showMsg(vpErrorBox, data.error || "QR generation failed.");
          return;
        }
        if (activeQrObjectUrl) URL.revokeObjectURL(activeQrObjectUrl);
        const svgBlob = new Blob([data.svg], { type: "image/svg+xml" });
        activeQrObjectUrl = URL.createObjectURL(svgBlob);
        vpQrPreview.replaceChildren();
        const img = document.createElement("img");
        img.src = activeQrObjectUrl;
        img.alt = "QR code";
        img.className = "vp-qr-img";
        const dl = document.createElement("a");
        const qrFilename = `${snap.name}_qr.svg`;
        dl.href = activeQrObjectUrl;
        dl.download = qrFilename;
        dl.className = "ghost-dark-btn";
        dl.textContent = "Download QR (.svg)";
        if (bridge()?.isAndroidApp?.() && bridge()?.sendBlobToAndroid) {
          dl.addEventListener("click", async (ev) => {
            ev.preventDefault();
            try {
              await bridge().sendBlobToAndroid("save", svgBlob, qrFilename, "");
            } catch (e) {
              showMsg(vpErrorBox, e?.message || "Could not save QR code.");
            }
          });
        }
        vpQrPreview.appendChild(img);
        vpQrPreview.appendChild(dl);
        vpQrPreview.classList.remove("hidden");
      } catch (err) {
        if (seq === previewLoadSeq && activePreviewFile?.id === snap.id) {
          if (vpQrPreview) {
            vpQrPreview.replaceChildren();
            vpQrPreview.classList.add("hidden");
          }
          showMsg(vpErrorBox, err?.message || "QR generation failed.");
        }
      }
    });
  }
  if (vpShareBtn) {
    vpShareBtn.addEventListener("click", () => {
      if (!activePreviewFile) return;
      bridge()?.openShareDialog?.({
        fileId: activePreviewFile.id,
        filename: activePreviewFile.name,
        outputBytes: activePreviewFile.size,
        isLocked: Boolean(activePreviewFile.is_locked || /\.locked$/i.test(activePreviewFile.name)),
        downloadUrl: `/api/vault/files/${encodeURIComponent(activePreviewFile.id)}`,
        isHistoryUrl: true,
        isVaultFile: true,
      });
    });
  }
  if (vpDownloadBtn) {
    vpDownloadBtn.addEventListener("click", async () => {
      if (!activePreviewFile) return;
      try {
        await downloadBlobFromApi(`/api/vault/files/${encodeURIComponent(activePreviewFile.id)}`, null, activePreviewFile.name);
      } catch (err) {
        showMsg(vpErrorBox, err?.message || "Download failed.");
      }
    });
  }
  if (vpRestoreDupBtn) {
    vpRestoreDupBtn.addEventListener("click", async () => {
      if (!activePreviewFile) return;
      const snap = activePreviewFile;
      const seq = previewLoadSeq;
      vpRestoreDupBtn.disabled = true;
      try {
        const { res, data } = await api(`/api/vault/files/${encodeURIComponent(snap.id)}`, {
          method: "PATCH",
          body: JSON.stringify({ restore_duplicate: true }),
        });
        if (seq !== previewLoadSeq || activePreviewFile?.id !== snap.id) return;
        if (res.ok) {
          activePreviewFile = data.file;
          vpRestoreDupBtn.classList.add("hidden");
          showMsg(vpNoticeBox, "Restored out of Duplicates.");
          refresh();
        } else {
          showMsg(vpErrorBox, data?.error || "Could not restore duplicate.");
        }
      } catch {
        if (seq === previewLoadSeq && activePreviewFile?.id === snap.id) {
          showMsg(vpErrorBox, "Network error while restoring duplicate.");
        }
      } finally {
        vpRestoreDupBtn.disabled = false;
      }
    });
  }
  if (vpTrashBtn) {
    vpTrashBtn.addEventListener("click", async () => {
      if (!activePreviewFile) return;
      const snap = activePreviewFile;
      const seq = previewLoadSeq;
      const nextTrash = !snap.trashed;
      vpTrashBtn.disabled = true;
      try {
        const { res, data } = await api(`/api/vault/files/${encodeURIComponent(snap.id)}`, {
          method: "PATCH",
          body: JSON.stringify({ trashed: nextTrash }),
        });
        if (seq !== previewLoadSeq || activePreviewFile?.id !== snap.id) return;
        if (res.ok) {
          revokePreviewUrls();
          vpDialog.close();
          setNotice(nextTrash ? `Moved "${snap.name}" to Trash.` : `Restored "${snap.name}".`);
          refresh();
        } else {
          showMsg(vpErrorBox, data?.error || "Could not update file.");
        }
      } catch {
        if (seq === previewLoadSeq && activePreviewFile?.id === snap.id) {
          showMsg(vpErrorBox, "Network error while updating file.");
        }
      } finally {
        vpTrashBtn.disabled = false;
      }
    });
  }
  if (vpDeleteForeverBtn) {
    vpDeleteForeverBtn.addEventListener("click", async () => {
      if (!activePreviewFile) return;
      try {
        const confirmed = await openConfirmModal(
          `Permanently delete "${activePreviewFile.name}"? This cannot be undone.`,
          { title: "Delete file", okText: "Delete forever" }
        );
        if (!confirmed) return;
        const { res, data } = await api(`/api/vault/files/${encodeURIComponent(activePreviewFile.id)}`, { method: "DELETE" });
        if (res.ok) {
          revokePreviewUrls();
          vpDialog.close();
          setNotice(`Permanently deleted "${activePreviewFile.name}".`);
          await refresh();
        } else {
          showMsg(vpErrorBox, data?.error || "Could not delete file.");
        }
      } catch (err) {
        showMsg(vpErrorBox, err?.message || "Could not delete file.");
      }
    });
  }

  // Save-to-Vault dialog actions
  if (vsCloseBtn) vsCloseBtn.addEventListener("click", () => vsDialog.close());
  if (vsAutoSortBtn) vsAutoSortBtn.addEventListener("click", () => saveRetainedToVault({ auto_sort: true }));
  if (vsSaveManualBtn) {
    vsSaveManualBtn.addEventListener("click", () => {
      const newName = vsNewFolderInput.value.trim();
      const selVal = vsFolderSelect.value;
      if (newName) saveRetainedToVault({ new_folder_name: newName, auto_sort: false });
      else if (selVal === "__UNFILED__" || !selVal) saveRetainedToVault({ folder_id: null, auto_sort: false });
      else saveRetainedToVault({ folder_id: selVal, auto_sort: false });
    });
  }

  // Local PC folder sorter (Chrome / Edge File System Access API)
  if (vaultDeviceBtn) {
    vaultDeviceBtn.addEventListener("click", () => {
      hideMsg(vdNoticeBox);
      hideMsg(vdErrorBox);
      localDirHandle = null;
      localEntries = [];
      vdRunBtn.disabled = true;
      vdList.replaceChildren();
      if (!("showDirectoryPicker" in window)) {
        showMsg(vdErrorBox, "Your browser does not support direct local folder access. Use Chrome or Edge on desktop.");
      }
      vdDialog.showModal();
    });
  }
  if (vdCloseBtn) vdCloseBtn.addEventListener("click", () => vdDialog.close());
  if (vdPickBtn) {
    vdPickBtn.addEventListener("click", async () => {
      if (!("showDirectoryPicker" in window)) return;
      try {
        const handle = await window.showDirectoryPicker({ mode: "readwrite" });
        localDirHandle = handle;
        localEntries = [];
        for await (const entry of handle.values()) {
          if (entry.kind === "file") {
            const f = await entry.getFile();
            localEntries.push({ name: entry.name, size: f.size, status: "pending", handle: entry });
          }
        }
        vdRunBtn.disabled = localEntries.length === 0;
        renderDeviceEntries();
        showMsg(vdNoticeBox, `Found ${localEntries.length} file(s) in "${handle.name}".`);
      } catch (err) {
        if (err?.name !== "AbortError") {
          showMsg(vdErrorBox, err?.message || "Could not open selected folder.");
        }
      }
    });
  }
  if (vdRunBtn) {
    vdRunBtn.addEventListener("click", async () => {
      const dir = localDirHandle;
      if (!dir || !localEntries.length) return;
      vdRunBtn.disabled = true;
      let moved = 0;
      const folderHints = [];
      for (const en of localEntries) {
        if (!vdDialog.open || dir !== localDirHandle) break;
        if (en.status === "done") continue;
        let wroteDest = false;
        try {
          const f = await en.handle.getFile();
          let excerpt = "";
          if (TEXT_EXT_RE.test(f.name) || (f.type || "").startsWith("text/")) {
            excerpt = (await f.slice(0, 60000).text()).slice(0, 6000);
          }
          const { res, data } = await api("/api/vault/classify-local", {
            method: "POST",
            body: JSON.stringify({
              file_name: f.name,
              mime_type: f.type || "application/octet-stream",
              size: f.size,
              excerpt,
              folders: folderHints,
            }),
          });
          if (!res.ok) throw new Error(data.error || "Classification failed");
          const safeFolder = String(data.folder || "Unsorted").replace(/[\\/:*?"<>|]/g, "-").trim() || "Unsorted";
          if (!folderHints.some((h) => h.name.toLowerCase() === safeFolder.toLowerCase())) {
            folderHints.push({ name: safeFolder, description: data.folderDescription || "" });
          }
          const subDir = await dir.getDirectoryHandle(safeFolder, { create: true });
          let targetName = en.name;
          const dotIdx = en.name.lastIndexOf(".");
          const baseStem = dotIdx > 0 ? en.name.slice(0, dotIdx) : en.name;
          const baseExt = dotIdx > 0 ? en.name.slice(dotIdx) : "";
          let foundFree = false;
          for (let attempt = 2; attempt < 500; attempt++) {
            try {
              await subDir.getFileHandle(targetName, { create: false });
              targetName = `${baseStem} (${attempt})${baseExt}`;
            } catch (probeErr) {
              if (probeErr?.name === "NotFoundError") {
                foundFree = true;
                break;
              }
              if (probeErr?.name === "TypeMismatchError") {
                targetName = `${baseStem} (${attempt})${baseExt}`;
                continue;
              }
              throw probeErr;
            }
          }
          if (!foundFree) {
            throw new Error(`Too many files named "${en.name}" inside "${safeFolder}".`);
          }
          const destHandle = await subDir.getFileHandle(targetName, { create: true });
          const writable = await destHandle.createWritable();
          await writable.write(f);
          await writable.close();
          wroteDest = true;
          await dir.removeEntry(en.name);
          en.status = "done";
          en.folder = safeFolder;
          en.reason = targetName !== en.name ? `Saved as ${targetName} (${data.reason || "sorted"})` : (data.reason || "");
          moved++;
        } catch (err) {
          en.status = wroteDest ? "done" : "error";
          en.reason = wroteDest
            ? `Copied to folder, but could not remove original (${err?.message || "file locked"}).`
            : (err?.message || "Failed");
        }
        if (dir === localDirHandle) renderDeviceEntries();
      }
      if (dir === localDirHandle) {
        showMsg(vdNoticeBox, `Sorted ${moved} file(s) inside "${dir.name}".`);
        vdRunBtn.disabled = false;
      }
    });
  }

  window.LFCVault = {
    refresh,
    openSaveDialog,
    onAuthChange: (user) => {
      if (user) refresh();
      else {
        bridge()?.clearUploadToken?.();
        revokePreviewUrls();
        [vpDialog, vsDialog, vaDialog, vdDialog].forEach((dlg) => {
          if (dlg && dlg.open) {
            try { dlg.close(); } catch {}
          }
        });
        activePreviewFile = null;
        pendingRetainedSave = null;
        localDirHandle = null;
        localEntries = [];
        folders = [];
        files = [];
        activity = [];
        selectedIds.clear();
        searchQuery = "";
        if (vaultSearchInput) vaultSearchInput.value = "";
        hideMsg(vaultNoticeBox);
        hideMsg(vaultErrorBox);
        renderSidebar();
        renderFiles();
        renderSelectionBar();
      }
    },
  };
})();
