(() => {
  const IMAGE_EXTS = new Set(["jpg", "jpeg", "png"]);
  const DIRECT_BACKEND = (document.querySelector('meta[name="lfc-backend-url"]')?.content || "").trim().replace(/\/+$/, "");
  const directUrl = (path) => (DIRECT_BACKEND && path.startsWith("/") ? `${DIRECT_BACKEND}${path}` : path);
  const wsBaseUrl = () => {
    if (DIRECT_BACKEND) return DIRECT_BACKEND.replace(/^http/i, "ws");
    const proto = window.location.protocol === "https:" ? "wss:" : "ws:";
    return `${proto}//${window.location.host}`;
  };
  let mode = "convert";
  let camReqSeq = 0;
  let selectedFormat = "pdf";
  let selectedMergeFormat = "pdf";
  let compressMethod = "preset";
  let selectedPreset = "balanced";
  let expandMethod = "exact_size";
  let selectedExpandPreset = "high";
  let scanFilter = "enhanced";
  let scanPages = []; // { file, url, rotation }
  let scanStream = null;
  let scanLocationLabel = "";
  let selectedMdPreset = "clean";
  let lastMarkdownPreview = "";
  let activeShareTarget = null; // { fileId, filename, outputBytes, downloadUrl, isHistoryUrl, shareId, shareUrl }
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
  let currentBundleUrl = null;
  let currentBundleName = "batch_files.zip";
  let currentResultData = null;
  let activeFileLockCtx = null;
  let currentUser = null;
  let vaultFilesQueue = []; // { id, name, size, mime_type }

  const accountBadge = document.getElementById("accountBadge");
  const openAuthBtn = document.getElementById("openAuthBtn");
  const jumpHistoryBtn = document.getElementById("jumpHistoryBtn");
  const openChangePwBtn = document.getElementById("openChangePwBtn");
  const open2faBtn = document.getElementById("open2faBtn");
  const openMcpBtn = document.getElementById("openMcpBtn");
  const logoutBtn = document.getElementById("logoutBtn");
  const vaultSidebarGroup = document.getElementById("vaultSidebarGroup");
  const toolsWorkspaceMain = document.getElementById("toolsWorkspaceMain");
  const vaultWorkspaceMain = document.getElementById("vaultWorkspaceMain");
  const backupWorkspaceMain = document.getElementById("backupWorkspaceMain");
  const downloadsWorkspaceMain = document.getElementById("downloadsWorkspaceMain");

  const authGateCard = document.getElementById("authGateCard");
  const workspaceSection = document.getElementById("workspaceSection");
  const authNoticeBox = document.getElementById("authNoticeBox");
  const authErrorBox = document.getElementById("authErrorBox");
  const authHeroTitle = document.getElementById("authHeroTitle");
  const authPanelHeading = document.getElementById("authPanelHeading");
  const authPanelSub = document.getElementById("authPanelSub");
  const authTabLogin = document.getElementById("authTabLogin");
  const authTabRegister = document.getElementById("authTabRegister");
  const authLoginView = document.getElementById("authLoginView");
  const authRegisterView = document.getElementById("authRegisterView");
  const switchToRegisterLink = document.getElementById("switchToRegisterLink");
  const switchToLoginLink = document.getElementById("switchToLoginLink");

  const loginForm = document.getElementById("loginForm");
  const loginEmailInput = document.getElementById("loginEmailInput");
  const loginPasswordInput = document.getElementById("loginPasswordInput");
  const loginPwToggle = document.getElementById("loginPwToggle");
  const loginSubmitBtn = document.getElementById("loginSubmitBtn");
  const login2faBox = document.getElementById("login2faBox");
  const login2faCancelBtn = document.getElementById("login2faCancelBtn");
  const login2faHint = document.getElementById("login2faHint");
  const login2faEmailCodeInput = document.getElementById("login2faEmailCodeInput");
  const login2faTotpCodeInput = document.getElementById("login2faTotpCodeInput");
  const login2faTrustDevice = document.getElementById("login2faTrustDevice");
  const login2faVerifyBtn = document.getElementById("login2faVerifyBtn");
  const login2faResendBtn = document.getElementById("login2faResendBtn");
  const forgotPwToggleBtn = document.getElementById("forgotPwToggleBtn");
  const forgotPwBox = document.getElementById("forgotPwBox");
  const forgotPwCancelBtn = document.getElementById("forgotPwCancelBtn");
  const forgotEmailInput = document.getElementById("forgotEmailInput");
  const forgotSubmitBtn = document.getElementById("forgotSubmitBtn");
  const resetStepHint = document.getElementById("resetStepHint");
  const resetSingleCodeWrap = document.getElementById("resetSingleCodeWrap");
  const resetCodeInput = document.getElementById("resetCodeInput");
  const verifyResetCodeBtn = document.getElementById("verifyResetCodeBtn");
  const reset2faCodeWrap = document.getElementById("reset2faCodeWrap");
  const reset2faHint = document.getElementById("reset2faHint");
  const resetRecoveryCodeInput = document.getElementById("resetRecoveryCodeInput");
  const resetTotpCodeInput = document.getElementById("resetTotpCodeInput");
  const verifyReset2faBtn = document.getElementById("verifyReset2faBtn");
  const resetPwFieldsBox = document.getElementById("resetPwFieldsBox");
  const resetNewPwInput = document.getElementById("resetNewPwInput");
  const resetPwToggle = document.getElementById("resetPwToggle");
  const resetConfirmPwInput = document.getElementById("resetConfirmPwInput");
  const resetSubmitBtn = document.getElementById("resetSubmitBtn");
  let pendingResetToken = "";
  let pendingResetGrant = "";
  let pendingReset2faChallengeId = "";
  let pendingLogin2faChallengeId = "";
  let pendingTfaSetupChallengeId = "";

  const registerForm = document.getElementById("registerForm");
  const regEmailInput = document.getElementById("regEmailInput");
  const regPasswordInput = document.getElementById("regPasswordInput");
  const regPwToggle = document.getElementById("regPwToggle");
  const regConfirmInput = document.getElementById("regConfirmInput");
  const regEnable2faToggle = document.getElementById("regEnable2faToggle");
  const reg2faFields = document.getElementById("reg2faFields");
  const regRecoveryEmailInput = document.getElementById("regRecoveryEmailInput");
  const regSubmitBtn = document.getElementById("regSubmitBtn");
  const showVerifyBtn = document.getElementById("showVerifyBtn");

  const twoFactorDialog = document.getElementById("twoFactorDialog");
  const close2faBtn = document.getElementById("close2faBtn");
  const tfaStatusTitle = document.getElementById("tfaStatusTitle");
  const tfaStatusMeta = document.getElementById("tfaStatusMeta");
  const tfaNoticeBox = document.getElementById("tfaNoticeBox");
  const tfaErrorBox = document.getElementById("tfaErrorBox");
  const tfaSetupTitle = document.getElementById("tfaSetupTitle");
  const tfaSkipPendingBtn = document.getElementById("tfaSkipPendingBtn");
  const tfaCurPwWrap = document.getElementById("tfaCurPwWrap");
  const tfaCurPwInput = document.getElementById("tfaCurPwInput");
  const tfaRecoveryEmailInput = document.getElementById("tfaRecoveryEmailInput");
  const tfaSendCodesBtn = document.getElementById("tfaSendCodesBtn");
  const tfaQrSetupBox = document.getElementById("tfaQrSetupBox");
  const tfaQrImg = document.getElementById("tfaQrImg");
  const tfaManualKey = document.getElementById("tfaManualKey");
  const tfaCopyKeyBtn = document.getElementById("tfaCopyKeyBtn");
  const tfaVerifyFieldsBox = document.getElementById("tfaVerifyFieldsBox");
  const tfaVerifyHint = document.getElementById("tfaVerifyHint");
  const tfaEmailCodeInput = document.getElementById("tfaEmailCodeInput");
  const tfaTotpCodeInput = document.getElementById("tfaTotpCodeInput");
  const tfaConfirmBtn = document.getElementById("tfaConfirmBtn");
  const tfaManageSection = document.getElementById("tfaManageSection");
  const tfaDeviceCount = document.getElementById("tfaDeviceCount");
  const tfaRevokeOthersBtn = document.getElementById("tfaRevokeOthersBtn");
  const tfaRevokeAllBtn = document.getElementById("tfaRevokeAllBtn");
  const tfaDisableForm = document.getElementById("tfaDisableForm");
  const tfaDisablePwInput = document.getElementById("tfaDisablePwInput");
  const tfaDisableBtn = document.getElementById("tfaDisableBtn");
  const regRules = {
    len: document.getElementById("ruleLen"),
    upper: document.getElementById("ruleUpper"),
    lower: document.getElementById("ruleLower"),
    digit: document.getElementById("ruleDigit"),
    special: document.getElementById("ruleSpecial"),
  };

  const changePwDialog = document.getElementById("changePwDialog");
  const closeChangePwBtn = document.getElementById("closeChangePwBtn");
  const changePwNoticeBox = document.getElementById("changePwNoticeBox");
  const changePwErrorBox = document.getElementById("changePwErrorBox");
  const changePwForm = document.getElementById("changePwForm");
  const curPwInput = document.getElementById("curPwInput");
  const curPwToggle = document.getElementById("curPwToggle");
  const newPwInput = document.getElementById("newPwInput");
  const newPwToggle = document.getElementById("newPwToggle");
  const confirmNewPwInput = document.getElementById("confirmNewPwInput");
  const changePwSubmitBtn = document.getElementById("changePwSubmitBtn");
  const cpwRules = {
    len: document.getElementById("cpwRuleLen"),
    upper: document.getElementById("cpwRuleUpper"),
    lower: document.getElementById("cpwRuleLower"),
    digit: document.getElementById("cpwRuleDigit"),
    special: document.getElementById("cpwRuleSpecial"),
  };

  const verifyEmailBox = document.getElementById("verifyEmailBox");
  const hideVerifyBtn = document.getElementById("hideVerifyBtn");
  const verifyEmailInput = document.getElementById("verifyEmailInput");
  const verifyCodeInput = document.getElementById("verifyCodeInput");
  const verifyCodeBtn = document.getElementById("verifyCodeBtn");
  const resendVerifyBtn = document.getElementById("resendVerifyBtn");
  const continueGuestBtn = document.getElementById("continueGuestBtn");

  const jobTitleInput = document.getElementById("jobTitleInput");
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
  const subTabBtns = document.querySelectorAll("#compressPanel .sub-tab-btn[data-cmode]");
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

  const shareDialog = document.getElementById("shareDialog");
  const closeShareBtn = document.getElementById("closeShareBtn");
  const shareFileName = document.getElementById("shareFileName");
  const shareFileMeta = document.getElementById("shareFileMeta");
  const shareNoticeBox = document.getElementById("shareNoticeBox");
  const shareErrorBox = document.getElementById("shareErrorBox");
  const shareWhatsAppBtn = document.getElementById("shareWhatsAppBtn");
  const shareBluetoothBtn = document.getElementById("shareBluetoothBtn");
  const shareEmailAppBtn = document.getElementById("shareEmailAppBtn");
  const shareDigiLockerBtn = document.getElementById("shareDigiLockerBtn");
  const shareEmailInput = document.getElementById("shareEmailInput");
  const shareEmailNoteInput = document.getElementById("shareEmailNoteInput");
  const shareEmailSendBtn = document.getElementById("shareEmailSendBtn");
  const shareLinkInput = document.getElementById("shareLinkInput");
  const shareCreateLinkBtn = document.getElementById("shareCreateLinkBtn");
  const shareCopyLinkBtn = document.getElementById("shareCopyLinkBtn");
  const shareRevokeBtn = document.getElementById("shareRevokeBtn");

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
  const retentionBanner = document.getElementById("retentionBanner");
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

  const mcpDialog = document.getElementById("mcpDialog");
  const mcpCloseBtn = document.getElementById("mcpCloseBtn");
  const mcpUrlInput = document.getElementById("mcpUrlInput");
  const mcpCopyUrlBtn = document.getElementById("mcpCopyUrlBtn");
  const mcpNoticeBox = document.getElementById("mcpNoticeBox");
  const mcpErrorBox = document.getElementById("mcpErrorBox");
  const mcpCreateForm = document.getElementById("mcpCreateForm");
  const mcpLabelInput = document.getElementById("mcpLabelInput");
  const mcpCreateBtn = document.getElementById("mcpCreateBtn");
  const mcpNewTokenBox = document.getElementById("mcpNewTokenBox");
  const mcpNewTokenInput = document.getElementById("mcpNewTokenInput");
  const mcpCopyTokenBtn = document.getElementById("mcpCopyTokenBtn");
  const mcpCopyJsonBtn = document.getElementById("mcpCopyJsonBtn");
  const mcpJsonPreview = document.getElementById("mcpJsonPreview");
  const mcpTokensList = document.getElementById("mcpTokensList");

  const historyCard = document.getElementById("historyCard");
  const refreshHistoryBtn = document.getElementById("refreshHistoryBtn");
  const historyEmpty = document.getElementById("historyEmpty");
  const historyList = document.getElementById("historyList");

  const infoBtn = document.getElementById("infoBtn");
  const infoDialog = document.getElementById("infoDialog");
  const closeDialogBtn = document.getElementById("closeDialogBtn");

  const toolHeading = document.getElementById("toolHeading");
  const toolSubheading = document.getElementById("toolSubheading");
  const TOOL_META = {
    convert: {
      title: "Convert files",
      sub: "Turn images, PDFs, and Word documents into another format cleanly.",
    },
    compress: {
      title: "Compress files",
      sub: "Shrink file sizes with balanced presets or an exact maximum limit.",
    },
    expand: {
      title: "Expand files",
      sub: "Upscale or match an exact required KB or MB size while staying readable.",
    },
    merge: {
      title: "Merge files",
      sub: "Combine multiple images, PDFs, or Word documents into one clean file.",
    },
    scan: {
      title: "Scan to PDF",
      sub: "Scan hard copies via camera, scanning machine, USB/Bluetooth, or folder import.",
    },
    markdown: {
      title: "Prepare Markdown",
      sub: "Convert PDF or Word documents into clean Markdown and see exact token savings.",
    },
  };

  const IS_LOCAL_HOST = ["127.0.0.1", "localhost", "::1"].includes(window.location.hostname);
  const BACKEND_MISSING_MSG = IS_LOCAL_HOST
    ? "The local processing service is not running. Start it with your launcher and keep the window open."
    : "Unable to reach the processing service right now. Please wait a moment and try again.";

  function authHeaders(extra = {}) {
    const h = { "X-Requested-With": "LocalFileStudio", ...extra };
    if (tabSessionId && tabSessionToken) {
      h["X-Session-Id"] = tabSessionId;
      h["X-Session-Token"] = tabSessionToken;
    }
    return h;
  }

  function showAuthError(msg) {
    authNoticeBox.classList.add("hidden");
    authErrorBox.textContent = msg;
    authErrorBox.classList.remove("hidden");
  }

  function showAuthNotice(msg) {
    authErrorBox.classList.add("hidden");
    authNoticeBox.textContent = msg;
    authNoticeBox.classList.remove("hidden");
  }

  function clearAuthAlerts() {
    authErrorBox.textContent = "";
    authErrorBox.classList.add("hidden");
    authNoticeBox.textContent = "";
    authNoticeBox.classList.add("hidden");
  }

  function switchAuthMode(target, shouldFocus = true) {
    const isReg = target === "register";
    if (authTabLogin && authTabRegister) {
      authTabLogin.classList.toggle("active", !isReg);
      authTabLogin.setAttribute("aria-selected", String(!isReg));
      authTabRegister.classList.toggle("active", isReg);
      authTabRegister.setAttribute("aria-selected", String(isReg));
    }
    if (authLoginView && authRegisterView) {
      authLoginView.classList.toggle("hidden", isReg);
      authRegisterView.classList.toggle("hidden", !isReg);
    }
    if (authHeroTitle) {
      authHeroTitle.textContent = isReg
        ? "Your calm, private document workspace"
        : "Welcome back to your quiet workspace";
    }
    if (authPanelHeading) {
      authPanelHeading.textContent = isReg ? "Create account" : "Sign in";
    }
    if (authPanelSub) {
      authPanelSub.textContent = isReg
        ? "Keep a 7-day log and re-download finished files for 24 hours."
        : "Pick up your 7-day activity log and finished files.";
    }
    if (shouldFocus) {
      if (isReg && regEmailInput) {
        regEmailInput.focus();
      } else if (!isReg && loginEmailInput) {
        loginEmailInput.focus();
      }
    }
  }

  function openVerifyBox(prefillEmail = "") {
    if (prefillEmail) verifyEmailInput.value = prefillEmail;
    verifyEmailBox.classList.remove("hidden");
  }

  function checkPasswordChecklist(pw, ruleNodes) {
    const val = pw || "";
    const lenOk = val.length >= 16;
    const upperOk = /[A-Z]/.test(val) || Array.from(val).some((c) => c.toUpperCase() !== c.toLowerCase() && c === c.toUpperCase());
    const lowerOk = /[a-z]/.test(val) || Array.from(val).some((c) => c.toUpperCase() !== c.toLowerCase() && c === c.toLowerCase());
    const digitOk = /\d/.test(val);
    const specialOk = Array.from(val).some((c) => !/[A-Za-z0-9\s]/.test(c));
    ruleNodes.len.classList.toggle("ok", lenOk);
    ruleNodes.upper.classList.toggle("ok", upperOk);
    ruleNodes.lower.classList.toggle("ok", lowerOk);
    ruleNodes.digit.classList.toggle("ok", digitOk);
    ruleNodes.special.classList.toggle("ok", specialOk);
    return lenOk && upperOk && lowerOk && digitOk && specialOk;
  }

  function bindPwToggle(btn, input) {
    btn.setAttribute("aria-pressed", "false");
    btn.addEventListener("click", () => {
      const show = input.type === "password";
      input.type = show ? "text" : "password";
      btn.textContent = show ? "Hide" : "Show";
      btn.setAttribute("aria-pressed", show ? "true" : "false");
      btn.setAttribute("aria-label", show ? "Hide password" : "Show password");
    });
  }

  function applyAuthUI(user) {
    const prevUserId = currentUser?.id || null;
    currentUser = user || null;
    const nextUserId = currentUser?.id || null;
    if (prevUserId !== nextUserId) {
      cachedUploadToken = "";
      cachedUploadTokenExp = 0;
    }
    if (currentUser) {
      if (prevUserId && prevUserId !== nextUserId) {
        document.querySelectorAll("dialog[open]").forEach((dlg) => {
          try { dlg.close(); } catch {}
        });
        filesQueue = [];
        vaultFilesQueue = [];
        clearScanPages();
        currentResultData = null;
        currentBundleUrl = null;
        resultsCard.classList.add("hidden");
        resultsList.replaceChildren();
        retentionBanner.classList.add("hidden");
        if (mdMetricsBox) mdMetricsBox.classList.add("hidden");
        if (mdPreviewCode) mdPreviewCode.textContent = "";
        lastMarkdownPreview = "";
        renderQueue();
      }
      sessionStorage.removeItem("lfc_guest");
      document.body.classList.remove("auth-active");
      authGateCard.classList.add("hidden");
      workspaceSection.classList.remove("hidden");
      accountBadge.textContent = currentUser.email;
      accountBadge.classList.add("signed-in");
      openAuthBtn.classList.add("hidden");
      jumpHistoryBtn.classList.remove("hidden");
      openChangePwBtn.classList.remove("hidden");
      if (open2faBtn) {
        open2faBtn.classList.remove("hidden");
        const tfaOn = Boolean(currentUser.two_factor_enabled);
        open2faBtn.textContent = tfaOn ? "2FA On" : "2FA";
        open2faBtn.classList.toggle("tfa-active", tfaOn);
      }
      if (openMcpBtn) openMcpBtn.classList.remove("hidden");
      logoutBtn.classList.remove("hidden");
      if (vaultSidebarGroup) vaultSidebarGroup.classList.remove("hidden");
      historyCard.classList.remove("hidden");
      wipeNowBtn.textContent = "Clear results";
      fetchHistory();
      if (window.LFCVault && typeof window.LFCVault.onAuthChange === "function") {
        window.LFCVault.onAuthChange(currentUser);
      }
      if (window.LFCBackup && typeof window.LFCBackup.onAuthChange === "function") {
        window.LFCBackup.onAuthChange(currentUser);
      }
    } else {
      const isGuestActive = sessionStorage.getItem("lfc_guest") === "1";
      accountBadge.textContent = "Guest";
      accountBadge.classList.remove("signed-in");
      openAuthBtn.classList.toggle("hidden", !isGuestActive);
      jumpHistoryBtn.classList.add("hidden");
      openChangePwBtn.classList.add("hidden");
      if (open2faBtn) {
        open2faBtn.classList.add("hidden");
        open2faBtn.classList.remove("tfa-active");
        open2faBtn.textContent = "2FA";
      }
      if (openMcpBtn) openMcpBtn.classList.add("hidden");
      logoutBtn.classList.add("hidden");
      if (vaultSidebarGroup) vaultSidebarGroup.classList.add("hidden");
      document.querySelectorAll("dialog[open]").forEach((dlg) => {
        try { dlg.close(); } catch {}
      });
      pendingTfaSetupChallengeId = "";
      if (tfaQrSetupBox) tfaQrSetupBox.classList.add("hidden");
      if (tfaQrImg) tfaQrImg.removeAttribute("src");
      if (tfaManualKey) {
        tfaManualKey.textContent = "";
        delete tfaManualKey.dataset.rawKey;
      }
      if (mcpNewTokenInput) mcpNewTokenInput.value = "";
      if (mcpJsonPreview) mcpJsonPreview.textContent = "";
      if (mcpNewTokenBox) mcpNewTokenBox.classList.add("hidden");
      if (mcpTokensList) mcpTokensList.replaceChildren();
      vaultFilesQueue = [];
      if (!isGuestActive) {
        filesQueue = [];
        clearScanPages();
        currentResultData = null;
        currentBundleUrl = null;
        resultsCard.classList.add("hidden");
        resultsList.replaceChildren();
        retentionBanner.classList.add("hidden");
        if (mdMetricsBox) mdMetricsBox.classList.add("hidden");
        if (mdPreviewCode) mdPreviewCode.textContent = "";
        lastMarkdownPreview = "";
        renderQueue();
      }
      if (mode === "vault") switchMode("convert");
      historyCard.classList.add("hidden");
      historyList.replaceChildren();
      wipeNowBtn.textContent = "Clear session";
      authGateCard.classList.toggle("hidden", isGuestActive);
      workspaceSection.classList.toggle("hidden", !isGuestActive);
      document.body.classList.toggle("auth-active", !isGuestActive);
      if (window.LFCVault && typeof window.LFCVault.onAuthChange === "function") {
        window.LFCVault.onAuthChange(null);
      }
      if (window.LFCBackup && typeof window.LFCBackup.onAuthChange === "function") {
        window.LFCBackup.onAuthChange(null);
      }
    }
  }

  function fmtDateTime(epochSec) {
    try {
      return new Date(epochSec * 1000).toLocaleString();
    } catch {
      return "";
    }
  }

  function fmtTimeRemaining(seconds) {
    const s = Math.max(0, Math.floor(seconds || 0));
    if (s <= 0) return "Expired";
    const d = Math.floor(s / 86400);
    const h = Math.floor((s % 86400) / 3600);
    const m = Math.floor((s % 3600) / 60);
    if (d > 0) return `${d}d ${h}h left`;
    if (h > 0) return `${h}h ${m}m left`;
    return `${Math.max(1, m)}m left`;
  }

  async function apiJson(url, options = {}) {
    const res = await fetch(url, {
      ...options,
      headers: {
        "Content-Type": "application/json",
        "X-Requested-With": "LocalFileStudio",
        ...(options.headers || {}),
      },
      cache: "no-store",
    });
    const data = await res.json().catch(() => ({}));
    return { res, data };
  }

  async function checkAuthStatus() {
    if (window.location.protocol === "file:") return;
    try {
      const { res, data } = await apiJson("/api/auth/status", { method: "GET", headers: { "Content-Type": "application/json" } });
      if (res.ok) {
        applyAuthUI(data.authenticated ? data.user : null);
      }
    } catch {}
  }

  async function handleEmailTokenInUrl() {
    const params = new URLSearchParams(window.location.search);
    const resetTok = params.get("reset_token");
    if (resetTok) {
      try {
        window.history.replaceState({}, "", window.location.pathname);
      } catch {}
      sessionStorage.removeItem("lfc_guest");
      authGateCard.classList.remove("hidden");
      switchAuthMode("login", false);
      pendingResetToken = resetTok;
      pendingResetGrant = "";
      pendingReset2faChallengeId = "";
      setResetPwUnlocked(false);
      if (forgotPwBox) forgotPwBox.classList.remove("hidden");
      if (resetSingleCodeWrap) resetSingleCodeWrap.classList.add("hidden");
      if (reset2faCodeWrap) reset2faCodeWrap.classList.add("hidden");
      showAuthNotice("Verifying your password reset link...");
      try {
        const { res, data } = await apiJson("/api/auth/verify-reset-code", {
          method: "POST",
          body: JSON.stringify({ token: resetTok }),
        });
        if (!res.ok || !data.reset_grant) {
          pendingResetToken = "";
          if (resetSingleCodeWrap) resetSingleCodeWrap.classList.remove("hidden");
          setResetPwUnlocked(false);
          showAuthError(data.error || "Reset link expired or invalid. Request a new reset email below.");
          return true;
        }
        pendingResetGrant = data.reset_grant;
        setResetPwUnlocked(true, "Reset link verified — enter a new 16+ character password below.");
        showAuthNotice("Reset link verified. Choose your new 16+ character password below.");
        setTimeout(() => resetNewPwInput?.focus(), 0);
      } catch {
        pendingResetToken = "";
        if (resetSingleCodeWrap) resetSingleCodeWrap.classList.remove("hidden");
        setResetPwUnlocked(false);
        showAuthError("Could not verify password reset link. Please try again.");
      }
      return true;
    }
    const token = params.get("verify_token");
    if (!token) return false;
    try {
      window.history.replaceState({}, "", window.location.pathname);
    } catch {}
    sessionStorage.removeItem("lfc_guest");
    authGateCard.classList.remove("hidden");
    switchAuthMode("register", false);
    showAuthNotice("Verifying your email address...");
    try {
      const { res, data } = await apiJson("/api/auth/verify", {
        method: "POST",
        body: JSON.stringify({ token }),
      });
      if (!res.ok) {
        openVerifyBox();
        showAuthError(data.error || "Verification link expired or invalid. Request a new code below.");
        return true;
      }
      applyAuthUI(data.user);
      clearAuthAlerts();
      if (data.user && data.user.two_factor_setup_pending) {
        openTwoFactorDialog().catch(() => {});
      }
      return true;
    } catch {
      openVerifyBox();
      showAuthError("Could not complete email verification.");
      return true;
    }
  }

  async function fetchHistory() {
    if (!currentUser) return;
    try {
      const res = await fetch("/api/history", {
        method: "GET",
        headers: { "X-Requested-With": "LocalFileStudio" },
        cache: "no-store",
      });
      if (res.status === 401) {
        applyAuthUI(null);
        return;
      }
      const data = await res.json().catch(() => ({}));
      if (!res.ok) return;
      renderHistory(data.tasks || []);
    } catch {}
  }

  function splitEditableName(filename) {
    const raw = String(filename || "file");
    const lower = raw.toLowerCase();
    if (lower.endsWith(".locked")) {
      const inner = raw.slice(0, -".locked".length);
      const dot = inner.lastIndexOf(".");
      if (dot > 0) {
        return { stem: inner.slice(0, dot), ext: `${inner.slice(dot)}.locked` };
      }
      return { stem: inner || "file", ext: ".locked" };
    }
    const dot = raw.lastIndexOf(".");
    if (dot > 0) {
      return { stem: raw.slice(0, dot), ext: raw.slice(dot) };
    }
    return { stem: raw, ext: "" };
  }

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
    if (!tabSessionId || !tabSessionToken) {
      throw new Error("Session expired or wiped. Re-run the task to edit this file.");
    }
    const res = await fetch(directUrl(path), {
      method: "POST",
      headers: authHeaders({ "Content-Type": "application/json" }),
      body: JSON.stringify(payload),
      cache: "no-store",
    });
    const data = await res.json().catch(() => ({}));
    return { res, data };
  }

  async function historyFilePost(fileId, action, payload) {
    const res = await fetch(`/api/history/files/${encodeURIComponent(fileId)}/${action}`, {
      method: "POST",
      headers: {
        "X-Requested-With": "LocalFileStudio",
        "Content-Type": "application/json",
      },
      body: JSON.stringify(payload),
      cache: "no-store",
    });
    const data = await res.json().catch(() => ({}));
    return { res, data };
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

  if (flPwToggle && flPasswordInput) bindPwToggle(flPwToggle, flPasswordInput);
  if (ufPwToggle && ufPasswordInput) bindPwToggle(ufPwToggle, ufPasswordInput);
  if (flCloseBtn && fileLockDialog) {
    flCloseBtn.addEventListener("click", () => fileLockDialog.close());
  }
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
  if (ufCloseBtn && unlockFileDialog) {
    ufCloseBtn.addEventListener("click", () => unlockFileDialog.close());
  }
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
        const res = await fetch(directUrl("/api/session/unlock-upload"), {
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
        if (isAndroidApp()) {
          await sendBlobToAndroid("save", blob, dlName, "");
        } else {
          const objUrl = URL.createObjectURL(blob);
          const a = document.createElement("a");
          a.href = objUrl;
          a.download = dlName;
          a.rel = "noopener";
          document.body.appendChild(a);
          a.click();
          a.remove();
          setTimeout(() => URL.revokeObjectURL(objUrl), 10000);
        }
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

  function renderHistory(tasks) {
    historyList.replaceChildren();
    historyEmpty.classList.toggle("hidden", tasks.length > 0);
    tasks.forEach((task) => {
      const li = document.createElement("li");
      li.className = "history-item";

      const head = document.createElement("div");
      head.className = "history-item-head";

      const left = document.createElement("div");
      const titleRow = document.createElement("div");
      titleRow.className = "history-title-row";

      const titleEl = document.createElement("span");
      titleEl.className = "history-title";
      titleEl.textContent = task.job_title;

      const modeChip = document.createElement("span");
      modeChip.className = "mode-chip";
      modeChip.textContent = task.mode;

      titleRow.appendChild(titleEl);
      titleRow.appendChild(modeChip);

      const meta = document.createElement("div");
      meta.className = "history-meta";
      meta.textContent = `${fmtDateTime(task.created_at)} • ${task.summary} • History expires ${fmtDateTime(task.expires_at)}`;

      left.appendChild(titleRow);
      left.appendChild(meta);

      const rightBtns = document.createElement("div");
      rightBtns.className = "history-file-actions";
      if (task.bundle_url) {
        const zipBtn = document.createElement("button");
        zipBtn.type = "button";
        zipBtn.className = "bundle-btn";
        zipBtn.textContent = "Download All (.zip)";
        zipBtn.addEventListener("click", () => {
          downloadProtectedFile(task.bundle_url, `${task.job_title || "task_files"}.zip`, zipBtn);
        });
        rightBtns.appendChild(zipBtn);
      }
      const delTaskBtn = document.createElement("button");
      delTaskBtn.type = "button";
      delTaskBtn.className = "del-small-btn";
      delTaskBtn.textContent = "Delete History";
      delTaskBtn.addEventListener("click", async () => {
        const res = await fetch(`/api/history/tasks/${encodeURIComponent(task.task_id)}`, {
          method: "DELETE",
          headers: { "X-Requested-With": "LocalFileStudio" },
          cache: "no-store",
        });
        if (res.ok) fetchHistory();
      });
      rightBtns.appendChild(delTaskBtn);

      head.appendChild(left);
      head.appendChild(rightBtns);
      li.appendChild(head);

      const ioBox = document.createElement("div");
      ioBox.className = "history-io";

      const inLine = document.createElement("div");
      const inLbl = document.createElement("span");
      inLbl.className = "history-io-label";
      inLbl.textContent = "Uploaded filenames (not stored): ";
      inLine.appendChild(inLbl);
      inLine.appendChild(document.createTextNode((task.input_filenames || []).join(", ") || "—"));

      const outLine = document.createElement("div");
      const outLbl = document.createElement("span");
      outLbl.className = "history-io-label";
      outLbl.textContent = "Created / modified filenames: ";
      outLine.appendChild(outLbl);
      outLine.appendChild(document.createTextNode((task.output_filenames || []).join(", ") || "—"));

      ioBox.appendChild(inLine);
      ioBox.appendChild(outLine);
      li.appendChild(ioBox);

      const filesUl = document.createElement("ul");
      filesUl.className = "history-files";
      const retainedByName = new Map((task.files || []).map((f) => [f.output_filename, f]));
      const outNames = task.output_filenames && task.output_filenames.length > 0
        ? task.output_filenames
        : (task.files || []).map((f) => f.output_filename);

      outNames.forEach((fname) => {
        const rf = retainedByName.get(fname);
        const fRow = document.createElement("li");
        fRow.className = "history-file-row";

        const fInfo = document.createElement("div");
        fInfo.className = "result-info";
        const fTitleLine = document.createElement("div");
        const fNameEl = document.createElement("strong");
        fNameEl.textContent = fname;
        fTitleLine.appendChild(fNameEl);
        if (rf && rf.is_locked) {
          const lockBadge = document.createElement("span");
          lockBadge.className = "locked-badge";
          lockBadge.textContent = "Locked";
          fTitleLine.appendChild(lockBadge);
        }
        fInfo.appendChild(fTitleLine);

        if (rf) {
          const ttlBadge = document.createElement("span");
          ttlBadge.className = "ttl-badge";
          ttlBadge.textContent = `Available · ${fmtTimeRemaining(rf.seconds_remaining)}`;
          fTitleLine.appendChild(ttlBadge);

          const sub = document.createElement("div");
          sub.className = "result-sub";
          sub.textContent = `${fmtBytes(rf.original_bytes)} -> ${fmtBytes(rf.output_bytes)} • ${rf.note}`;
          fInfo.appendChild(sub);

          const fActs = document.createElement("div");
          fActs.className = "history-file-actions";

          const renameBtn = document.createElement("button");
          renameBtn.type = "button";
          renameBtn.className = "ghost-dark-btn";
          renameBtn.textContent = "Rename";
          renameBtn.addEventListener("click", () => {
            if (fInfo.querySelector(".rename-inline-form")) return;
            fTitleLine.classList.add("hidden");
            const form = buildInlineRenameForm(
              rf.output_filename,
              async (fullNewName) => {
                const { res, data } = await historyFilePost(rf.file_id, "rename", { name: fullNewName });
                if (!res.ok) throw new Error(data.error || "Could not rename file.");
                showResultsNotice(`Renamed to "${data.output_filename}".`);
                fetchHistory();
              },
              () => {
                form.remove();
                fTitleLine.classList.remove("hidden");
              }
            );
            fInfo.insertBefore(form, sub);
          });

          const lockBtn = document.createElement("button");
          lockBtn.type = "button";
          lockBtn.className = "lock-btn";
          lockBtn.textContent = rf.is_locked ? "Unlock" : "Set password";
          lockBtn.addEventListener("click", () => {
            openFileLockDialog({
              mode: rf.is_locked ? "unlock" : "lock",
              filename: rf.output_filename,
              onSubmit: async (pw) => {
                const action = rf.is_locked ? "unlock" : "lock";
                const { res, data } = await historyFilePost(rf.file_id, action, { password: pw });
                if (!res.ok) throw new Error(data.error || `Could not ${action} file.`);
                showResultsNotice(
                  action === "lock"
                    ? `Password-locked "${data.output_filename}".`
                    : `Unlocked "${data.output_filename}".`
                );
                fetchHistory();
              },
            });
          });

          const shareBtn = document.createElement("button");
          shareBtn.type = "button";
          shareBtn.className = "share-btn";
          shareBtn.textContent = "Share";
          shareBtn.addEventListener("click", () => openShareDialog({
            fileId: rf.file_id,
            filename: rf.output_filename,
            outputBytes: rf.output_bytes,
            downloadUrl: rf.download_url,
            isHistoryUrl: true,
          }));

          const dlBtn = document.createElement("button");
          dlBtn.type = "button";
          dlBtn.className = "dl-btn";
          dlBtn.textContent = "Download";
          dlBtn.addEventListener("click", () => downloadProtectedFile(rf.download_url, rf.output_filename, dlBtn));

          const delBtn = document.createElement("button");
          delBtn.type = "button";
          delBtn.className = "del-small-btn";
          delBtn.textContent = "Delete";
          delBtn.addEventListener("click", async () => {
            const res = await fetch(`/api/history/files/${encodeURIComponent(rf.file_id)}`, {
              method: "DELETE",
              headers: { "X-Requested-With": "LocalFileStudio" },
              cache: "no-store",
            });
            if (res.ok) fetchHistory();
          });

          const saveVaultBtn = document.createElement("button");
          saveVaultBtn.type = "button";
          saveVaultBtn.className = "ghost-dark-btn";
          saveVaultBtn.textContent = "Save to Vault";
          saveVaultBtn.addEventListener("click", () => {
            if (window.LFCVault) window.LFCVault.openSaveDialog(rf.file_id, rf.output_filename);
          });

          fActs.appendChild(renameBtn);
          fActs.appendChild(lockBtn);
          fActs.appendChild(saveVaultBtn);
          fActs.appendChild(shareBtn);
          fActs.appendChild(dlBtn);
          fActs.appendChild(delBtn);
          fRow.appendChild(fInfo);
          fRow.appendChild(fActs);
        } else {
          const expBadge = document.createElement("span");
          expBadge.className = "ttl-badge expired";
          expBadge.textContent = "Download expired (>24h) or not retained";
          fInfo.appendChild(expBadge);
          fRow.appendChild(fInfo);
        }

        filesUl.appendChild(fRow);
      });

      li.appendChild(filesUl);
      historyList.appendChild(li);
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
      try {
        ws.close(1000, "ticket_closed");
      } catch {}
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
          if (ws.readyState === WebSocket.OPEN) {
            ws.send(JSON.stringify({ type: "ping" }));
          }
        }, 18000);
      });
      ws.addEventListener("message", (ev) => {
        try {
          const msg = JSON.parse(ev.data);
          if (msg.type === "ping" && ws.readyState === WebSocket.OPEN) {
            ws.send(JSON.stringify({ type: "pong" }));
          }
        } catch {}
      });
      ws.addEventListener("close", () => {
        if (ticketWs === ws) {
          if (wsPingTimer) {
            clearInterval(wsPingTimer);
            wsPingTimer = null;
          }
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
      const res = await fetch(directUrl("/api/session"), {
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
      const res = await fetch(directUrl("/api/session/ping"), {
        method: "POST",
        headers: authHeaders(),
        cache: "no-store",
      });
      if (res.status === 401) {
        const hadResults = !resultsCard.classList.contains("hidden");
        tabSessionId = null;
        tabSessionToken = null;
        closeTicketWebSocket();
        if (hadResults && !currentUser) {
          showError("Your temporary guest session expired for privacy. Re-process your files to download again.");
        }
      } else if (res.ok) {
        connectTicketWebSocket();
      }
    } catch {
      // ignore transient network check
    }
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
    let beaconSent = false;
    try {
      if (navigator.sendBeacon) {
        const blob = new Blob([JSON.stringify({ session_id: sid, session_token: tok })], {
          type: DIRECT_BACKEND ? "text/plain" : "application/json",
        });
        beaconSent = navigator.sendBeacon(directUrl("/api/session/wipe"), blob);
      }
    } catch {}
    if (!beaconSent) {
      try {
        fetch(directUrl("/api/session/wipe"), {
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
    }
  }

  async function wipeAllNow() {
    currentResultData = null;
    clearResultsNotice();
    clearScanPages();
    if (currentUser) {
      filesQueue = [];
      vaultFilesQueue = [];
      currentBundleUrl = null;
      fileInput.value = "";
      resultsCard.classList.add("hidden");
      resultsList.replaceChildren();
      retentionBanner.classList.add("hidden");
      if (mdMetricsBox) mdMetricsBox.classList.add("hidden");
      if (mdPreviewCode) mdPreviewCode.textContent = "";
      lastMarkdownPreview = "";
      clearError();
      renderQueue();
      return;
    }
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
    retentionBanner.classList.add("hidden");
    if (mdMetricsBox) mdMetricsBox.classList.add("hidden");
    if (mdPreviewCode) mdPreviewCode.textContent = "";
    lastMarkdownPreview = "";
    clearError();
    renderQueue();
    if (sid && tok) {
      try {
        await fetch(directUrl("/api/session/wipe"), {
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

  function isAndroidApp() {
    return Boolean(window.FileLockAndroid && typeof window.FileLockAndroid.beginTransfer === "function");
  }

  function arrayBufferToBase64(buf) {
    const bytes = new Uint8Array(buf);
    const step = 0x8000;
    let bin = "";
    for (let i = 0; i < bytes.length; i += step) {
      bin += String.fromCharCode.apply(null, bytes.subarray(i, i + step));
    }
    return btoa(bin);
  }

  function readBlobSliceAsArrayBuffer(blob) {
    return new Promise((resolve, reject) => {
      const reader = new FileReader();
      reader.onload = () => resolve(reader.result);
      reader.onerror = () => reject(reader.error || new Error("Could not read file chunk."));
      reader.readAsArrayBuffer(blob);
    });
  }

  async function sendBlobToAndroid(actionMode, blob, filename, extraText = "") {
    if (!isAndroidApp()) return false;
    const bridge = window.FileLockAndroid;
    const transferId = bridge.beginTransfer(
      actionMode || "save",
      filename || "download",
      blob?.type || "application/octet-stream",
      extraText || ""
    );
    if (!transferId) {
      throw new Error("Could not start Android file transfer.");
    }
    const chunkSize = 192 * 1024;
    try {
      for (let offset = 0; offset < blob.size; offset += chunkSize) {
        const buf = await readBlobSliceAsArrayBuffer(blob.slice(offset, offset + chunkSize));
        const ok = bridge.appendTransferChunk(transferId, arrayBufferToBase64(buf));
        if (!ok) {
          throw new Error("Android file transfer interrupted.");
        }
      }
      if (!bridge.finishTransfer(transferId)) {
        throw new Error("Android could not finalize the file.");
      }
      return true;
    } catch (err) {
      try {
        bridge.cancelTransfer(transferId);
      } catch {}
      throw err;
    }
  }

  if (isAndroidApp()) {
    document.documentElement.classList.add("is-android-app");
  }

  window.FileLockAndroidHooks = {
    handleBack: () => {
      const openDialogs = Array.from(document.querySelectorAll("dialog[open]"));
      if (openDialogs.length > 0) {
        const top = openDialogs[openDialogs.length - 1];
        try {
          top.close();
          return true;
        } catch {}
      }
      return false;
    },
  };

  async function downloadProtectedFile(url, filename, btnEl) {
    if (!url) return false;
    const origText = btnEl ? btnEl.textContent : "";
    if (btnEl) {
      btnEl.disabled = true;
      btnEl.textContent = "Preparing...";
    }
    try {
      const isSameOriginCookieUrl = url.startsWith("/api/history/") || url.startsWith("/api/vault/");
      const targetUrl = isSameOriginCookieUrl ? url : directUrl(url);
      if (!isSameOriginCookieUrl && (!tabSessionId || !tabSessionToken)) {
        throw new Error("Session expired or wiped for privacy. Re-process files to download.");
      }
      const res = await fetch(targetUrl, {
        method: "GET",
        headers: isSameOriginCookieUrl ? { "X-Requested-With": "LocalFileStudio" } : authHeaders(),
        cache: "no-store",
      });
      if (!res.ok) {
        const errData = await res.json().catch(() => ({}));
        throw new Error(errData.error || `Download blocked (${res.status}).`);
      }
      const blob = await res.blob();
      if (isAndroidApp()) {
        await sendBlobToAndroid("save", blob, filename, "");
        return true;
      }
      const objUrl = URL.createObjectURL(blob);
      const a = document.createElement("a");
      a.href = objUrl;
      a.download = filename;
      a.rel = "noopener";
      document.body.appendChild(a);
      a.click();
      a.remove();
      setTimeout(() => URL.revokeObjectURL(objUrl), 10000);
      return true;
    } catch (err) {
      showError(err?.message || "Failed to download decrypted file.");
      return false;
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
      await res.json().catch(() => ({}));
      if (errorBox.textContent === BACKEND_MISSING_MSG) clearError();
      const guestActive = sessionStorage.getItem("lfc_guest") === "1";
      if (currentUser || guestActive) {
        await ensureSession();
      }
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
    const combinedNames = [...filesQueue, ...vaultFilesQueue];
    const exts = combinedNames.map((f) => getExt(f.name));
    const allImages = combinedNames.length > 1 && exts.every((e) => IMAGE_EXTS.has(e));
    const hasImages = combinedNames.length === 0 || exts.some((e) => IMAGE_EXTS.has(e));
    const hasDocsOrPdf = combinedNames.length === 0 || exts.some((e) => e === "pdf" || e === "doc" || e === "docx");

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

    const hasPdf = combinedNames.length === 0 || exts.includes("pdf");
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

  function totalQueuedCount() {
    return filesQueue.length + vaultFilesQueue.length;
  }

  function renderQueue() {
    fileList.innerHTML = "";
    const total = totalQueuedCount();
    fileQueueWrap.classList.toggle("hidden", total === 0);
    queueCount.textContent = `${total} file${total === 1 ? "" : "s"} selected`;

    const vaultLis = [];
    const localLis = [];

    vaultFilesQueue.forEach((vf, idx) => {
      const ext = getExt(vf.name);
      const li = document.createElement("li");
      li.className = "file-item from-vault";

      const meta = document.createElement("div");
      meta.className = "file-meta";

      const badge = document.createElement("span");
      badge.className = `ext-badge ${ext}`;
      badge.textContent = ext || "?";

      const nameSpan = document.createElement("span");
      nameSpan.className = "file-name";
      nameSpan.textContent = vf.name;

      const vaultPill = document.createElement("span");
      vaultPill.className = "vault-origin-pill";
      vaultPill.textContent = "Vault";

      meta.appendChild(badge);
      meta.appendChild(nameSpan);
      meta.appendChild(vaultPill);

      const right = document.createElement("div");
      right.className = "file-right";
      const sizeSpan = document.createElement("span");
      sizeSpan.className = "file-size";
      sizeSpan.textContent = fmtBytes(vf.size || 0);
      right.appendChild(sizeSpan);

      if (vaultFilesQueue.length > 1) {
        const upBtn = document.createElement("button");
        upBtn.type = "button";
        upBtn.className = "order-btn";
        upBtn.title = "Move up";
        upBtn.textContent = "↑";
        upBtn.disabled = idx === 0;
        upBtn.addEventListener("click", () => {
          [vaultFilesQueue[idx - 1], vaultFilesQueue[idx]] = [vaultFilesQueue[idx], vaultFilesQueue[idx - 1]];
          renderQueue();
        });
        const dnBtn = document.createElement("button");
        dnBtn.type = "button";
        dnBtn.className = "order-btn";
        dnBtn.title = "Move down";
        dnBtn.textContent = "↓";
        dnBtn.disabled = idx === vaultFilesQueue.length - 1;
        dnBtn.addEventListener("click", () => {
          [vaultFilesQueue[idx + 1], vaultFilesQueue[idx]] = [vaultFilesQueue[idx], vaultFilesQueue[idx + 1]];
          renderQueue();
        });
        right.appendChild(upBtn);
        right.appendChild(dnBtn);
      }

      const rem = document.createElement("button");
      rem.type = "button";
      rem.className = "remove-btn";
      rem.title = "Remove Vault file";
      rem.textContent = "×";
      rem.addEventListener("click", () => {
        vaultFilesQueue.splice(idx, 1);
        renderQueue();
      });
      right.appendChild(rem);
      li.appendChild(meta);
      li.appendChild(right);
      vaultLis.push(li);
    });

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
      localLis.push(li);
    });

    // Append local uploads before Vault files to match backend merge/processing order
    localLis.forEach((li) => fileList.appendChild(li));
    vaultLis.forEach((li) => fileList.appendChild(li));

    updateContextualOptions();
    updateRunButton();
  }

  function stopScanCamera() {
    if (scanStream) {
      try {
        scanStream.getTracks().forEach((t) => t.stop());
      } catch {}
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
      scanPages.push({
        file: f,
        url,
        rotation: 0,
        source: (entry && entry.source) || "Imported",
        kind,
      });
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
      if (p.url) {
        try { URL.revokeObjectURL(p.url); } catch {}
      }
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
        extBadge.textContent = (pg.kind === "pdf" ? "PDF" : pg.kind === "tiff" ? "TIFF" : getExt(pg.file.name).toUpperCase() || "FILE");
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
        if (pg.url) {
          try { URL.revokeObjectURL(pg.url); } catch {}
        }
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
    const qCount = totalQueuedCount();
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
    vaultFilesQueue = [];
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

  function switchMode(nextMode) {
    mode = nextMode;
    const allTabs = document.querySelectorAll(".tab-btn");
    allTabs.forEach((b) => {
      const active = b.dataset.mode === mode;
      b.classList.toggle("active", active);
      b.setAttribute("aria-selected", active ? "true" : "false");
    });
    const isVault = mode === "vault";
    const isBackup = mode === "backup";
    const isDownloads = mode === "downloads";
    if (toolsWorkspaceMain) toolsWorkspaceMain.classList.toggle("hidden", isVault || isBackup || isDownloads);
    if (vaultWorkspaceMain) vaultWorkspaceMain.classList.toggle("hidden", !isVault);
    if (backupWorkspaceMain) backupWorkspaceMain.classList.toggle("hidden", !isBackup);
    if (downloadsWorkspaceMain) downloadsWorkspaceMain.classList.toggle("hidden", !isDownloads);
    if (isVault) {
      stopScanCamera();
      if (window.LFCVault && typeof window.LFCVault.refresh === "function") {
        window.LFCVault.refresh();
      }
      return;
    }
    if (isBackup || isDownloads) {
      stopScanCamera();
      if (window.LFCBackup && typeof window.LFCBackup.onModeChange === "function") {
        window.LFCBackup.onModeChange(mode);
      }
      return;
    }
    convertPanel.classList.toggle("hidden", mode !== "convert");
    compressPanel.classList.toggle("hidden", mode !== "compress");
    expandPanel.classList.toggle("hidden", mode !== "expand");
    mergePanel.classList.toggle("hidden", mode !== "merge");
    if (scanPanel) scanPanel.classList.toggle("hidden", mode !== "scan");
    if (markdownPanel) markdownPanel.classList.toggle("hidden", mode !== "markdown");
    dropZone.classList.toggle("hidden", mode === "scan");
    fileQueueWrap.classList.toggle("hidden", mode === "scan" || totalQueuedCount() === 0);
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

  function clearShareAlerts() {
    if (shareNoticeBox) { shareNoticeBox.textContent = ""; shareNoticeBox.classList.add("hidden"); }
    if (shareErrorBox) { shareErrorBox.textContent = ""; shareErrorBox.classList.add("hidden"); }
  }

  function showShareNotice(msg, actions = []) {
    clearShareAlerts();
    shareNoticeBox.appendChild(document.createTextNode(msg));
    if (actions && actions.length > 0) {
      const bar = document.createElement("div");
      bar.style.cssText = "display:flex;flex-wrap:wrap;gap:8px;margin-top:8px;";
      actions.forEach((act) => {
        if (act.href) {
          const a = document.createElement("a");
          a.href = act.href;
          if (!act.sameTab) {
            a.target = "_blank";
            a.rel = "noopener noreferrer";
          }
          a.className = "ghost-dark-btn";
          a.textContent = act.label;
          bar.appendChild(a);
        } else if (typeof act.onClick === "function") {
          const btn = document.createElement("button");
          btn.type = "button";
          btn.className = "ghost-dark-btn";
          btn.textContent = act.label;
          btn.addEventListener("click", act.onClick);
          bar.appendChild(btn);
        }
      });
      shareNoticeBox.appendChild(bar);
    }
    shareNoticeBox.classList.remove("hidden");
  }

  function showShareError(msg) {
    clearShareAlerts();
    shareErrorBox.textContent = msg;
    shareErrorBox.classList.remove("hidden");
  }

  function openShareDialog(target) {
    if (!currentUser) {
      showError("Sign in to share files via WhatsApp, email, or Bluetooth.");
      return;
    }
    activeShareTarget = { ...target, shareId: null, shareUrl: "", preparedFile: null, linkPromise: null };
    shareFileName.textContent = target.filename;
    shareFileMeta.textContent = `${fmtBytes(target.outputBytes || 0)} · Private expiring link`;
    shareLinkInput.value = "";
    if (shareEmailInput) shareEmailInput.value = "";
    shareEmailNoteInput.value = "";
    shareCopyLinkBtn.classList.add("hidden");
    shareRevokeBtn.classList.add("hidden");
    clearShareAlerts();
    shareDialog.showModal();
    // Pre-create expiring link right away so WhatsApp / Gmail / Copy work synchronously inside the click gesture
    ensureShareLink().catch(() => {});
  }

  async function ensureShareLink() {
    if (!activeShareTarget || !activeShareTarget.fileId) {
      throw new Error("This file is not available for link sharing.");
    }
    if (activeShareTarget.shareUrl) return activeShareTarget.shareUrl;
    if (activeShareTarget.linkPromise) return activeShareTarget.linkPromise;
    const snap = activeShareTarget;
    const endpoint = snap.isVaultFile ? "/api/vault/share/link" : "/api/share/link";
    snap.linkPromise = (async () => {
      try {
        const { res, data } = await apiJson(endpoint, {
          method: "POST",
          body: JSON.stringify({ file_id: snap.fileId, ttl_hours: 24 }),
        });
        if (!res.ok) throw new Error(data.error || "Could not create share link.");
        if (activeShareTarget === snap) {
          snap.shareId = data.share_id;
          snap.shareUrl = data.share_url;
          shareLinkInput.value = data.share_url;
          shareCopyLinkBtn.classList.remove("hidden");
          shareRevokeBtn.classList.remove("hidden");
        }
        return data.share_url;
      } finally {
        snap.linkPromise = null;
      }
    })();
    return snap.linkPromise;
  }

  async function fetchShareFileObject() {
    const snap = activeShareTarget;
    if (!snap) return null;
    if (snap.preparedFile) return snap.preparedFile;
    const targetUrl = snap.isHistoryUrl ? snap.downloadUrl : directUrl(snap.downloadUrl);
    const res = await fetch(targetUrl, {
      method: "GET",
      headers: snap.isHistoryUrl ? { "X-Requested-With": "LocalFileStudio" } : authHeaders(),
      cache: "no-store",
    });
    if (!res.ok) throw new Error("Could not prepare the file for sharing.");
    const blob = await res.blob();
    const fileObj = new File([blob], snap.filename, { type: blob.type || "application/octet-stream" });
    snap.preparedFile = fileObj;
    return fileObj;
  }

  async function tryNativeFileShare(fallbackFn, channelLabel) {
    if (!activeShareTarget) return;
    clearShareAlerts();
    const canWebShare = Boolean(navigator.share && navigator.canShare);

    // Only call navigator.share synchronously if the File object is already cached in memory
    // (awaiting a network fetch expires transient user activation -> NotAllowedError / "Permission denied"!).
    if (canWebShare && activeShareTarget.preparedFile) {
      const f = activeShareTarget.preparedFile;
      if (navigator.canShare({ files: [f] })) {
        try {
          await navigator.share({
            files: [f],
            title: activeShareTarget.filename,
            text: `Shared via File Studio: ${activeShareTarget.filename}`,
          });
          showShareNotice(`Opened share sheet for ${channelLabel}.`);
          return;
        } catch (err) {
          if (err && err.name === "AbortError") return;
          // Any permission/gesture error falls through cleanly to fallback links instead of failing!
        }
      }
    }

    await fallbackFn();
  }

  if (closeShareBtn) closeShareBtn.addEventListener("click", () => shareDialog.close());

  if (shareCreateLinkBtn) {
    shareCreateLinkBtn.addEventListener("click", async () => {
      try {
        await ensureShareLink();
        showShareNotice("Private share link ready. Anyone with the link can download until it expires or you revoke it.");
      } catch (err) {
        showShareError(err?.message || "Could not create share link.");
      }
    });
  }

  if (shareCopyLinkBtn) {
    shareCopyLinkBtn.addEventListener("click", async () => {
      if (!activeShareTarget?.shareUrl) return;
      try {
        await navigator.clipboard.writeText(activeShareTarget.shareUrl);
        showShareNotice("Share link copied to clipboard.");
      } catch {
        try {
          shareLinkInput.focus();
          shareLinkInput.select();
          document.execCommand("copy");
          showShareNotice("Share link copied.");
        } catch {
          showShareError("Select the link box above and press Ctrl+C to copy.");
        }
      }
    });
  }

  if (shareRevokeBtn) {
    shareRevokeBtn.addEventListener("click", async () => {
      if (!activeShareTarget?.shareId) return;
      try {
        const revokePath = activeShareTarget.isVaultFile
          ? `/api/vault/share/link/${encodeURIComponent(activeShareTarget.shareId)}`
          : `/api/share/link/${encodeURIComponent(activeShareTarget.shareId)}`;
        const { res, data } = await apiJson(revokePath, {
          method: "DELETE",
        });
        if (!res.ok) throw new Error(data.error || "Could not revoke share link.");
        activeShareTarget.shareId = null;
        activeShareTarget.shareUrl = "";
        shareLinkInput.value = "";
        shareCopyLinkBtn.classList.add("hidden");
        shareRevokeBtn.classList.add("hidden");
        showShareNotice("Share link revoked. It can no longer be used.");
      } catch (err) {
        showShareError(err?.message || "Could not revoke share link.");
      }
    });
  }

  if (shareWhatsAppBtn) {
    shareWhatsAppBtn.addEventListener("click", async () => {
      if (!activeShareTarget) return;
      clearShareAlerts();
      const buildWaUrl = (link) => `https://wa.me/?text=${encodeURIComponent(`File Studio: ${activeShareTarget.filename}\n${link}`)}`;
      // Fast synchronous path if shareUrl is already pre-created (never blocked by popup blocker!)
      if (activeShareTarget.shareUrl) {
        const waUrl = buildWaUrl(activeShareTarget.shareUrl);
        window.open(waUrl, "_blank", "noopener,noreferrer");
        showShareNotice("Opening WhatsApp with your private expiring link. If blocked by the browser, tap below:", [
          { label: "Open WhatsApp", href: waUrl },
        ]);
        return;
      }
      try {
        const link = await ensureShareLink();
        const waUrl = buildWaUrl(link);
        const pop = window.open(waUrl, "_blank", "noopener,noreferrer");
        showShareNotice(
          pop
            ? "Opened WhatsApp with your private expiring download link."
            : "Link ready! Your browser blocked the auto-popup — tap below to open WhatsApp:",
          [{ label: "Open WhatsApp", href: waUrl }]
        );
      } catch (err) {
        showShareError(err?.message || "Could not prepare WhatsApp link.");
      }
    });
  }

  if (shareBluetoothBtn) {
    shareBluetoothBtn.addEventListener("click", () =>
      tryNativeFileShare(async () => {
        if (!activeShareTarget) return;
        if (isAndroidApp()) {
          showShareNotice("Preparing file for Android share sheet…");
          try {
            const f = await fetchShareFileObject();
            await sendBlobToAndroid(
              "share",
              f,
              activeShareTarget.filename,
              `Shared via file-lock: ${activeShareTarget.filename}`
            );
            showShareNotice("Opened Android share sheet (Bluetooth, Quick Share, WhatsApp, Gmail & more).");
            return;
          } catch (err) {
            showShareError(err?.message || "Could not open Android share sheet.");
            return;
          }
        }
        const canWebShare = Boolean(navigator.share && navigator.canShare);
        const snapTarget = activeShareTarget;
        if (canWebShare) {
          showShareNotice("Preparing file for your device share sheet…");
          try {
            const f = await fetchShareFileObject();
            if (activeShareTarget !== snapTarget) return;
            if (f && navigator.canShare({ files: [f] })) {
              showShareNotice("File ready! Tap below to open your device's Bluetooth / Nearby share sheet:", [
                {
                  label: "Open share sheet",
                  onClick: async () => {
                    try {
                      await navigator.share({
                        files: [f],
                        title: snapTarget.filename,
                        text: `Shared via File Studio: ${snapTarget.filename}`,
                      });
                      showShareNotice("Opened share sheet.");
                    } catch (err) {
                      if (err && err.name === "AbortError") return;
                      showShareError("Your browser denied the share sheet. Downloading the file instead.");
                      await downloadProtectedFile(snapTarget.downloadUrl, snapTarget.filename, null);
                    }
                  },
                },
              ]);
              return;
            }
          } catch {}
        }
        const okDl = await downloadProtectedFile(
          snapTarget.downloadUrl,
          snapTarget.filename,
          null
        );
        if (!okDl) {
          showShareError("Could not download file for Bluetooth sharing. Try again.");
          return;
        }
        showShareNotice("This browser doesn't expose Bluetooth directly. The file was downloaded so you can send it with Nearby Sharing, AirDrop, or Bluetooth.");
      }, "Bluetooth / Nearby")
    );
  }

  if (shareEmailAppBtn) {
    shareEmailAppBtn.addEventListener("click", async () => {
      if (!activeShareTarget) return;
      clearShareAlerts();
      const buildLinks = (link) => {
        const subj = `Shared file: ${activeShareTarget.filename}`;
        const body = `Here is the file "${activeShareTarget.filename}" (private expiring link):\n${link}`;
        return {
          gmailUrl: `https://mail.google.com/mail/?view=cm&fs=1&su=${encodeURIComponent(subj)}&body=${encodeURIComponent(body)}`,
          mailtoUrl: `mailto:?subject=${encodeURIComponent(subj)}&body=${encodeURIComponent(body)}`,
        };
      };
      // Fast synchronous path if shareUrl is already pre-created (works cleanly without popup/gesture denial!)
      if (activeShareTarget.shareUrl) {
        const { gmailUrl, mailtoUrl } = buildLinks(activeShareTarget.shareUrl);
        window.open(gmailUrl, "_blank", "noopener,noreferrer");
        showShareNotice("Link ready! Choose Gmail or your default mail app below:", [
          { label: "Open Gmail", href: gmailUrl },
          { label: "Open Mail app", href: mailtoUrl, sameTab: true },
        ]);
        return;
      }
      try {
        const link = await ensureShareLink();
        const { gmailUrl, mailtoUrl } = buildLinks(link);
        const pop = window.open(gmailUrl, "_blank", "noopener,noreferrer");
        showShareNotice(
          pop
            ? "Opened Gmail compose with your private expiring link. You can also use your default mail app:"
            : "Link ready! Choose Gmail or your default mail app below:",
          [
            { label: "Open Gmail", href: gmailUrl },
            { label: "Open Mail app", href: mailtoUrl, sameTab: true },
          ]
        );
      } catch (err) {
        showShareError(err?.message || "Could not prepare email link.");
      }
    });
  }

  if (shareDigiLockerBtn) {
    const DIGILOCKER_URL = "https://www.digilocker.gov.in/";
    const DIGILOCKER_MAX_BYTES = 10 * 1024 * 1024;
    const DIGILOCKER_ALLOWED_EXTS = new Set(["pdf", "jpg", "jpeg", "png"]);

    shareDigiLockerBtn.addEventListener("click", async () => {
      if (!activeShareTarget) return;
      clearShareAlerts();
      const fname = String(activeShareTarget.filename || "");
      const lower = fname.toLowerCase();
      const ext = getExt(fname);
      const sizeBytes = Number(activeShareTarget.outputBytes || 0);

      if (lower.endsWith(".locked")) {
        showShareError(
          "Unlock this file first before sharing to DigiLocker — DigiLocker Drive does not accept .locked files."
        );
        return;
      }
      if (!DIGILOCKER_ALLOWED_EXTS.has(ext)) {
        showShareError(
          `DigiLocker Drive accepts PDF, JPG, or PNG files only (this is .${ext || "unknown"}). Convert it to PDF first.`
        );
        return;
      }
      if (sizeBytes > DIGILOCKER_MAX_BYTES) {
        showShareError(
          `This file is ${fmtBytes(sizeBytes)}, above DigiLocker Drive's 10 MB per-file limit. Compress it under 10 MB first.`
        );
        return;
      }

      const lockedPdfHint = ext === "pdf" && (activeShareTarget.isLocked || /_locked\.pdf$/i.test(fname))
        ? " Note: unlock password-protected PDFs if you want DigiLocker to preview them."
        : "";

      if (isAndroidApp()) {
        showShareNotice("Preparing file for DigiLocker…");
        try {
          const f = await fetchShareFileObject();
          await sendBlobToAndroid(
            "share",
            f,
            fname,
            `Upload to DigiLocker: ${fname}`
          );
          showShareNotice(
            `Opened Android share sheet — select DigiLocker to upload.${lockedPdfHint}`,
            [{ label: "Open DigiLocker", href: DIGILOCKER_URL }]
          );
          return;
        } catch (err) {
          showShareError(err?.message || "Could not prepare file for DigiLocker.");
          return;
        }
      }

      if (navigator.share && navigator.canShare) {
        const snapTarget = activeShareTarget;
        showShareNotice("Preparing file for your device share sheet…");
        try {
          const f = await fetchShareFileObject();
          if (activeShareTarget !== snapTarget) return;
          if (f && navigator.canShare({ files: [f] })) {
            showShareNotice(
              `File ready! Open your share sheet and pick DigiLocker, or open DigiLocker on the web.${lockedPdfHint}`,
              [
                {
                  label: "Open share sheet",
                  onClick: async () => {
                    try {
                      await navigator.share({
                        files: [f],
                        title: fname,
                        text: `Upload to DigiLocker: ${fname}`,
                      });
                    } catch (err) {
                      if (err && err.name === "AbortError") return;
                      showShareError("Browser denied share sheet — downloading file instead.");
                      await downloadProtectedFile(snapTarget.downloadUrl, fname, null);
                    }
                  },
                },
                { label: "Open DigiLocker", href: DIGILOCKER_URL },
              ]
            );
            return;
          }
        } catch {}
      }

      const snapTarget = activeShareTarget;
      const okDl = await downloadProtectedFile(snapTarget.downloadUrl, fname, null);
      if (!okDl) {
        showShareError("Could not download file for DigiLocker. Try again.");
        return;
      }
      showShareNotice(
        `Saved "${fname}". Open DigiLocker Drive to upload it directly.${lockedPdfHint}`,
        [{ label: "Open DigiLocker", href: DIGILOCKER_URL }]
      );
    });
  }

  if (shareEmailSendBtn) {
    shareEmailSendBtn.addEventListener("click", async () => {
      const snap = activeShareTarget;
      if (!snap?.fileId) return;
      const recipient = (shareEmailInput.value || "").trim();
      if (!recipient) {
        showShareError("Enter a recipient email address first.");
        return;
      }
      shareEmailSendBtn.disabled = true;
      shareEmailSendBtn.textContent = "Sending...";
      clearShareAlerts();
      try {
        const { res, data } = await apiJson("/api/share/email", {
          method: "POST",
          body: JSON.stringify({
            file_id: snap.fileId,
            is_vault_file: Boolean(snap.isVaultFile),
            recipient,
            note: (shareEmailNoteInput.value || "").trim(),
          }),
        });
        if (!res.ok) throw new Error(data.error || "Could not send share email.");
        snap.shareId = data.share_id;
        snap.shareUrl = data.share_url;
        if (activeShareTarget === snap) {
          shareLinkInput.value = data.share_url;
          shareCopyLinkBtn.classList.remove("hidden");
          shareRevokeBtn.classList.remove("hidden");
          showShareNotice(data.message || `Download link sent to ${recipient}.`);
        }
      } catch (err) {
        if (activeShareTarget === snap) {
          showShareError(err?.message || "Could not send share email.");
        }
      } finally {
        shareEmailSendBtn.disabled = false;
        shareEmailSendBtn.textContent = "Send email";
      }
    });
  }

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
      const mySeq = ++camReqSeq;
      scanCamStatus.textContent = "Waiting for camera permission...";
      try {
        const camSelect = document.getElementById("scanCamDeviceSelect");
        const selectedId = camSelect ? camSelect.value : "";
        const videoConstraints = selectedId
          ? { deviceId: { exact: selectedId }, width: { ideal: 1920 }, height: { ideal: 1440 } }
          : { facingMode: { ideal: "environment" }, width: { ideal: 1920 }, height: { ideal: 1440 } };
        const stream = await navigator.mediaDevices.getUserMedia({
          video: videoConstraints,
          audio: false,
        });
        if (mySeq !== camReqSeq || mode !== "scan") {
          stream.getTracks().forEach((t) => { try { t.stop(); } catch {} });
          return;
        }
        scanStream = stream;
        scanVideo.srcObject = scanStream;
        scanViewfinderWrap.classList.remove("hidden");
        scanCamToggleBtn.textContent = "Stop camera";
        scanCamStatus.textContent = "Camera active";
        if (window.LFCScanner && typeof window.LFCScanner.refreshCameras === "function") {
          window.LFCScanner.refreshCameras(scanStream);
        }
      } catch (err) {
        scanCamStatus.textContent = "Permission denied or camera unavailable";
        showError("Camera access was denied or unavailable. You can still scan from a Scanner machine, USB/Bluetooth, or Import / Folder.");
      }
    });
  }

  if (scanStopCamBtn) {
    scanStopCamBtn.addEventListener("click", () => stopScanCamera());
  }

  if (scanCaptureBtn) {
    scanCaptureBtn.addEventListener("click", () => {
      if (!scanStream || !scanVideo.videoWidth || !scanVideo.videoHeight) return;
      const canvas = document.createElement("canvas");
      canvas.width = scanVideo.videoWidth;
      canvas.height = scanVideo.videoHeight;
      const ctx = canvas.getContext("2d");
      ctx.drawImage(scanVideo, 0, 0, canvas.width, canvas.height);
      if (scanFlash) {
        scanFlash.classList.add("active");
        setTimeout(() => scanFlash.classList.remove("active"), 160);
      }
      canvas.toBlob((blob) => {
        if (!blob) return;
        const fname = `scan_page_${scanPages.length + 1}.jpg`;
        const file = new File([blob], fname, { type: "image/jpeg" });
        addScanPages([{ file, source: "Camera" }]);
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

  if (scanClearPagesBtn) {
    scanClearPagesBtn.addEventListener("click", () => clearScanPages());
  }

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
          const lat = pos.coords.latitude.toFixed(4);
          const lon = pos.coords.longitude.toFixed(4);
          scanLocationLabel = `${lat}, ${lon}`;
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
    const runMode = mode;
    if (runMode === "scan" ? scanPages.length === 0 : totalQueuedCount() === 0) return;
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
        if (vaultFilesQueue.length > 0) {
          fd.append("vault_file_ids", JSON.stringify(vaultFilesQueue.map((vf) => vf.id)));
        }
      }
      const jt = jobTitleInput.value.trim();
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

      const extraHeaders = {};
      if (DIRECT_BACKEND && currentUser && window.LFCAppBridge?.getUploadToken) {
        const tok = await window.LFCAppBridge.getUploadToken();
        if (tok) extraHeaders["X-Upload-Auth"] = tok;
      }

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
        xhr.open("POST", directUrl(endpoint), true);
        xhr.timeout = 180000;
        const hdrs = authHeaders(extraHeaders);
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
      try {
        data = JSON.parse(rawText);
      } catch {
        throw new Error(status >= 200 && status < 300 ? "Invalid server response." : `Server error (${status}).`);
      }
      if (status === 401) {
        const errText = String(data.error || "");
        if (/session|ticket|wiped|missing/i.test(errText) && !/sign in|vault|upload/i.test(errText)) {
          tabSessionId = null;
          tabSessionToken = null;
          closeTicketWebSocket();
          await ensureSession();
          throw new Error("Session was wiped or expired. Please click Run again.");
        }
        window.LFCAppBridge?.clearUploadToken?.();
        throw new Error(errText || "Authorization failed. Please sign in and try again.");
      }
      if (status < 200 || status >= 300) {
        throw new Error(data.error || "Processing failed.");
      }
      renderResults(data, { runMode });
    } catch (err) {
      activeRunXhr = null;
      const msg = err?.message || "";
      if (err?.name === "AbortError") {
        showError("Cancelled.");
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
    const resMode = opts.runMode || data._runMode || mode;
    data._runMode = resMode;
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
            let finalName = rData.output_name;
            item.output_name = finalName;
            if (currentUser && item.retained_file_id) {
              const histRes = await historyFilePost(item.retained_file_id, "rename", { name: finalName });
              if (histRes.res.ok) {
                finalName = histRes.data.output_filename || finalName;
                item.output_name = finalName;
                fetchHistory();
              } else if (histRes.res.status !== 404 && histRes.res.status !== 410) {
                renderResults(currentResultData, { preserveNotice: true, runMode: resMode });
                throw new Error(histRes.data.error || "Renamed session file, but could not update history copy.");
              }
            }
            showResultsNotice(`Renamed to "${finalName}".`);
            renderResults(currentResultData, { preserveNotice: true, runMode: resMode });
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
            if (currentUser && item.retained_file_id) {
              const histRes = await historyFilePost(item.retained_file_id, isUnlock ? "unlock" : "lock", { password: pw });
              if (histRes.res.ok) {
                fetchHistory();
              } else if (histRes.res.status !== 404 && histRes.res.status !== 410) {
                renderResults(currentResultData, { preserveNotice: true, runMode: resMode });
                throw new Error(histRes.data.error || "Updated session file, but could not update history copy.");
              }
            }
            showResultsNotice(
              item.is_locked
                ? `Password-locked "${item.output_name}".`
                : `Unlocked "${item.output_name}".`
            );
            renderResults(currentResultData, { preserveNotice: true, runMode: resMode });
          },
        });
      });
      acts.appendChild(lockBtn);

      if (currentUser && item.retained_file_id) {
        const saveBtn = document.createElement("button");
        saveBtn.type = "button";
        saveBtn.className = "ghost-dark-btn";
        saveBtn.textContent = "Save to Vault";
        saveBtn.addEventListener("click", () => {
          if (window.LFCVault) window.LFCVault.openSaveDialog(item.retained_file_id, item.output_name);
        });
        acts.appendChild(saveBtn);

        const shBtn = document.createElement("button");
        shBtn.type = "button";
        shBtn.className = "share-btn";
        shBtn.textContent = "Share";
        shBtn.addEventListener("click", () => openShareDialog({
          fileId: item.retained_file_id,
          filename: item.output_name,
          outputBytes: item.output_bytes,
          downloadUrl: item.download_url,
          isHistoryUrl: false,
        }));
        acts.appendChild(shBtn);
      }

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

    if (resMode === "convert") resultsTitle.textContent = "Conversion ready";
    else if (resMode === "compress") resultsTitle.textContent = "Compression complete";
    else if (resMode === "expand") resultsTitle.textContent = "Expansion complete";
    else if (resMode === "scan") resultsTitle.textContent = "Scanned PDF ready";
    else if (resMode === "markdown") resultsTitle.textContent = "Markdown ready";
    else resultsTitle.textContent = "Merge complete";

    if (resMode === "compress" && totalIn > 0) {
      const pct = (((totalIn - totalOut) / totalIn) * 100).toFixed(1);
      resultsSummary.textContent = `Total: ${fmtBytes(totalIn)} -> ${fmtBytes(totalOut)} (${pct}% saved)`;
    } else if (resMode === "expand" && totalIn > 0) {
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

    if (data.signed_in) {
      const warnList = data.retention_warnings || [];
      const retDays = data.retention_seconds && data.retention_seconds >= 7 * 86400 ? Math.round(data.retention_seconds / 86400) : 0;
      const retWindow = retDays >= 2 ? `${retDays} days` : "24 hours";
      let msg = `Saved to recent activity ("${data.job_title || "Task"}"). Finished files stay available for ${retWindow}; originals are removed immediately.`;
      if (warnList.length > 0) {
        msg += ` Note: ${warnList.join(" ")}`;
      }
      retentionBanner.textContent = msg;
      retentionBanner.classList.remove("hidden");
      wipeNowBtn.textContent = "Clear results";
      if (!opts.preserveNotice) fetchHistory();
    } else {
      retentionBanner.classList.add("hidden");
      if (mdMetricsBox) mdMetricsBox.classList.add("hidden");
      lastMarkdownPreview = "";
      wipeNowBtn.textContent = "Clear session";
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
      if (!m.exact_tokenizer) {
        parts.push("Approximate count used locally; exact tiktoken BPE runs on the web server.");
      }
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

  bindPwToggle(loginPwToggle, loginPasswordInput);
  bindPwToggle(regPwToggle, regPasswordInput);
  bindPwToggle(curPwToggle, curPwInput);
  bindPwToggle(newPwToggle, newPwInput);

  regPasswordInput.addEventListener("input", () => checkPasswordChecklist(regPasswordInput.value, regRules));
  newPwInput.addEventListener("input", () => checkPasswordChecklist(newPwInput.value, cpwRules));

  openChangePwBtn.addEventListener("click", () => {
    changePwErrorBox.classList.add("hidden");
    changePwNoticeBox.classList.add("hidden");
    curPwInput.value = "";
    newPwInput.value = "";
    confirmNewPwInput.value = "";
    checkPasswordChecklist("", cpwRules);
    changePwDialog.showModal();
  });

  function showMcpMsg(el, msg) {
    if (mcpNoticeBox) mcpNoticeBox.classList.add("hidden");
    if (mcpErrorBox) mcpErrorBox.classList.add("hidden");
    if (el) {
      el.textContent = msg;
      el.classList.remove("hidden");
    }
  }

  async function copyTextHelper(text, btnEl, okLabel = "Copied!", onError = null) {
    try {
      await navigator.clipboard.writeText(text);
      const orig = btnEl.textContent;
      btnEl.textContent = okLabel;
      setTimeout(() => { btnEl.textContent = orig; }, 1600);
    } catch {
      const msg = "Clipboard blocked — select and copy the text manually.";
      if (typeof onError === "function") onError(msg);
      else showMcpMsg(mcpErrorBox, msg);
    }
  }

  async function refreshMcpTokens() {
    if (!mcpTokensList) return;
    mcpTokensList.replaceChildren();
    const { res, data } = await apiJson("/api/mcp/tokens", { method: "GET" });
    if (!res.ok) {
      showMcpMsg(mcpErrorBox, data.error || "Could not load MCP tokens.");
      return;
    }
    if (data.mcp_url && mcpUrlInput) mcpUrlInput.value = data.mcp_url;
    const tokens = data.tokens || [];
    if (!tokens.length) {
      const li = document.createElement("li");
      li.className = "history-empty";
      li.textContent = "No active tokens yet. Generate one above to connect an LLM app.";
      mcpTokensList.appendChild(li);
      return;
    }
    tokens.forEach((tok) => {
      const li = document.createElement("li");
      li.className = "mcp-token-row";
      const info = document.createElement("div");
      const nameEl = document.createElement("strong");
      nameEl.textContent = tok.label;
      const metaEl = document.createElement("div");
      metaEl.className = "result-sub";
      const last = tok.last_used_at ? `Last used ${fmtDateTime(tok.last_used_at)}` : "Never used";
      metaEl.textContent = `${tok.token_prefix}… · Created ${fmtDateTime(tok.created_at)} · ${last}`;
      info.appendChild(nameEl);
      info.appendChild(metaEl);

      const revBtn = document.createElement("button");
      revBtn.type = "button";
      revBtn.className = "del-small-btn";
      revBtn.textContent = "Revoke";
      revBtn.addEventListener("click", async () => {
        revBtn.disabled = true;
        const { res: r2, data: d2 } = await apiJson(`/api/mcp/tokens/${encodeURIComponent(tok.id)}`, { method: "DELETE" });
        if (!r2.ok) {
          showMcpMsg(mcpErrorBox, d2.error || "Could not revoke token.");
          revBtn.disabled = false;
          return;
        }
        showMcpMsg(mcpNoticeBox, `Revoked token "${tok.label}".`);
        refreshMcpTokens();
      });
      li.appendChild(info);
      li.appendChild(revBtn);
      mcpTokensList.appendChild(li);
    });
  }

  if (openMcpBtn && mcpDialog) {
    openMcpBtn.addEventListener("click", () => {
      if (mcpNoticeBox) mcpNoticeBox.classList.add("hidden");
      if (mcpErrorBox) mcpErrorBox.classList.add("hidden");
      if (mcpNewTokenBox) mcpNewTokenBox.classList.add("hidden");
      if (mcpNewTokenInput) mcpNewTokenInput.value = "";
      if (mcpJsonPreview) mcpJsonPreview.textContent = "";
      if (mcpLabelInput) mcpLabelInput.value = "";
      mcpDialog.showModal();
      refreshMcpTokens().catch(() => showMcpMsg(mcpErrorBox, "Could not load MCP tokens."));
    });
    mcpDialog.addEventListener("close", () => {
      if (mcpNewTokenInput) mcpNewTokenInput.value = "";
      if (mcpJsonPreview) mcpJsonPreview.textContent = "";
      if (mcpNewTokenBox) mcpNewTokenBox.classList.add("hidden");
    });
  }
  if (mcpCloseBtn && mcpDialog) {
    mcpCloseBtn.addEventListener("click", () => {
      if (mcpNewTokenInput) mcpNewTokenInput.value = "";
      if (mcpJsonPreview) mcpJsonPreview.textContent = "";
      if (mcpNewTokenBox) mcpNewTokenBox.classList.add("hidden");
      mcpDialog.close();
    });
  }
  if (mcpCopyUrlBtn && mcpUrlInput) {
    mcpCopyUrlBtn.addEventListener("click", () => copyTextHelper(mcpUrlInput.value, mcpCopyUrlBtn));
  }
  if (mcpCopyTokenBtn && mcpNewTokenInput) {
    mcpCopyTokenBtn.addEventListener("click", () => copyTextHelper(mcpNewTokenInput.value, mcpCopyTokenBtn));
  }
  if (mcpCopyJsonBtn && mcpJsonPreview) {
    mcpCopyJsonBtn.addEventListener("click", () => copyTextHelper(mcpJsonPreview.textContent, mcpCopyJsonBtn));
  }
  if (mcpCreateForm) {
    mcpCreateForm.addEventListener("submit", async (e) => {
      e.preventDefault();
      const label = (mcpLabelInput?.value || "").trim() || "MCP Client";
      mcpCreateBtn.disabled = true;
      mcpCreateBtn.textContent = "Generating...";
      try {
        const { res, data } = await apiJson("/api/mcp/tokens", {
          method: "POST",
          body: JSON.stringify({ label }),
        });
        if (!res.ok) {
          showMcpMsg(mcpErrorBox, data.error || "Could not create token.");
          return;
        }
        const endpoint = mcpUrlInput?.value || "https://file-lock-json-sg.onrender.com/mcp";
        const snippet = JSON.stringify(
          {
            mcpServers: {
              "filelock-cloud": {
                type: "streamableHttp",
                url: endpoint,
                headers: {
                  Authorization: `Bearer ${data.token}`,
                },
              },
            },
          },
          null,
          2
        );
        if (mcpNewTokenInput) mcpNewTokenInput.value = data.token;
        if (mcpJsonPreview) mcpJsonPreview.textContent = snippet;
        if (mcpNewTokenBox) mcpNewTokenBox.classList.remove("hidden");
        if (mcpLabelInput) mcpLabelInput.value = "";
        showMcpMsg(mcpNoticeBox, `Token "${data.label}" created. Copy it now — it will not be shown again.`);
        refreshMcpTokens();
      } catch {
        showMcpMsg(mcpErrorBox, "Network error while creating MCP token.");
      } finally {
        mcpCreateBtn.disabled = false;
        mcpCreateBtn.textContent = "Generate token";
      }
    });
  }

  closeChangePwBtn.addEventListener("click", () => changePwDialog.close());

  changePwForm.addEventListener("submit", async (e) => {
    e.preventDefault();
    changePwErrorBox.classList.add("hidden");
    changePwNoticeBox.classList.add("hidden");
    const curPw = curPwInput.value;
    const newPw = newPwInput.value;
    const confPw = confirmNewPwInput.value;
    if (!curPw) {
      changePwErrorBox.textContent = "Please enter your current password.";
      changePwErrorBox.classList.remove("hidden");
      return;
    }
    if (!checkPasswordChecklist(newPw, cpwRules)) {
      changePwErrorBox.textContent = "New password must be 16+ characters with uppercase, lowercase, digit, and special character.";
      changePwErrorBox.classList.remove("hidden");
      return;
    }
    if (newPw !== confPw) {
      changePwErrorBox.textContent = "New password and confirmation do not match.";
      changePwErrorBox.classList.remove("hidden");
      return;
    }
    changePwSubmitBtn.disabled = true;
    changePwSubmitBtn.textContent = "Updating...";
    try {
      const { res, data } = await apiJson("/api/auth/change-password", {
        method: "POST",
        body: JSON.stringify({ current_password: curPw, new_password: newPw }),
      });
      if (!res.ok) {
        changePwErrorBox.textContent = data.error || "Could not change password.";
        changePwErrorBox.classList.remove("hidden");
        return;
      }
      curPwInput.value = "";
      newPwInput.value = "";
      confirmNewPwInput.value = "";
      checkPasswordChecklist("", cpwRules);
      changePwNoticeBox.textContent = data.message || "Password updated successfully.";
      changePwNoticeBox.classList.remove("hidden");
    } catch {
      changePwErrorBox.textContent = "Network error while changing password.";
      changePwErrorBox.classList.remove("hidden");
    } finally {
      changePwSubmitBtn.disabled = false;
      changePwSubmitBtn.textContent = "Update password";
    }
  });

  if (authTabLogin) {
    authTabLogin.addEventListener("click", () => {
      clearAuthAlerts();
      switchAuthMode("login", true);
    });
  }
  if (authTabRegister) {
    authTabRegister.addEventListener("click", () => {
      clearAuthAlerts();
      switchAuthMode("register", true);
    });
  }
  if (switchToRegisterLink) {
    switchToRegisterLink.addEventListener("click", () => {
      clearAuthAlerts();
      switchAuthMode("register", true);
    });
  }
  if (switchToLoginLink) {
    switchToLoginLink.addEventListener("click", () => {
      clearAuthAlerts();
      switchAuthMode("login", true);
    });
  }

  function setResetPwUnlocked(unlocked, hintText = "") {
    if (resetPwFieldsBox) {
      resetPwFieldsBox.classList.toggle("pw-fields-locked", !unlocked);
      resetPwFieldsBox.setAttribute("aria-disabled", String(!unlocked));
    }
    [resetNewPwInput, resetPwToggle, resetConfirmPwInput, resetSubmitBtn].forEach((el) => {
      if (el) el.disabled = !unlocked;
    });
    if (resetNewPwInput) {
      resetNewPwInput.placeholder = unlocked ? "16+ characters" : "Verify code first to unlock";
      if (!unlocked) resetNewPwInput.value = "";
    }
    if (resetConfirmPwInput && !unlocked) resetConfirmPwInput.value = "";
    if (resetStepHint && hintText) resetStepHint.textContent = hintText;
  }

  function resetForgotPasswordUI(keepOpen = false) {
    pendingResetToken = "";
    pendingResetGrant = "";
    pendingReset2faChallengeId = "";
    if (resetCodeInput) resetCodeInput.value = "";
    if (verifyResetCodeBtn) verifyResetCodeBtn.disabled = true;
    if (resetRecoveryCodeInput) resetRecoveryCodeInput.value = "";
    if (resetTotpCodeInput) resetTotpCodeInput.value = "";
    if (verifyReset2faBtn) verifyReset2faBtn.disabled = true;
    if (resetSingleCodeWrap) resetSingleCodeWrap.classList.remove("hidden");
    if (reset2faCodeWrap) reset2faCodeWrap.classList.add("hidden");
    setResetPwUnlocked(
      false,
      "Enter your verified email to receive a one-time 6-digit reset code. New password fields stay locked until the code is verified."
    );
    if (!keepOpen && forgotPwBox) forgotPwBox.classList.add("hidden");
  }

  function hideLogin2faBox() {
    pendingLogin2faChallengeId = "";
    if (login2faEmailCodeInput) login2faEmailCodeInput.value = "";
    if (login2faTotpCodeInput) login2faTotpCodeInput.value = "";
    if (login2faBox) login2faBox.classList.add("hidden");
    if (loginForm) loginForm.classList.remove("hidden");
  }

  function setTfaVerifyUnlocked(unlocked, hintText = "") {
    if (tfaVerifyFieldsBox) {
      tfaVerifyFieldsBox.classList.toggle("pw-fields-locked", !unlocked);
      tfaVerifyFieldsBox.setAttribute("aria-disabled", String(!unlocked));
    }
    [tfaEmailCodeInput, tfaTotpCodeInput, tfaConfirmBtn].forEach((el) => {
      if (el) el.disabled = !unlocked;
    });
    if (!unlocked) {
      if (tfaEmailCodeInput) tfaEmailCodeInput.value = "";
      if (tfaTotpCodeInput) tfaTotpCodeInput.value = "";
    }
    if (tfaVerifyHint && hintText) tfaVerifyHint.textContent = hintText;
  }

  function showTfaMsg(el, msg) {
    if (tfaNoticeBox) tfaNoticeBox.classList.add("hidden");
    if (tfaErrorBox) tfaErrorBox.classList.add("hidden");
    if (el) {
      el.textContent = msg;
      el.classList.remove("hidden");
    }
  }

  function render2faDialogState(info) {
    const enabled = Boolean(info.two_factor_enabled);
    const pending = Boolean(info.two_factor_setup_pending);
    if (tfaStatusTitle) {
      tfaStatusTitle.textContent = enabled ? "2FA Enabled" : pending ? "2FA Setup Pending Verification" : "2FA Not Enabled";
    }
    if (tfaStatusMeta) {
      if (enabled) {
        tfaStatusMeta.textContent = `Recovery: ${info.recovery_email_hint || "—"} · Authenticator app: Connected`;
      } else if (pending) {
        tfaStatusMeta.textContent = "Generate your QR code and confirm both codes below to activate 2FA on your new account.";
      } else {
        tfaStatusMeta.textContent = "Optional extra protection using a recovery email and an authenticator app.";
      }
    }
    if (tfaSetupTitle) tfaSetupTitle.textContent = enabled ? "Update recovery email & authenticator" : "Set up 2FA";
    if (tfaCurPwWrap) tfaCurPwWrap.classList.toggle("hidden", !enabled);
    if (tfaSkipPendingBtn) tfaSkipPendingBtn.classList.toggle("hidden", !pending || enabled);
    if (tfaManageSection) tfaManageSection.classList.toggle("hidden", !enabled);
    if (tfaDeviceCount) {
      const cnt = Number(info.trusted_devices_count || 0);
      tfaDeviceCount.textContent = `${cnt} trusted device${cnt === 1 ? "" : "s"}`;
    }
    if (!enabled && pending) {
      if (tfaRecoveryEmailInput && !tfaRecoveryEmailInput.value) tfaRecoveryEmailInput.value = info.pending_recovery_email || "";
    }
  }

  async function openTwoFactorDialog() {
    if (!twoFactorDialog) return;
    pendingTfaSetupChallengeId = "";
    if (tfaNoticeBox) tfaNoticeBox.classList.add("hidden");
    if (tfaErrorBox) tfaErrorBox.classList.add("hidden");
    if (tfaCurPwInput) tfaCurPwInput.value = "";
    if (tfaDisablePwInput) tfaDisablePwInput.value = "";
    if (tfaRecoveryEmailInput) tfaRecoveryEmailInput.value = "";
    if (tfaQrSetupBox) tfaQrSetupBox.classList.add("hidden");
    if (tfaQrImg) tfaQrImg.removeAttribute("src");
    if (tfaManualKey) tfaManualKey.textContent = "";
    setTfaVerifyUnlocked(false, "Generate your QR code and send the email code first to unlock these fields.");
    if (!twoFactorDialog.open) twoFactorDialog.showModal();
    const { res, data } = await apiJson("/api/auth/2fa/status", { method: "GET" });
    if (!res.ok) {
      showTfaMsg(tfaErrorBox, data.error || "Could not load 2FA status.");
      return;
    }
    render2faDialogState(data);
  }

  if (open2faBtn && twoFactorDialog) {
    open2faBtn.addEventListener("click", () => {
      openTwoFactorDialog().catch(() => showTfaMsg(tfaErrorBox, "Could not load 2FA status."));
    });
  }
  if (close2faBtn && twoFactorDialog) {
    close2faBtn.addEventListener("click", () => twoFactorDialog.close());
  }
  if (tfaCopyKeyBtn && tfaManualKey) {
    tfaCopyKeyBtn.addEventListener("click", () => {
      copyTextHelper(
        (tfaManualKey.dataset.rawKey || tfaManualKey.textContent || "").replace(/\s+/g, ""),
        tfaCopyKeyBtn,
        "Copied!",
        (msg) => showTfaMsg(tfaErrorBox, msg)
      );
    });
  }
  if (tfaSkipPendingBtn) {
    tfaSkipPendingBtn.addEventListener("click", async () => {
      tfaSkipPendingBtn.disabled = true;
      try {
        const { res, data } = await apiJson("/api/auth/2fa/setup/dismiss-pending", { method: "POST", body: "{}" });
        if (!res.ok) {
          showTfaMsg(tfaErrorBox, data?.error || "Could not dismiss pending setup.");
          return;
        }
        if (currentUser) {
          currentUser.two_factor_setup_pending = false;
        }
        twoFactorDialog.close();
      } catch {
        showTfaMsg(tfaErrorBox, "Network error while dismissing setup prompt.");
      } finally {
        tfaSkipPendingBtn.disabled = false;
      }
    });
  }
  if (tfaSendCodesBtn) {
    tfaSendCodesBtn.addEventListener("click", async () => {
      const recovery_email = (tfaRecoveryEmailInput?.value || "").trim();
      const current_password = tfaCurPwInput?.value || "";
      if (!recovery_email) {
        showTfaMsg(tfaErrorBox, "Enter a recovery email address different from your sign-in email.");
        return;
      }
      tfaSendCodesBtn.disabled = true;
      tfaSendCodesBtn.textContent = "Generating...";
      try {
        const { res, data } = await apiJson("/api/auth/2fa/setup/start", {
          method: "POST",
          body: JSON.stringify({ recovery_email, current_password }),
        });
        if (!res.ok) {
          if (tfaQrSetupBox) tfaQrSetupBox.classList.add("hidden");
          setTfaVerifyUnlocked(false, "Generate your QR code and send the email code first to unlock these fields.");
          showTfaMsg(tfaErrorBox, data.error || "Could not start 2FA setup.");
          return;
        }
        pendingTfaSetupChallengeId = data.challenge_id || "";
        if (tfaQrImg && data.qr_data_url) tfaQrImg.src = data.qr_data_url;
        if (tfaManualKey) {
          tfaManualKey.textContent = data.totp_secret_formatted || data.totp_secret || "";
          tfaManualKey.dataset.rawKey = data.totp_secret || "";
        }
        if (tfaQrSetupBox) tfaQrSetupBox.classList.remove("hidden");
        setTfaVerifyUnlocked(
          true,
          `Scan the QR code above and enter both the code sent to ${data.recovery_email_hint || "your recovery email"} and the 6-digit code in your app.`
        );
        showTfaMsg(tfaNoticeBox, data.message || "QR code ready and recovery email code sent.");
        tfaEmailCodeInput?.focus();
      } catch {
        showTfaMsg(tfaErrorBox, "Network error while starting 2FA setup.");
      } finally {
        tfaSendCodesBtn.disabled = false;
        tfaSendCodesBtn.textContent = "Generate QR & send email code";
      }
    });
  }
  if (tfaConfirmBtn) {
    tfaConfirmBtn.addEventListener("click", async () => {
      const recovery_code = (tfaEmailCodeInput?.value || "").replace(/\D/g, "").trim();
      const totp_code = (tfaTotpCodeInput?.value || "").replace(/\D/g, "").trim();
      if (!pendingTfaSetupChallengeId || recovery_code.length !== 6 || totp_code.length !== 6) {
        showTfaMsg(tfaErrorBox, "Enter both 6-digit codes (recovery email and authenticator app).");
        return;
      }
      tfaConfirmBtn.disabled = true;
      tfaConfirmBtn.textContent = "Verifying...";
      try {
        const { res, data } = await apiJson("/api/auth/2fa/setup/confirm", {
          method: "POST",
          body: JSON.stringify({
            challenge_id: pendingTfaSetupChallengeId,
            recovery_code,
            totp_code,
          }),
        });
        if (!res.ok) {
          showTfaMsg(tfaErrorBox, data.error || "Could not verify 2FA codes.");
          return;
        }
        pendingTfaSetupChallengeId = "";
        if (tfaQrSetupBox) tfaQrSetupBox.classList.add("hidden");
        if (tfaQrImg) tfaQrImg.removeAttribute("src");
        if (tfaManualKey) {
          tfaManualKey.textContent = "";
          delete tfaManualKey.dataset.rawKey;
        }
        setTfaVerifyUnlocked(false, "2FA is active. Generate a new QR code only if updating your recovery email or authenticator.");
        if (tfaCurPwInput) tfaCurPwInput.value = "";
        applyAuthUI(data.user);
        const st = await apiJson("/api/auth/2fa/status", { method: "GET" });
        if (st.res.ok) render2faDialogState(st.data);
        showTfaMsg(tfaNoticeBox, data.message || "Two-factor authentication is now enabled.");
      } catch {
        showTfaMsg(tfaErrorBox, "Network error while enabling 2FA.");
      } finally {
        tfaConfirmBtn.disabled = !pendingTfaSetupChallengeId;
        tfaConfirmBtn.textContent = "Verify & enable 2FA";
      }
    });
  }
  if (tfaRevokeOthersBtn) {
    tfaRevokeOthersBtn.addEventListener("click", async () => {
      tfaRevokeOthersBtn.disabled = true;
      try {
        const { res, data } = await apiJson("/api/auth/2fa/devices/revoke", {
          method: "POST",
          body: JSON.stringify({ keep_current: true }),
        });
        if (!res.ok) {
          showTfaMsg(tfaErrorBox, data.error || "Could not revoke devices.");
          return;
        }
        showTfaMsg(tfaNoticeBox, data.message || "Other trusted devices removed.");
        const st = await apiJson("/api/auth/2fa/status", { method: "GET" });
        if (st.res.ok) render2faDialogState(st.data);
      } catch {
        showTfaMsg(tfaErrorBox, "Network error while revoking devices.");
      } finally {
        tfaRevokeOthersBtn.disabled = false;
      }
    });
  }
  if (tfaRevokeAllBtn) {
    tfaRevokeAllBtn.addEventListener("click", async () => {
      tfaRevokeAllBtn.disabled = true;
      try {
        const { res, data } = await apiJson("/api/auth/2fa/devices/revoke", {
          method: "POST",
          body: JSON.stringify({ keep_current: false }),
        });
        if (!res.ok) {
          showTfaMsg(tfaErrorBox, data.error || "Could not revoke devices.");
          return;
        }
        showTfaMsg(tfaNoticeBox, data.message || "All trusted devices removed.");
        const st = await apiJson("/api/auth/2fa/status", { method: "GET" });
        if (st.res.ok) render2faDialogState(st.data);
      } catch {
        showTfaMsg(tfaErrorBox, "Network error while revoking devices.");
      } finally {
        tfaRevokeAllBtn.disabled = false;
      }
    });
  }
  if (tfaDisableForm) {
    tfaDisableForm.addEventListener("submit", async (e) => {
      e.preventDefault();
      const current_password = tfaDisablePwInput?.value || "";
      if (!current_password) {
        showTfaMsg(tfaErrorBox, "Enter your current password to disable 2FA.");
        return;
      }
      tfaDisableBtn.disabled = true;
      try {
        const { res, data } = await apiJson("/api/auth/2fa/disable", {
          method: "POST",
          body: JSON.stringify({ current_password }),
        });
        if (!res.ok) {
          showTfaMsg(tfaErrorBox, data.error || "Could not disable 2FA.");
          return;
        }
        pendingTfaSetupChallengeId = "";
        if (tfaQrSetupBox) tfaQrSetupBox.classList.add("hidden");
        if (tfaQrImg) tfaQrImg.removeAttribute("src");
        if (tfaManualKey) {
          tfaManualKey.textContent = "";
          delete tfaManualKey.dataset.rawKey;
        }
        setTfaVerifyUnlocked(false, "Generate your QR code and send the email code first to unlock these fields.");
        if (tfaDisablePwInput) tfaDisablePwInput.value = "";
        applyAuthUI(data.user);
        const st = await apiJson("/api/auth/2fa/status", { method: "GET" });
        if (st.res.ok) render2faDialogState(st.data);
        showTfaMsg(tfaNoticeBox, data.message || "Two-factor authentication turned off.");
      } catch {
        showTfaMsg(tfaErrorBox, "Network error while disabling 2FA.");
      } finally {
        tfaDisableBtn.disabled = false;
      }
    });
  }

  if (regEnable2faToggle && reg2faFields) {
    regEnable2faToggle.addEventListener("change", () => {
      reg2faFields.classList.toggle("hidden", !regEnable2faToggle.checked);
    });
  }

  // Keep reset password fields strictly locked until server confirms the code/link
  setResetPwUnlocked(false);

  const syncResetCodeBtn = () => {
    if (!verifyResetCodeBtn || !resetCodeInput) return;
    resetCodeInput.value = resetCodeInput.value.replace(/\D/g, "").slice(0, 6);
    verifyResetCodeBtn.disabled = resetCodeInput.value.length !== 6;
    if (pendingResetGrant) {
      pendingResetGrant = "";
      setResetPwUnlocked(false, "Code changed — click Verify code to unlock the new password fields.");
    }
  };
  if (resetCodeInput) resetCodeInput.addEventListener("input", syncResetCodeBtn);

  const syncReset2faBtn = () => {
    if (resetRecoveryCodeInput) resetRecoveryCodeInput.value = resetRecoveryCodeInput.value.replace(/\D/g, "").slice(0, 6);
    if (resetTotpCodeInput) resetTotpCodeInput.value = resetTotpCodeInput.value.replace(/\D/g, "").slice(0, 6);
    if (verifyReset2faBtn) {
      const ok =
        (resetRecoveryCodeInput?.value.length === 6) &&
        (resetTotpCodeInput?.value.length === 6) &&
        Boolean(pendingReset2faChallengeId);
      verifyReset2faBtn.disabled = !ok;
    }
    if (pendingResetGrant) {
      pendingResetGrant = "";
      setResetPwUnlocked(false, "Code changed — click Verify both codes to unlock the new password fields.");
    }
  };
  if (resetRecoveryCodeInput) resetRecoveryCodeInput.addEventListener("input", syncReset2faBtn);
  if (resetTotpCodeInput) resetTotpCodeInput.addEventListener("input", syncReset2faBtn);

  if (forgotEmailInput) {
    forgotEmailInput.addEventListener("input", () => {
      if (pendingResetGrant || pendingReset2faChallengeId || pendingResetToken) {
        pendingResetToken = "";
        pendingResetGrant = "";
        pendingReset2faChallengeId = "";
        if (resetSingleCodeWrap) resetSingleCodeWrap.classList.remove("hidden");
        if (reset2faCodeWrap) reset2faCodeWrap.classList.add("hidden");
        if (resetCodeInput) resetCodeInput.value = "";
        if (verifyResetCodeBtn) verifyResetCodeBtn.disabled = true;
        if (resetRecoveryCodeInput) resetRecoveryCodeInput.value = "";
        if (resetTotpCodeInput) resetTotpCodeInput.value = "";
        if (verifyReset2faBtn) verifyReset2faBtn.disabled = true;
        setResetPwUnlocked(false, "Email changed — send and verify a reset code to unlock the new password fields.");
      }
    });
  }

  forgotPwToggleBtn.addEventListener("click", () => {
    clearAuthAlerts();
    hideLogin2faBox();
    resetForgotPasswordUI(true);
    if (!forgotEmailInput.value && loginEmailInput.value) {
      forgotEmailInput.value = loginEmailInput.value.trim();
    }
    forgotPwBox.classList.remove("hidden");
  });

  forgotPwCancelBtn.addEventListener("click", () => {
    clearAuthAlerts();
    resetForgotPasswordUI(false);
  });
  if (resetPwToggle && resetNewPwInput) bindPwToggle(resetPwToggle, resetNewPwInput);

  if (login2faCancelBtn) {
    login2faCancelBtn.addEventListener("click", () => {
      clearAuthAlerts();
      hideLogin2faBox();
    });
  }

  if (login2faVerifyBtn) {
    login2faVerifyBtn.addEventListener("click", async () => {
      clearAuthAlerts();
      const recovery_code = (login2faEmailCodeInput?.value || "").replace(/\D/g, "").trim();
      const totp_code = (login2faTotpCodeInput?.value || "").replace(/\D/g, "").trim();
      if (!pendingLogin2faChallengeId || recovery_code.length !== 6 || totp_code.length !== 6) {
        showAuthError("Enter both 6-digit codes (recovery email and authenticator app).");
        return;
      }
      login2faVerifyBtn.disabled = true;
      login2faVerifyBtn.textContent = "Verifying...";
      try {
        const { res, data } = await apiJson("/api/auth/login/verify-2fa", {
          method: "POST",
          body: JSON.stringify({
            challenge_id: pendingLogin2faChallengeId,
            recovery_code,
            totp_code,
            trust_device: Boolean(login2faTrustDevice ? login2faTrustDevice.checked : true),
          }),
        });
        if (!res.ok) {
          showAuthError(data.error || "2FA verification failed.");
          return;
        }
        hideLogin2faBox();
        loginPasswordInput.value = "";
        forgotPwBox.classList.add("hidden");
        verifyEmailBox.classList.add("hidden");
        applyAuthUI(data.user);
      } catch {
        showAuthError("Network error while verifying 2FA codes.");
      } finally {
        login2faVerifyBtn.disabled = false;
        login2faVerifyBtn.textContent = "Verify & sign in";
      }
    });
  }

  if (login2faResendBtn) {
    login2faResendBtn.addEventListener("click", async () => {
      clearAuthAlerts();
      if (!pendingLogin2faChallengeId) return;
      login2faResendBtn.disabled = true;
      login2faResendBtn.textContent = "Sending...";
      try {
        const { res, data } = await apiJson("/api/auth/login/resend-2fa", {
          method: "POST",
          body: JSON.stringify({ challenge_id: pendingLogin2faChallengeId }),
        });
        if (!res.ok) {
          showAuthError(data.error || "Could not resend email code.");
          return;
        }
        showAuthNotice(data.message || "Fresh code sent to your recovery email.");
      } catch {
        showAuthError("Network error while resending email code.");
      } finally {
        login2faResendBtn.disabled = false;
        login2faResendBtn.textContent = "Resend email code";
      }
    });
  }

  showVerifyBtn.addEventListener("click", () => {
    clearAuthAlerts();
    openVerifyBox(regEmailInput.value.trim() || loginEmailInput.value.trim());
  });

  hideVerifyBtn.addEventListener("click", () => {
    verifyEmailBox.classList.add("hidden");
  });

  openAuthBtn.addEventListener("click", () => {
    clearAuthAlerts();
    sessionStorage.removeItem("lfc_guest");
    applyAuthUI(null);
    authGateCard.scrollIntoView({ behavior: "smooth", block: "nearest" });
  });

  jumpHistoryBtn.addEventListener("click", () => {
    if (mode === "vault") switchMode("convert");
    fetchHistory();
    historyCard.scrollIntoView({ behavior: "smooth", block: "start" });
  });

  refreshHistoryBtn.addEventListener("click", () => {
    fetchHistory();
  });

  continueGuestBtn.addEventListener("click", () => {
    clearAuthAlerts();
    sessionStorage.setItem("lfc_guest", "1");
    applyAuthUI(null);
    ensureSession().catch(() => {});
  });

  logoutBtn.addEventListener("click", async () => {
    try {
      await apiJson("/api/auth/logout", { method: "POST", body: "{}" });
    } catch {}
    sessionStorage.removeItem("lfc_guest");
    hideLogin2faBox();
    resetForgotPasswordUI(false);
    applyAuthUI(null);
    authGateCard.classList.remove("hidden");
    switchAuthMode("login");
    showAuthNotice("You're signed out. Sign back in anytime or continue as a guest.");
  });

  loginForm.addEventListener("submit", async (e) => {
    e.preventDefault();
    clearAuthAlerts();
    const email = loginEmailInput.value.trim();
    const password = loginPasswordInput.value;
    if (!email || !password) {
      showAuthError("Please enter both your Email ID and Password.");
      return;
    }
    loginSubmitBtn.disabled = true;
    loginSubmitBtn.textContent = "Signing in...";
    try {
      const { res, data } = await apiJson("/api/auth/login", {
        method: "POST",
        body: JSON.stringify({ email, password }),
      });
      if (!res.ok) {
        if (data.needs_verification) {
          openVerifyBox(email);
        }
        showAuthError(data.error || "Sign in failed.");
        return;
      }
      if (data.requires_2fa && data.challenge_id) {
        pendingLogin2faChallengeId = data.challenge_id;
        loginPasswordInput.value = "";
        if (login2faHint) {
          login2faHint.textContent = `New device detected. Enter both the code sent to ${data.recovery_email_hint || "your recovery email"} and the 6-digit code from your authenticator app.`;
        }
        if (loginForm) loginForm.classList.add("hidden");
        if (login2faBox) login2faBox.classList.remove("hidden");
        showAuthNotice(data.message || "Two-factor verification codes sent.");
        setTimeout(() => login2faEmailCodeInput?.focus(), 0);
        return;
      }
      hideLogin2faBox();
      loginPasswordInput.value = "";
      forgotPwBox.classList.add("hidden");
      verifyEmailBox.classList.add("hidden");
      applyAuthUI(data.user);
    } catch {
      showAuthError("Network error while signing in.");
    } finally {
      loginSubmitBtn.disabled = false;
      loginSubmitBtn.textContent = "Sign In";
    }
  });

  forgotSubmitBtn.addEventListener("click", async () => {
    clearAuthAlerts();
    const email = forgotEmailInput.value.trim();
    if (!email) {
      showAuthError("Please enter your registered Email ID.");
      return;
    }
    forgotSubmitBtn.disabled = true;
    forgotSubmitBtn.textContent = "Sending...";
    try {
      const { res, data } = await apiJson("/api/auth/forgot-password", {
        method: "POST",
        body: JSON.stringify({ email }),
      });
      if (!res.ok) {
        showAuthError(data.error || "Could not send password reset email.");
        return;
      }
      pendingResetToken = "";
      pendingResetGrant = "";
      setResetPwUnlocked(false);
      if (data.requires_2fa && data.challenge_id) {
        pendingReset2faChallengeId = data.challenge_id;
        if (resetSingleCodeWrap) resetSingleCodeWrap.classList.add("hidden");
        if (reset2faCodeWrap) reset2faCodeWrap.classList.remove("hidden");
        if (reset2faHint) {
          reset2faHint.textContent = `Enter both the code sent to ${data.recovery_email_hint || "your recovery email"} and the 6-digit code from your authenticator app.`;
        }
        if (resetStepHint) {
          resetStepHint.textContent = "Verify both 2FA codes below to unlock the new password fields.";
        }
        if (resetRecoveryCodeInput) resetRecoveryCodeInput.value = "";
        if (resetTotpCodeInput) resetTotpCodeInput.value = "";
        if (verifyReset2faBtn) verifyReset2faBtn.disabled = true;
        setTimeout(() => resetRecoveryCodeInput?.focus(), 0);
      } else {
        pendingReset2faChallengeId = "";
        if (resetSingleCodeWrap) resetSingleCodeWrap.classList.remove("hidden");
        if (reset2faCodeWrap) reset2faCodeWrap.classList.add("hidden");
        if (resetCodeInput) resetCodeInput.value = "";
        if (verifyResetCodeBtn) verifyResetCodeBtn.disabled = true;
        if (resetStepHint) {
          resetStepHint.textContent = "Enter the 6-digit code from your email and click Verify code to unlock the new password fields.";
        }
        setTimeout(() => resetCodeInput?.focus(), 0);
      }
      showAuthNotice(data.message || "Password reset email sent.");
    } catch {
      showAuthError("Network error while sending password reset email.");
    } finally {
      forgotSubmitBtn.disabled = false;
      forgotSubmitBtn.textContent = "Send reset email";
    }
  });

  if (verifyResetCodeBtn) {
    verifyResetCodeBtn.addEventListener("click", async () => {
      clearAuthAlerts();
      const email = forgotEmailInput.value.trim();
      const code = (resetCodeInput?.value || "").replace(/\D/g, "").trim();
      if (!email || code.length !== 6) {
        showAuthError("Enter your email and the 6-digit reset code from your inbox.");
        return;
      }
      verifyResetCodeBtn.disabled = true;
      verifyResetCodeBtn.textContent = "Checking...";
      try {
        const { res, data } = await apiJson("/api/auth/verify-reset-code", {
          method: "POST",
          body: JSON.stringify({ email, code }),
        });
        if (!res.ok || !data.reset_grant) {
          pendingResetGrant = "";
          setResetPwUnlocked(false);
          showAuthError(data.error || "Incorrect or expired reset code.");
          return;
        }
        pendingResetGrant = data.reset_grant;
        setResetPwUnlocked(true, "Code verified — enter your new 16+ character password below.");
        showAuthNotice("Code verified! You can now set your new password.");
        setTimeout(() => resetNewPwInput?.focus(), 0);
      } catch {
        setResetPwUnlocked(false);
        showAuthError("Network error while verifying reset code.");
      } finally {
        verifyResetCodeBtn.disabled = (resetCodeInput?.value || "").replace(/\D/g, "").length !== 6;
        verifyResetCodeBtn.textContent = "Verify code";
      }
    });
  }

  if (verifyReset2faBtn) {
    verifyReset2faBtn.addEventListener("click", async () => {
      clearAuthAlerts();
      const recovery_code = (resetRecoveryCodeInput?.value || "").replace(/\D/g, "").trim();
      const totp_code = (resetTotpCodeInput?.value || "").replace(/\D/g, "").trim();
      if (!pendingReset2faChallengeId || recovery_code.length !== 6 || totp_code.length !== 6) {
        showAuthError("Enter both 6-digit codes (recovery email and authenticator app).");
        return;
      }
      verifyReset2faBtn.disabled = true;
      verifyReset2faBtn.textContent = "Checking...";
      try {
        const { res, data } = await apiJson("/api/auth/verify-reset-code", {
          method: "POST",
          body: JSON.stringify({
            challenge_id: pendingReset2faChallengeId,
            recovery_code,
            totp_code,
          }),
        });
        if (!res.ok || !data.reset_grant) {
          pendingResetGrant = "";
          setResetPwUnlocked(false);
          showAuthError(data.error || "Incorrect or expired verification codes.");
          return;
        }
        pendingResetGrant = data.reset_grant;
        setResetPwUnlocked(true, "Both 2FA codes verified — enter your new 16+ character password below.");
        showAuthNotice("Both 2FA codes verified! You can now set your new password.");
        setTimeout(() => resetNewPwInput?.focus(), 0);
      } catch {
        setResetPwUnlocked(false);
        showAuthError("Network error while verifying 2FA codes.");
      } finally {
        verifyReset2faBtn.disabled =
          !pendingReset2faChallengeId ||
          (resetRecoveryCodeInput?.value || "").length !== 6 ||
          (resetTotpCodeInput?.value || "").length !== 6;
        verifyReset2faBtn.textContent = "Verify both codes";
      }
    });
  }

  if (resetSubmitBtn) {
    resetSubmitBtn.addEventListener("click", async () => {
      clearAuthAlerts();
      const newPw = resetNewPwInput ? resetNewPwInput.value : "";
      const confPw = resetConfirmPwInput ? resetConfirmPwInput.value : "";
      if (!pendingResetGrant) {
        setResetPwUnlocked(false);
        showAuthError("Verify your reset code first before setting a new password.");
        return;
      }
      const pwValid =
        newPw.length >= 16 &&
        newPw.length <= 128 &&
        /[A-Z]/.test(newPw) &&
        /[a-z]/.test(newPw) &&
        /\d/.test(newPw) &&
        /[^A-Za-z0-9\s]/.test(newPw);
      if (!pwValid) {
        showAuthError("New password must be 16–128 characters with uppercase, lowercase, digit, and special character (not whitespace).");
        return;
      }
      if (newPw !== confPw) {
        showAuthError("New password and confirmation do not match.");
        return;
      }
      resetSubmitBtn.disabled = true;
      resetSubmitBtn.textContent = "Resetting...";
      try {
        const { res, data } = await apiJson("/api/auth/reset-password", {
          method: "POST",
          body: JSON.stringify({
            reset_grant: pendingResetGrant,
            new_password: newPw,
          }),
        });
        if (!res.ok) {
          showAuthError(data.error || "Could not reset password.");
          return;
        }
        resetForgotPasswordUI(false);
        applyAuthUI(data.user);
      } catch {
        showAuthError("Network error while resetting password.");
      } finally {
        resetSubmitBtn.disabled = !pendingResetGrant;
        resetSubmitBtn.textContent = "Reset password & sign in";
      }
    });
  }

  registerForm.addEventListener("submit", async (e) => {
    e.preventDefault();
    clearAuthAlerts();
    const email = regEmailInput.value.trim();
    const password = regPasswordInput.value;
    const confirm = regConfirmInput.value;
    const enable2fa = Boolean(regEnable2faToggle && regEnable2faToggle.checked);
    const recoveryEmail = (regRecoveryEmailInput?.value || "").trim();
    if (!email) {
      showAuthError("Please enter a valid Email ID.");
      return;
    }
    if (!checkPasswordChecklist(password, regRules)) {
      showAuthError("Password must be 16+ characters with uppercase, lowercase, digit, and special character.");
      return;
    }
    if (password !== confirm) {
      showAuthError("Password and Confirm Password do not match.");
      return;
    }
    if (enable2fa) {
      if (!recoveryEmail) {
        showAuthError("Please enter a recovery email address for 2-Factor Authentication.");
        return;
      }
      if (recoveryEmail.toLowerCase() === email.toLowerCase()) {
        showAuthError("Recovery email must be different from your primary account email.");
        return;
      }
    }
    regSubmitBtn.disabled = true;
    regSubmitBtn.textContent = "Sending Verification Mail...";
    try {
      const payload = { email, password };
      if (enable2fa) {
        payload.enable_2fa = true;
        payload.recovery_email = recoveryEmail;
      }
      const { res, data } = await apiJson("/api/auth/register", {
        method: "POST",
        body: JSON.stringify(payload),
      });
      if (!res.ok) {
        showAuthError(data.error || "Registration failed.");
        return;
      }
      regPasswordInput.value = "";
      regConfirmInput.value = "";
      if (regRecoveryEmailInput) regRecoveryEmailInput.value = "";
      if (regEnable2faToggle) regEnable2faToggle.checked = false;
      if (reg2faFields) reg2faFields.classList.add("hidden");
      checkPasswordChecklist("", regRules);
      openVerifyBox(data.email || email);
      showAuthNotice(data.message || "Verification email sent. Check your inbox for the 6-digit code or link.");
    } catch {
      showAuthError("Network error while creating account.");
    } finally {
      regSubmitBtn.disabled = false;
      regSubmitBtn.textContent = "Create account";
    }
  });

  verifyCodeBtn.addEventListener("click", async () => {
    clearAuthAlerts();
    const email = verifyEmailInput.value.trim();
    const code = verifyCodeInput.value.trim();
    if (!email || !code) {
      showAuthError("Enter both your Email ID and the 6-digit verification code.");
      return;
    }
    verifyCodeBtn.disabled = true;
    verifyCodeBtn.textContent = "Verifying...";
    try {
      const { res, data } = await apiJson("/api/auth/verify", {
        method: "POST",
        body: JSON.stringify({ email, code }),
      });
      if (!res.ok) {
        showAuthError(data.error || "Verification failed.");
        return;
      }
      verifyCodeInput.value = "";
      verifyEmailBox.classList.add("hidden");
      applyAuthUI(data.user);
      if (data.user && data.user.two_factor_setup_pending) {
        openTwoFactorDialog().catch(() => {});
      }
    } catch {
      showAuthError("Network error during email verification.");
    } finally {
      verifyCodeBtn.disabled = false;
      verifyCodeBtn.textContent = "Verify Email & Sign In";
    }
  });

  resendVerifyBtn.addEventListener("click", async () => {
    clearAuthAlerts();
    const email = verifyEmailInput.value.trim();
    if (!email) {
      showAuthError("Please enter your Email ID first.");
      return;
    }
    resendVerifyBtn.disabled = true;
    resendVerifyBtn.textContent = "Sending...";
    try {
      const { res, data } = await apiJson("/api/auth/resend-verification", {
        method: "POST",
        body: JSON.stringify({ email }),
      });
      if (!res.ok) {
        showAuthError(data.error || "Could not resend verification mail.");
        return;
      }
      showAuthNotice(data.message || "Verification email resent.");
    } catch {
      showAuthError("Network error while resending verification mail.");
    } finally {
      resendVerifyBtn.disabled = false;
      resendVerifyBtn.textContent = "Resend Verification Mail";
    }
  });

  let cachedUploadToken = "";
  let cachedUploadTokenExp = 0;

  window.LFCAppBridge = {
    getUser: () => currentUser,
    fmtBytes,
    directUrl,
    hasDirectBackend: () => Boolean(DIRECT_BACKEND),
    isAndroidApp,
    sendBlobToAndroid,
    getUploadToken: async () => {
      if (!DIRECT_BACKEND || !currentUser) return "";
      const now = Date.now() / 1000;
      if (cachedUploadToken && cachedUploadTokenExp - now > 90) {
        return cachedUploadToken;
      }
      try {
        const res = await fetch("/api/auth/upload-token", {
          method: "GET",
          headers: { "X-Requested-With": "LocalFileStudio" },
          cache: "no-store",
        });
        if (!res.ok) return "";
        const d = await res.json();
        if (d.upload_token) {
          cachedUploadToken = d.upload_token;
          cachedUploadTokenExp = Number(d.expires_at) || now + 540;
        }
        return cachedUploadToken;
      } catch {
        return "";
      }
    },
    clearUploadToken: () => {
      cachedUploadToken = "";
      cachedUploadTokenExp = 0;
    },
    openShareDialog,
    switchMode,
    openAuthGate: () => {
      sessionStorage.removeItem("lfc_guest");
      applyAuthUI(currentUser);
      if (!currentUser) {
        switchAuthMode("login", true);
        window.scrollTo({ top: 0, behavior: "smooth" });
      }
    },
    isGuestMode: () => sessionStorage.getItem("lfc_guest") === "1",
    copyText: copyTextHelper,
    fmtDateTime,
    addScanPages,
    getScanPageCount: () => scanPages.length,
    isScanMode: () => mode === "scan",
    showError,
    clearError,
    isCameraActive: () => Boolean(scanStream),
    restartCameraWithDevice: async (deviceId) => {
      if (!scanStream || !navigator.mediaDevices || !navigator.mediaDevices.getUserMedia) return;
      const mySeq = ++camReqSeq;
      try {
        scanStream.getTracks().forEach((t) => t.stop());
      } catch {}
      try {
        const videoConstraints = deviceId
          ? { deviceId: { exact: deviceId }, width: { ideal: 1920 }, height: { ideal: 1440 } }
          : { facingMode: { ideal: "environment" }, width: { ideal: 1920 }, height: { ideal: 1440 } };
        const stream = await navigator.mediaDevices.getUserMedia({ video: videoConstraints, audio: false });
        if (mySeq !== camReqSeq || mode !== "scan") {
          stream.getTracks().forEach((t) => { try { t.stop(); } catch {} });
          return;
        }
        scanStream = stream;
        scanVideo.srcObject = scanStream;
        scanViewfinderWrap.classList.remove("hidden");
        scanCamToggleBtn.textContent = "Stop camera";
        scanCamStatus.textContent = "Camera active";
      } catch {
        stopScanCamera();
        showError("Could not switch to the selected camera.");
      }
    },
    loadVaultFilesIntoTool: (targetMode, items) => {
      const allowed = new Set(["jpg", "jpeg", "png", "doc", "docx", "pdf"]);
      const accepted = [];
      const rejected = [];
      (items || []).forEach((it) => {
        const ext = getExt(it.name || "");
        if (!allowed.has(ext)) rejected.push(it.name);
        else accepted.push({ id: it.id, name: it.name, size: it.size || 0, mime_type: it.mime_type || "" });
      });
      if (accepted.length === 0) {
        switchMode(targetMode);
        showError(`None of the selected Vault files are supported by ${targetMode} (allowed: jpg, jpeg, png, doc, docx, pdf).`);
        return;
      }
      vaultFilesQueue = accepted;
      switchMode(targetMode);
      renderQueue();
      if (rejected.length > 0) {
        showError(`Skipped unsupported Vault file(s): ${rejected.join(", ")}. Allowed: jpg, jpeg, png, doc, docx, pdf.`);
      }
    },
  };

  window.addEventListener("pagehide", (e) => {
    stopScanCamera();
    if (!e.persisted) wipeSessionOnUnload();
  });
  window.addEventListener("pageshow", (e) => {
    if (e.persisted) {
      filesQueue = [];
      vaultFilesQueue = [];
      clearScanPages();
      currentResultData = null;
      currentBundleUrl = null;
      resultsCard.classList.add("hidden");
      resultsList.replaceChildren();
      renderQueue();
      checkBackendHealth();
      checkAuthStatus();
    }
  });
  document.addEventListener("visibilitychange", () => {
    if (document.visibilityState === "visible") pingSession();
  });
  window.addEventListener("focus", () => {
    checkBackendHealth();
    pingSession();
  });
  setInterval(() => {
    if (document.visibilityState === "visible") checkBackendHealth();
  }, 5000);
  setInterval(() => {
    if (document.visibilityState === "visible") pingSession();
  }, 10000);
  checkBackendHealth();
  handleEmailTokenInUrl().then((handled) => {
    if (!handled) checkAuthStatus();
  });
  renderQueue();
})();
