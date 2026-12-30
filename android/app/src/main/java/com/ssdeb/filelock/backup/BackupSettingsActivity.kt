package com.ssdeb.filelock.backup

import android.app.TimePickerDialog
import android.content.ActivityNotFoundException
import android.content.Intent
import android.net.Uri
import android.os.Bundle
import android.view.View
import android.widget.AdapterView
import android.widget.ArrayAdapter
import android.widget.Button
import android.widget.CheckBox
import android.widget.EditText
import android.widget.LinearLayout
import android.widget.ProgressBar
import android.widget.Spinner
import android.widget.Switch
import android.widget.TextView
import android.widget.Toast
import androidx.activity.enableEdgeToEdge
import androidx.activity.result.contract.ActivityResultContracts
import androidx.appcompat.app.AppCompatActivity
import androidx.core.view.ViewCompat
import androidx.core.view.WindowInsetsCompat
import androidx.core.view.WindowInsetsControllerCompat
import com.ssdeb.filelock.BuildConfig
import com.ssdeb.filelock.R
import java.text.DateFormat
import java.util.Date
import java.util.Locale
import java.util.concurrent.Executors

/**
 * In-app native Auto Backup settings screen (no separate launcher entry).
 * Launched seamlessly from inside the File Lock Android app via FileLockJsBridge.
 */
class BackupSettingsActivity : AppCompatActivity() {

    private lateinit var configStore: BackupConfigStore
    private lateinit var apiClient: BackupApiClient
    private val ioExecutor = Executors.newSingleThreadExecutor()

    private lateinit var loadingBar: ProgressBar
    private lateinit var accountEmailText: TextView
    private lateinit var driveStatusText: TextView
    private lateinit var linkAccountBtn: Button
    private lateinit var connectDriveBtn: Button
    private lateinit var enabledSwitch: Switch
    private lateinit var modeSpinner: Spinner
    private lateinit var dailyRow: LinearLayout
    private lateinit var intervalRow: LinearLayout
    private lateinit var timeBtn: Button
    private lateinit var intervalEdit: EditText
    private lateinit var dayChecks: List<CheckBox>
    private lateinit var wifiOnlySwitch: Switch
    private lateinit var chargingOnlySwitch: Switch
    private lateinit var useMcpSwitch: Switch
    private lateinit var layoutPreviewText: TextView
    private lateinit var ocrSwitch: Switch
    private lateinit var aiSwitch: Switch
    private lateinit var catPhotosCheck: CheckBox
    private lateinit var catDocsCheck: CheckBox
    private lateinit var catDownloadsCheck: CheckBox
    private lateinit var safInfoText: TextView
    private lateinit var saveBtn: Button
    private lateinit var runNowBtn: Button
    private lateinit var lastRunText: TextView

    private var selectedTime = "23:45"
    private var currentSettings = BackupSettings()
    private var currentDriveStatus: DriveStatus? = null

    private val permissionsLauncher = registerForActivityResult(
        ActivityResultContracts.RequestMultiplePermissions()
    ) { results ->
        val grantedAny = results.values.any { it }
        Toast.makeText(
            this,
            if (grantedAny) "Media permissions updated." else "Permissions denied. You can still use Add folder.",
            Toast.LENGTH_SHORT,
        ).show()
        updateSafInfo()
    }

    private val folderPickerLauncher = registerForActivityResult(
        ActivityResultContracts.OpenDocumentTree()
    ) { uri: Uri? ->
        if (uri != null) {
            runCatching {
                contentResolver.takePersistableUriPermission(
                    uri,
                    Intent.FLAG_GRANT_READ_URI_PERMISSION,
                )
            }
            configStore.addSafFolderUri(uri.toString())
            updateSafInfo()
            Toast.makeText(this, "Folder added to Android Auto Backup.", Toast.LENGTH_SHORT).show()
        }
    }

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        enableEdgeToEdge()
        setContentView(R.layout.activity_backup_settings)

        configStore = BackupConfigStore(this)
        apiClient = BackupApiClient(configStore)

        val root = findViewById<LinearLayout>(R.id.backupRoot)
        val insetsController = WindowInsetsControllerCompat(window, window.decorView)
        insetsController.isAppearanceLightStatusBars = true
        insetsController.isAppearanceLightNavigationBars = true
        ViewCompat.setOnApplyWindowInsetsListener(root) { view, insets ->
            val bars = insets.getInsets(
                WindowInsetsCompat.Type.systemBars() or WindowInsetsCompat.Type.displayCutout()
            )
            view.setPadding(bars.left, bars.top, bars.right, bars.bottom)
            insets
        }

        bindViews()
        setupListeners()

        currentSettings = configStore.loadSettings()
        currentDriveStatus = configStore.loadDriveStatus()
        applySettingsToUi(currentSettings)
        renderAccountAndDrive()
        renderLastRun()
        updateSafInfo()

        refreshFromServer(autoLinkIfCookiePresent = true)
    }

    override fun onResume() {
        super.onResume()
        renderLastRun()
        updateSafInfo()
        if (apiClient.hasAuthAvailable()) {
            refreshDriveStatusOnly()
        }
    }

    private fun bindViews() {
        loadingBar = findViewById(R.id.backupLoadingBar)
        accountEmailText = findViewById(R.id.backupAccountEmail)
        driveStatusText = findViewById(R.id.backupDriveStatusText)
        linkAccountBtn = findViewById(R.id.backupLinkAccountBtn)
        connectDriveBtn = findViewById(R.id.backupConnectDriveBtn)
        enabledSwitch = findViewById(R.id.backupEnabledSwitch)
        modeSpinner = findViewById(R.id.backupModeSpinner)
        dailyRow = findViewById(R.id.backupDailyRow)
        intervalRow = findViewById(R.id.backupIntervalRow)
        timeBtn = findViewById(R.id.backupTimeBtn)
        intervalEdit = findViewById(R.id.backupIntervalEdit)
        dayChecks = listOf(
            findViewById(R.id.daySun),
            findViewById(R.id.dayMon),
            findViewById(R.id.dayTue),
            findViewById(R.id.dayWed),
            findViewById(R.id.dayThu),
            findViewById(R.id.dayFri),
            findViewById(R.id.daySat),
        )
        wifiOnlySwitch = findViewById(R.id.backupWifiOnlySwitch)
        chargingOnlySwitch = findViewById(R.id.backupChargingOnlySwitch)
        useMcpSwitch = findViewById(R.id.backupUseMcpSwitch)
        layoutPreviewText = findViewById(R.id.backupLayoutPreview)
        ocrSwitch = findViewById(R.id.backupOcrSwitch)
        aiSwitch = findViewById(R.id.backupAiSwitch)
        catPhotosCheck = findViewById(R.id.catPhotosCheck)
        catDocsCheck = findViewById(R.id.catDocumentsCheck)
        catDownloadsCheck = findViewById(R.id.catDownloadsCheck)
        safInfoText = findViewById(R.id.backupSafInfoText)
        saveBtn = findViewById(R.id.backupSaveBtn)
        runNowBtn = findViewById(R.id.backupRunNowBtn)
        lastRunText = findViewById(R.id.backupLastRunText)

        modeSpinner.adapter = ArrayAdapter(
            this,
            android.R.layout.simple_spinner_dropdown_item,
            listOf("Daily", "Every N hours", "Manual only"),
        )
    }

    private fun setupListeners() {
        findViewById<Button>(R.id.backupBackBtn).setOnClickListener { finish() }
        findViewById<Button>(R.id.backupRefreshBtn).setOnClickListener {
            refreshFromServer(autoLinkIfCookiePresent = true)
        }

        modeSpinner.onItemSelectedListener = object : AdapterView.OnItemSelectedListener {
            override fun onItemSelected(parent: AdapterView<*>?, view: View?, position: Int, id: Long) {
                dailyRow.visibility = if (position == 0) View.VISIBLE else View.GONE
                intervalRow.visibility = if (position == 1) View.VISIBLE else View.GONE
            }

            override fun onNothingSelected(parent: AdapterView<*>?) {}
        }

        timeBtn.setOnClickListener {
            val parts = BackupSettings.sanitizeScheduleTime(selectedTime).split(":")
            val hour = parts[0].toInt()
            val minute = parts[1].toInt()
            TimePickerDialog(this, { _, pickedHour, pickedMin ->
                selectedTime = String.format(Locale.US, "%02d:%02d", pickedHour, pickedMin)
                timeBtn.text = selectedTime
            }, hour, minute, true).show()
        }

        useMcpSwitch.setOnCheckedChangeListener { _, checked ->
            updateLayoutPreview(checked)
            ocrSwitch.isEnabled = checked
            aiSwitch.isEnabled = checked
        }

        linkAccountBtn.setOnClickListener {
            linkDeviceFromWebViewSession()
        }

        connectDriveBtn.setOnClickListener {
            startDriveOAuthInBrowser()
        }

        findViewById<Button>(R.id.backupPermBtn).setOnClickListener {
            permissionsLauncher.launch(AndroidBackupRunner.requiredPermissions())
        }

        findViewById<Button>(R.id.backupAddFolderBtn).setOnClickListener {
            runCatching { folderPickerLauncher.launch(null) }
                .onFailure {
                    Toast.makeText(this, "No folder picker available on this device.", Toast.LENGTH_SHORT).show()
                }
        }

        findViewById<Button>(R.id.backupClearFoldersBtn).setOnClickListener {
            configStore.clearSafFolderUris()
            updateSafInfo()
            Toast.makeText(this, "Cleared added SAF folders.", Toast.LENGTH_SHORT).show()
        }

        saveBtn.setOnClickListener {
            saveAndSyncSettings()
        }

        runNowBtn.setOnClickListener {
            if (!configStore.isSignedIn()) {
                Toast.makeText(this, "Sign in and tap Link Device before backing up.", Toast.LENGTH_SHORT).show()
                return@setOnClickListener
            }
            val queued = BackupScheduler.enqueueManualBackup(this)
            Toast.makeText(
                this,
                if (queued) "Auto Backup started in background." else "Unable to queue backup right now.",
                Toast.LENGTH_SHORT,
            ).show()
        }

        findViewById<Button>(R.id.backupResetDedupBtn).setOnClickListener {
            configStore.clearDedupCache()
            Toast.makeText(this, "Uploaded file index cleared.", Toast.LENGTH_SHORT).show()
            renderLastRun()
        }
    }

    private fun readSettingsFromUi(): BackupSettings {
        val mode = when (modeSpinner.selectedItemPosition) {
            1 -> "interval"
            2 -> "manual"
            else -> "daily"
        }
        val interval = intervalEdit.text.toString().trim().toIntOrNull()?.coerceIn(1, 168) ?: 24
        val days = dayChecks.mapIndexedNotNull { idx, cb -> if (cb.isChecked) idx else null }
            .ifEmpty { listOf(0, 1, 2, 3, 4, 5, 6) }
        val cats = buildList {
            if (catPhotosCheck.isChecked) add("photos")
            if (catDocsCheck.isChecked) add("documents")
            if (catDownloadsCheck.isChecked) add("downloads")
        }
        val useMcp = useMcpSwitch.isChecked
        return currentSettings.copy(
            enabled = enabledSwitch.isChecked,
            scheduleMode = mode,
            scheduleTime = selectedTime,
            intervalHours = interval,
            daysOfWeek = days,
            useMcp = useMcp,
            mcpSortUseOcr = ocrSwitch.isChecked,
            mcpSortUseAi = aiSwitch.isChecked,
            folderLayout = if (useMcp) "domain/date" else "date",
            mobileCategories = cats,
            wifiOnly = wifiOnlySwitch.isChecked,
            chargingOnly = chargingOnlySwitch.isChecked,
        ).normalized()
    }

    private fun applySettingsToUi(settings: BackupSettings) {
        val norm = settings.normalized()
        enabledSwitch.isChecked = norm.enabled
        modeSpinner.setSelection(
            when (norm.scheduleMode) {
                "interval" -> 1
                "manual" -> 2
                else -> 0
            },
        )
        selectedTime = norm.scheduleTime
        timeBtn.text = selectedTime
        intervalEdit.setText(norm.intervalHours.toString())
        dayChecks.forEachIndexed { idx, cb -> cb.isChecked = idx in norm.daysOfWeek }
        wifiOnlySwitch.isChecked = norm.wifiOnly
        chargingOnlySwitch.isChecked = norm.chargingOnly
        useMcpSwitch.isChecked = norm.useMcp
        ocrSwitch.isChecked = norm.mcpSortUseOcr
        aiSwitch.isChecked = norm.mcpSortUseAi
        ocrSwitch.isEnabled = norm.useMcp
        aiSwitch.isEnabled = norm.useMcp
        catPhotosCheck.isChecked = "photos" in norm.mobileCategories
        catDocsCheck.isChecked = "documents" in norm.mobileCategories
        catDownloadsCheck.isChecked = "downloads" in norm.mobileCategories
        updateLayoutPreview(norm.useMcp)
    }

    private fun updateLayoutPreview(useMcp: Boolean) {
        val root = BackupSettings.sanitizeFolderSegment(currentSettings.remoteRootFolder, "DailyBackup")
        layoutPreviewText.text = if (useMcp) {
            "ON: $root/<Domain>/YYYY-MM-DD/ + $root/_manifests/"
        } else {
            "OFF (skips MCP): $root/YYYY-MM-DD/ + $root/_manifests/"
        }
    }

    private fun renderAccountAndDrive() {
        val email = configStore.expectedEmail
        val linked = configStore.pairingToken.isNotBlank()
        accountEmailText.text = when {
            email.isNotBlank() && linked -> "Signed in: $email (device linked)"
            email.isNotBlank() -> "Signed in: $email (tap Link Device for background sync)"
            else -> getString(R.string.backup_not_signed_in)
        }
        val drive = currentDriveStatus
        driveStatusText.text = when {
            drive == null -> getString(R.string.backup_drive_unknown)
            drive.connected && !drive.emailMatches ->
                "Drive EMAIL MISMATCH: ${drive.driveEmail ?: "unknown"} != ${drive.expectedEmail}. Reconnect with same email."
            drive.isReadyForBackup ->
                "Google Drive: Connected (${drive.driveEmail}) [drive.file]"
            !drive.oauthConfigured ->
                "Google Drive OAuth is not configured on the server yet."
            else -> "Google Drive: Not connected (must use $email)"
        }
        linkAccountBtn.text = if (linked) "Re-link" else getString(R.string.backup_link_device)
        connectDriveBtn.text = if (drive?.isReadyForBackup == true) "Reconnect" else getString(R.string.backup_connect_drive)
    }

    private fun renderLastRun() {
        val last = configStore.loadLastRun()
        val indexed = configStore.getDedupCount()
        if (last.status == "never" || last.timestampMs <= 0L) {
            lastRunText.text = "No backups have run on this device yet.\nIndexed files: $indexed"
            return
        }
        val whenStr = DateFormat.getDateTimeInstance(DateFormat.MEDIUM, DateFormat.SHORT).format(Date(last.timestampMs))
        val mcpLabel = if (last.useMcp) "MCP ON" else "MCP OFF"
        val errLine = if (last.errorMessage.isNotBlank()) "\nError: ${last.errorMessage}" else ""
        val summaryLine = if (last.remoteSummary.isNotBlank()) "\n${last.remoteSummary}" else ""
        lastRunText.text = "Status: ${last.status.uppercase(Locale.ROOT)} ($mcpLabel)\nTime: $whenStr\nUploaded: ${last.uploadedCount} | Skipped: ${last.skippedCount} | Indexed: $indexed$summaryLine$errLine"
    }

    private fun updateSafInfo() {
        val mediaOk = AndroidBackupRunner.hasMediaPermission(this)
        val safCount = configStore.getSafFolderUris().size
        val permLabel = if (mediaOk) "Media permission: Granted" else "Media permission: Needed for Photos"
        safInfoText.text = "$permLabel | Added SAF folders: $safCount\nOn Android 13+, tap Add folder to include Documents or Downloads safely."
    }

    private fun setBusy(busy: Boolean) {
        loadingBar.visibility = if (busy) View.VISIBLE else View.GONE
        saveBtn.isEnabled = !busy
        runNowBtn.isEnabled = !busy
        linkAccountBtn.isEnabled = !busy
        connectDriveBtn.isEnabled = !busy
    }

    private fun refreshFromServer(autoLinkIfCookiePresent: Boolean) {
        if (!apiClient.hasAuthAvailable()) {
            renderAccountAndDrive()
            return
        }
        setBusy(true)
        ioExecutor.execute {
            runCatching {
                val (email, settings) = apiClient.getSettings()
                val drive = apiClient.getDriveStatus()
                if (autoLinkIfCookiePresent && configStore.pairingToken.isBlank() && email.isNotBlank()) {
                    runCatching { apiClient.createPairingToken("Android Auto Backup") }
                }
                Triple(email, settings, drive)
            }.onSuccess { (_, settings, drive) ->
                currentSettings = settings
                currentDriveStatus = drive
                BackupScheduler.applySchedule(this, configStore)
                runOnUiThread {
                    if (isFinishing || isDestroyed) return@runOnUiThread
                    setBusy(false)
                    applySettingsToUi(settings)
                    renderAccountAndDrive()
                }
            }.onFailure { err ->
                runOnUiThread {
                    if (isFinishing || isDestroyed) return@runOnUiThread
                    setBusy(false)
                    renderAccountAndDrive()
                    val msg = if (err is BackupApiError && err.httpStatus == 401) {
                        "Sign in inside File Studio first."
                    } else {
                        err.message ?: "Could not sync backup settings."
                    }
                    Toast.makeText(this, msg, Toast.LENGTH_SHORT).show()
                }
            }
        }
    }

    private fun refreshDriveStatusOnly() {
        ioExecutor.execute {
            runCatching { apiClient.getDriveStatus() }.onSuccess { drive ->
                currentDriveStatus = drive
                runOnUiThread {
                    if (!isFinishing && !isDestroyed) renderAccountAndDrive()
                }
            }
        }
    }

    private fun linkDeviceFromWebViewSession() {
        setBusy(true)
        ioExecutor.execute {
            runCatching {
                // If an old pairing token expired/was revoked, fall back to the live WebView session cookie.
                val (email, settings) = try {
                    apiClient.getSettings()
                } catch (e: BackupApiError) {
                    if (e.httpStatus == 401 && apiClient.hasWebViewSessionCookie()) {
                        configStore.pairingToken = ""
                        configStore.pairingTokenId = ""
                        apiClient.getSettings()
                    } else {
                        throw e
                    }
                }
                if (email.isBlank()) throw BackupApiError(401, "not_signed_in", "Sign in inside File Studio first.")
                apiClient.createPairingToken("Android Auto Backup")
                val drive = apiClient.getDriveStatus()
                settings to drive
            }.onSuccess { (settings, drive) ->
                currentSettings = settings
                currentDriveStatus = drive
                BackupScheduler.applySchedule(this, configStore)
                runOnUiThread {
                    if (isFinishing || isDestroyed) return@runOnUiThread
                    setBusy(false)
                    applySettingsToUi(settings)
                    renderAccountAndDrive()
                    Toast.makeText(this, "Device linked for background Auto Backup.", Toast.LENGTH_SHORT).show()
                }
            }.onFailure { err ->
                runOnUiThread {
                    if (isFinishing || isDestroyed) return@runOnUiThread
                    setBusy(false)
                    Toast.makeText(this, err.message ?: "Sign in inside File Studio first.", Toast.LENGTH_LONG).show()
                }
            }
        }
    }

    private fun saveAndSyncSettings() {
        val updated = readSettingsFromUi()
        if (updated.enabled && !configStore.isSignedIn()) {
            Toast.makeText(this, "Sign in and tap Link Device before enabling scheduled backups.", Toast.LENGTH_LONG).show()
            return
        }
        currentSettings = updated
        configStore.saveSettings(updated)
        BackupScheduler.applySchedule(this, configStore)

        if (!apiClient.hasAuthAvailable()) {
            Toast.makeText(this, "Saved locally. Sign in to sync with File Studio.", Toast.LENGTH_SHORT).show()
            return
        }

        setBusy(true)
        ioExecutor.execute {
            runCatching {
                apiClient.updateSettings(updated.toAndroidPatchJson())
            }.onSuccess { (_, remoteSettings) ->
                currentSettings = remoteSettings
                BackupScheduler.applySchedule(this, configStore)
                runOnUiThread {
                    if (isFinishing || isDestroyed) return@runOnUiThread
                    setBusy(false)
                    applySettingsToUi(remoteSettings)
                    Toast.makeText(this, "Auto Backup settings saved and scheduled.", Toast.LENGTH_SHORT).show()
                }
            }.onFailure { err ->
                runOnUiThread {
                    if (isFinishing || isDestroyed) return@runOnUiThread
                    setBusy(false)
                    Toast.makeText(this, "Saved locally; server sync failed: ${err.message}", Toast.LENGTH_LONG).show()
                }
            }
        }
    }

    private fun startDriveOAuthInBrowser() {
        if (!apiClient.hasAuthAvailable()) {
            Toast.makeText(this, "Sign in inside File Studio first.", Toast.LENGTH_SHORT).show()
            return
        }
        setBusy(true)
        ioExecutor.execute {
            runCatching {
                apiClient.startDriveConnect(redirectAfter = "${BuildConfig.APP_URL}?tab=backup")
            }.onSuccess { authUrl ->
                runOnUiThread {
                    if (isFinishing || isDestroyed) return@runOnUiThread
                    setBusy(false)
                    try {
                        startActivity(Intent(Intent.ACTION_VIEW, Uri.parse(authUrl)))
                        Toast.makeText(
                            this,
                            "Select ${configStore.expectedEmail.ifBlank { "the same email" }} in Google Drive.",
                            Toast.LENGTH_LONG,
                        ).show()
                    } catch (_: ActivityNotFoundException) {
                        Toast.makeText(this, "No browser app found to complete Google sign-in.", Toast.LENGTH_SHORT).show()
                    }
                }
            }.onFailure { err ->
                runOnUiThread {
                    if (isFinishing || isDestroyed) return@runOnUiThread
                    setBusy(false)
                    Toast.makeText(this, err.message ?: "Could not start Google Drive connection.", Toast.LENGTH_LONG).show()
                }
            }
        }
    }

    override fun onDestroy() {
        ioExecutor.shutdown()
        super.onDestroy()
    }
}
