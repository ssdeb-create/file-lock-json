package com.ssdeb.filelock.backup

import android.Manifest
import android.app.NotificationChannel
import android.app.NotificationManager
import android.content.ContentUris
import android.content.Context
import android.content.pm.PackageManager
import android.net.Uri
import android.os.Build
import android.provider.DocumentsContract
import android.provider.MediaStore
import android.util.Base64
import android.webkit.MimeTypeMap
import androidx.core.app.NotificationCompat
import androidx.core.content.ContextCompat
import com.ssdeb.filelock.R
import org.json.JSONArray
import org.json.JSONObject
import java.text.SimpleDateFormat
import java.util.Date
import java.util.Locale
import java.util.TimeZone

/**
 * Executes an Android Auto Backup run:
 * 1. Confirms signed-in user and fetches/syncs settings (honoring live MCP ON/OFF toggle).
 * 2. Fetches short-lived Drive token (`drive.file` scope) & enforces same-email match.
 * 3. Scans enabled categories via Scoped Storage MediaStore + persisted SAF folder trees.
 * 4. Deduplicates unchanged files via BackupConfigStore (URI + size + lastModified).
 * 5. When useMcp=true: classifies via POST /api/backup/classify -> <root>/<Domain>/<YYYY-MM-DD>/.
 *    When useMcp=false: skips MCP completely -> <root>/<YYYY-MM-DD>/.
 * 6. Upserts <root>/_manifests/_manifest_<YYYY-MM-DD>.json without deleting any Drive files.
 * 7. Reports run telemetry to POST /api/backup/runs with deviceType="android".
 */
class AndroidBackupRunner(
    private val context: Context,
    private val configStore: BackupConfigStore = BackupConfigStore(context),
    private val apiClient: BackupApiClient = BackupApiClient(configStore),
) {
    private data class CandidateFile(
        val fileKey: String,
        val uri: Uri,
        val name: String,
        val mimeType: String,
        val sizeBytes: Long,
        val lastModifiedMs: Long,
        val createdMs: Long,
        val category: String,
    )

    fun run(forceManual: Boolean): BackupRunResult {
        val startedAtSec = System.currentTimeMillis() / 1000.0
        var runId: String? = null
        var activeSettings = configStore.loadSettings()
        val dateStr = formatDateUtc(System.currentTimeMillis())

        if (!configStore.isSignedIn()) {
            val msg = "Sign in to File Studio before running Auto Backup."
            recordLocalFailure(msg, activeSettings.useMcp)
            return BackupRunResult("error", 0, 0, 1, activeSettings.useMcp, activeSettings.folderLayout, "", msg, retryable = false)
        }

        // Sync remote settings so toggling MCP ON/OFF or disabling backup on web takes effect immediately.
        var expectedEmail = configStore.expectedEmail
        try {
            val (remoteEmail, remoteSettings) = apiClient.getSettings()
            if (remoteEmail.isNotBlank()) expectedEmail = remoteEmail
            activeSettings = remoteSettings
            BackupScheduler.applySchedule(context, configStore)
        } catch (e: BackupApiError) {
            if (e.httpStatus == 401) {
                recordLocalFailure("Session expired. Open File Studio and re-link Auto Backup.", activeSettings.useMcp)
                return BackupRunResult("error", 0, 0, 1, activeSettings.useMcp, activeSettings.folderLayout, "", e.message, retryable = false)
            }
            if (e.httpStatus == 0) {
                return BackupRunResult("error", 0, 0, 1, activeSettings.useMcp, activeSettings.folderLayout, "", e.message, retryable = true)
            }
        }

        if (!forceManual) {
            if (!activeSettings.enabled || activeSettings.scheduleMode == "manual") {
                return BackupRunResult("ok-empty", 0, 0, 0, activeSettings.useMcp, activeSettings.folderLayout, "Skipped (disabled/manual).")
            }
            if (activeSettings.scheduleMode == "daily") {
                val todayApiDay = BackupScheduler.calendarDayToApiDay(java.util.Calendar.getInstance().get(java.util.Calendar.DAY_OF_WEEK))
                if (todayApiDay !in activeSettings.daysOfWeek) {
                    return BackupRunResult("ok-empty", 0, 0, 0, activeSettings.useMcp, activeSettings.folderLayout, "Skipped (day not scheduled).")
                }
            }
        }

        val rootFolder = BackupSettings.sanitizeFolderSegment(activeSettings.remoteRootFolder, "DailyBackup")
        val useMcp = activeSettings.useMcp
        val folderLayout = if (useMcp) "domain/date" else "date"

        runId = runCatching {
            apiClient.reportRun(
                status = "running",
                fileCount = 0,
                skippedCount = 0,
                useMcp = useMcp,
                folderLayout = folderLayout,
                remoteSummary = "Starting Android backup ($folderLayout)...",
                startedAtEpochSec = startedAtSec,
            )
        }.getOrNull()

        return try {
            // 1. Obtain short-lived Google Drive token & enforce same-email match.
            val driveToken = apiClient.fetchDriveAccessToken(expectedEmail)
            val driveClient = GoogleDriveClient(driveToken.accessToken)
            driveClient.verifyEmailMatchesIfAvailable(expectedEmail)

            // 2. Collect local files matching enabled categories & constraints.
            val maxBytes = if (activeSettings.maxFileSizeMB > 0) {
                activeSettings.maxFileSizeMB.toLong() * 1024L * 1024L
            } else {
                Long.MAX_VALUE
            }
            val candidates = collectCandidates(activeSettings, maxBytes)
            if (candidates.isEmpty()) {
                val summary = if (activeSettings.mobileCategories.isEmpty() && configStore.getSafFolderUris().isEmpty()) {
                    "No categories or folders selected."
                } else {
                    "No eligible files found (check media permissions or selected folders)."
                }
                finishRun(runId, "ok-empty", 0, 0, 0, useMcp, folderLayout, summary, "", startedAtSec, false)
            } else {
                var uploaded = 0
                var skipped = 0
                var errors = 0
                var lastErr = ""
                val knownFolders = mutableListOf<ClassifyFolderHint>()
                val manifestEntries = JSONArray()

                for (item in candidates) {
                    if (configStore.isAlreadyUploaded(item.fileKey, item.sizeBytes, item.lastModifiedMs, rootFolder, expectedEmail)) {
                        skipped++
                        continue
                    }

                    try {
                        val domainFolder = if (useMcp) {
                            classifyForDomain(item, knownFolders, activeSettings)
                        } else {
                            null
                        }

                        val pathSegments = if (useMcp && !domainFolder.isNullOrBlank()) {
                            listOf(rootFolder, domainFolder, dateStr)
                        } else {
                            listOf(rootFolder, dateStr)
                        }
                        val targetFolderId = driveClient.ensureFolderPath(pathSegments)
                        val (driveFileId, uploadedName) = driveClient.uploadFileSafe(
                            parentId = targetFolderId,
                            filename = item.name,
                            mimeType = item.mimeType,
                            sizeBytes = item.sizeBytes,
                            openStream = { context.contentResolver.openInputStream(item.uri) },
                        )
                        val remotePath = (pathSegments + uploadedName).joinToString("/")
                        configStore.markUploaded(
                            fileKey = item.fileKey,
                            sizeBytes = item.sizeBytes,
                            lastModifiedMs = item.lastModifiedMs,
                            remoteRootFolder = rootFolder,
                            accountEmail = expectedEmail,
                            driveFileId = driveFileId,
                            remotePath = remotePath,
                            domain = domainFolder,
                            remoteDate = dateStr,
                        )
                        manifestEntries.put(
                            JSONObject()
                                .put("name", uploadedName)
                                .put("originalName", item.name)
                                .put("category", item.category)
                                .put("domain", domainFolder ?: JSONObject.NULL)
                                .put("remotePath", remotePath)
                                .put("driveFileId", driveFileId)
                                .put("size", item.sizeBytes)
                                .put("lastModified", item.lastModifiedMs)
                                .put("mimeType", item.mimeType)
                                .put("uploadedAt", formatIsoUtc(System.currentTimeMillis())),
                        )
                        uploaded++
                    } catch (e: BackupApiError) {
                        if (e.code == "email_mismatch" || e.httpStatus == 401) throw e
                        errors++
                        lastErr = e.message
                    } catch (e: Exception) {
                        errors++
                        lastErr = e.message ?: "Upload failed for ${item.name}"
                    }
                }

                // 3. Upsert daily manifest in <root>/_manifests/_manifest_<YYYY-MM-DD>.json (never delete).
                if (manifestEntries.length() > 0) {
                    runCatching {
                        val manifestDirId = driveClient.ensureFolderPath(listOf(rootFolder, "_manifests"))
                        val manifestName = "_manifest_$dateStr.json"
                        val existingEntry = driveClient.findFileInFolder(manifestName, manifestDirId)
                        val merged = mergeManifestJson(
                            existingText = existingEntry?.let { driveClient.downloadTextFile(it.id) },
                            dateStr = dateStr,
                            rootFolder = rootFolder,
                            useMcp = useMcp,
                            folderLayout = folderLayout,
                            newEntries = manifestEntries,
                        )
                        driveClient.upsertJsonFile(manifestDirId, manifestName, merged.toString(2))
                    }.onFailure {
                        lastErr = if (lastErr.isBlank()) "Manifest update failed: ${it.message}" else lastErr
                    }
                }

                val status = when {
                    errors > 0 && uploaded == 0 -> "error"
                    errors > 0 -> "partial"
                    uploaded == 0 -> "ok-empty"
                    else -> "ok"
                }
                val layoutHint = if (useMcp) "$rootFolder/<Domain>/$dateStr/" else "$rootFolder/$dateStr/"
                val summary = "$layoutHint ($uploaded uploaded, $skipped skipped${if (errors > 0) ", $errors failed" else ""})"
                finishRun(
                    runId = runId,
                    status = status,
                    uploaded = uploaded,
                    skipped = skipped,
                    errors = errors,
                    useMcp = useMcp,
                    folderLayout = folderLayout,
                    summary = summary,
                    errorMsg = lastErr,
                    startedAtSec = startedAtSec,
                    retryable = status == "error" && errors > 0,
                )
            }
        } catch (e: BackupApiError) {
            val retryable = e.httpStatus == 0 || e.httpStatus >= 500
            finishRun(runId, "error", 0, 0, 1, useMcp, folderLayout, "", e.message, startedAtSec, retryable)
        } catch (e: Exception) {
            val msg = e.message ?: "Unexpected Android backup error."
            finishRun(runId, "error", 0, 0, 1, useMcp, folderLayout, "", msg, startedAtSec, retryable = true)
        }
    }

    private fun classifyForDomain(
        item: CandidateFile,
        knownFolders: MutableList<ClassifyFolderHint>,
        settings: BackupSettings,
    ): String {
        val excerpt = readTextExcerptIfSmall(item.uri, item.mimeType, item.sizeBytes)
        val contentBase64 = if (excerpt.isEmpty() && settings.mcpSortUseOcr && shouldAttachBase64(item.mimeType, item.sizeBytes)) {
            readBase64Capped(item.uri, MAX_CLASSIFY_BASE64_BYTES)
        } else {
            null
        }
        return runCatching {
            val res = apiClient.classifyFile(
                fileName = item.name,
                mimeType = item.mimeType,
                sizeBytes = item.sizeBytes,
                excerpt = excerpt,
                contentBase64 = contentBase64,
                knownFolders = knownFolders,
                useMcp = true,
                useAi = settings.mcpSortUseAi,
                useOcr = settings.mcpSortUseOcr,
            )
            val folder = BackupSettings.sanitizeFolderSegment(res.folder ?: "Uncategorized", "Uncategorized")
            if (knownFolders.none { it.name.equals(folder, ignoreCase = true) }) {
                knownFolders.add(ClassifyFolderHint(folder, res.folderDescription))
            }
            folder
        }.getOrDefault(fallbackDomainForMime(item.mimeType, item.category))
    }

    private fun fallbackDomainForMime(mimeType: String, category: String): String {
        val m = mimeType.lowercase(Locale.ROOT)
        return when {
            m.startsWith("image/") || m.startsWith("video/") -> "Media"
            m == "application/pdf" || m.contains("word") || m.contains("sheet") || m.contains("presentation") || m.startsWith("text/") -> "Documents"
            category == "photos" -> "Media"
            category == "documents" -> "Documents"
            else -> "General"
        }
    }

    private fun finishRun(
        runId: String?,
        status: String,
        uploaded: Int,
        skipped: Int,
        errors: Int,
        useMcp: Boolean,
        folderLayout: String,
        summary: String,
        errorMsg: String,
        startedAtSec: Double,
        retryable: Boolean,
    ): BackupRunResult {
        val finishedAtSec = System.currentTimeMillis() / 1000.0
        configStore.saveLastRun(
            LastRunSummary(
                status = status,
                timestampMs = System.currentTimeMillis(),
                uploadedCount = uploaded,
                skippedCount = skipped,
                useMcp = useMcp,
                remoteSummary = summary,
                errorMessage = errorMsg,
            ),
        )
        runCatching {
            apiClient.reportRun(
                runId = runId,
                status = status,
                fileCount = uploaded,
                skippedCount = skipped,
                useMcp = useMcp,
                folderLayout = folderLayout,
                remoteSummary = summary,
                errorMessage = errorMsg,
                startedAtEpochSec = startedAtSec,
                finishedAtEpochSec = finishedAtSec,
            )
        }
        postCompletionNotification(status, uploaded, skipped, errorMsg)
        return BackupRunResult(status, uploaded, skipped, errors, useMcp, folderLayout, summary, errorMsg, retryable)
    }

    private fun recordLocalFailure(message: String, useMcp: Boolean) {
        configStore.saveLastRun(
            LastRunSummary(
                status = "error",
                timestampMs = System.currentTimeMillis(),
                uploadedCount = 0,
                skippedCount = 0,
                useMcp = useMcp,
                remoteSummary = "",
                errorMessage = message,
            ),
        )
    }

    private fun collectCandidates(settings: BackupSettings, maxBytes: Long): List<CandidateFile> {
        val seenKeys = HashSet<String>()
        val results = mutableListOf<CandidateFile>()
        val enabled = settings.mobileCategories.toSet()

        fun addIfEligible(candidate: CandidateFile) {
            if (candidate.sizeBytes <= 0L || candidate.sizeBytes > maxBytes) return
            if (shouldSkipFilename(candidate.name)) return
            if (!matchesDateMode(candidate, settings.dateMatchMode)) return
            if (seenKeys.add(candidate.fileKey)) {
                results.add(candidate)
            }
        }

        if ("photos" in enabled && hasMediaPermission(context)) {
            queryMediaCollection(
                collection = MediaStore.Images.Media.EXTERNAL_CONTENT_URI,
                category = "photos",
                defaultMime = "image/jpeg",
                onItem = ::addIfEligible,
            )
            queryMediaCollection(
                collection = MediaStore.Video.Media.EXTERNAL_CONTENT_URI,
                category = "photos",
                defaultMime = "video/mp4",
                onItem = ::addIfEligible,
            )
        }

        if ("downloads" in enabled && Build.VERSION.SDK_INT >= Build.VERSION_CODES.Q) {
            queryMediaCollection(
                collection = MediaStore.Downloads.EXTERNAL_CONTENT_URI,
                category = "downloads",
                defaultMime = "application/octet-stream",
                onItem = ::addIfEligible,
            )
        } else if ("downloads" in enabled && hasLegacyReadPermission(context)) {
            queryLegacyFilesByPrefix("/Download/", "downloads", ::addIfEligible)
        }

        if ("documents" in enabled && Build.VERSION.SDK_INT >= Build.VERSION_CODES.Q) {
            queryMediaCollection(
                collection = MediaStore.Files.getContentUri("external"),
                category = "documents",
                defaultMime = "application/octet-stream",
                selection = "${MediaStore.MediaColumns.RELATIVE_PATH} LIKE ?",
                selectionArgs = arrayOf("Documents%"),
                onItem = ::addIfEligible,
            )
        } else if ("documents" in enabled && hasLegacyReadPermission(context)) {
            queryLegacyFilesByPrefix("/Documents/", "documents", ::addIfEligible)
        }

        // Always include user-granted SAF folder trees (works for Documents/Downloads on all Android versions).
        for (treeUriStr in configStore.getSafFolderUris()) {
            val treeUri = runCatching { Uri.parse(treeUriStr) }.getOrNull() ?: continue
            collectFromSafTree(treeUri, depth = 0, onItem = ::addIfEligible)
        }

        return results.sortedByDescending { it.lastModifiedMs }.take(MAX_FILES_PER_RUN)
    }

    private fun queryMediaCollection(
        collection: Uri,
        category: String,
        defaultMime: String,
        selection: String? = null,
        selectionArgs: Array<String>? = null,
        onItem: (CandidateFile) -> Unit,
    ) {
        val projection = arrayOf(
            MediaStore.MediaColumns._ID,
            MediaStore.MediaColumns.DISPLAY_NAME,
            MediaStore.MediaColumns.MIME_TYPE,
            MediaStore.MediaColumns.SIZE,
            MediaStore.MediaColumns.DATE_MODIFIED,
            MediaStore.MediaColumns.DATE_ADDED,
        )
        runCatching {
            context.contentResolver.query(
                collection,
                projection,
                selection,
                selectionArgs,
                "${MediaStore.MediaColumns.DATE_MODIFIED} DESC",
            )?.use { cursor ->
                val idCol = cursor.getColumnIndexOrThrow(MediaStore.MediaColumns._ID)
                val nameCol = cursor.getColumnIndexOrThrow(MediaStore.MediaColumns.DISPLAY_NAME)
                val mimeCol = cursor.getColumnIndexOrThrow(MediaStore.MediaColumns.MIME_TYPE)
                val sizeCol = cursor.getColumnIndexOrThrow(MediaStore.MediaColumns.SIZE)
                val modCol = cursor.getColumnIndexOrThrow(MediaStore.MediaColumns.DATE_MODIFIED)
                val addCol = cursor.getColumnIndexOrThrow(MediaStore.MediaColumns.DATE_ADDED)
                var count = 0
                while (cursor.moveToNext() && count < MAX_FILES_PER_SOURCE) {
                    val id = cursor.getLong(idCol)
                    val name = cursor.getString(nameCol) ?: continue
                    val size = cursor.getLong(sizeCol)
                    val mime = cursor.getString(mimeCol)?.takeIf { it.isNotBlank() } ?: guessMime(name, defaultMime)
                    val modMs = cursor.getLong(modCol) * 1000L
                    val addMs = cursor.getLong(addCol) * 1000L
                    val contentUri = ContentUris.withAppendedId(collection, id)
                    onItem(
                        CandidateFile(
                            fileKey = contentUri.toString(),
                            uri = contentUri,
                            name = name,
                            mimeType = mime,
                            sizeBytes = size,
                            lastModifiedMs = modMs,
                            createdMs = addMs,
                            category = category,
                        ),
                    )
                    count++
                }
            }
        }
    }

    @Suppress("DEPRECATION")
    private fun queryLegacyFilesByPrefix(
        pathContains: String,
        category: String,
        onItem: (CandidateFile) -> Unit,
    ) {
        val collection = MediaStore.Files.getContentUri("external")
        val projection = arrayOf(
            MediaStore.MediaColumns._ID,
            MediaStore.MediaColumns.DISPLAY_NAME,
            MediaStore.MediaColumns.MIME_TYPE,
            MediaStore.MediaColumns.SIZE,
            MediaStore.MediaColumns.DATE_MODIFIED,
            MediaStore.MediaColumns.DATE_ADDED,
            MediaStore.MediaColumns.DATA,
        )
        runCatching {
            context.contentResolver.query(
                collection,
                projection,
                "${MediaStore.MediaColumns.DATA} LIKE ?",
                arrayOf("%$pathContains%"),
                "${MediaStore.MediaColumns.DATE_MODIFIED} DESC",
            )?.use { cursor ->
                val idCol = cursor.getColumnIndexOrThrow(MediaStore.MediaColumns._ID)
                val nameCol = cursor.getColumnIndexOrThrow(MediaStore.MediaColumns.DISPLAY_NAME)
                val mimeCol = cursor.getColumnIndexOrThrow(MediaStore.MediaColumns.MIME_TYPE)
                val sizeCol = cursor.getColumnIndexOrThrow(MediaStore.MediaColumns.SIZE)
                val modCol = cursor.getColumnIndexOrThrow(MediaStore.MediaColumns.DATE_MODIFIED)
                val addCol = cursor.getColumnIndexOrThrow(MediaStore.MediaColumns.DATE_ADDED)
                var count = 0
                while (cursor.moveToNext() && count < MAX_FILES_PER_SOURCE) {
                    val id = cursor.getLong(idCol)
                    val name = cursor.getString(nameCol) ?: continue
                    val size = cursor.getLong(sizeCol)
                    val mime = cursor.getString(mimeCol)?.takeIf { it.isNotBlank() } ?: guessMime(name, "application/octet-stream")
                    val contentUri = ContentUris.withAppendedId(collection, id)
                    onItem(
                        CandidateFile(
                            fileKey = contentUri.toString(),
                            uri = contentUri,
                            name = name,
                            mimeType = mime,
                            sizeBytes = size,
                            lastModifiedMs = cursor.getLong(modCol) * 1000L,
                            createdMs = cursor.getLong(addCol) * 1000L,
                            category = category,
                        ),
                    )
                    count++
                }
            }
        }
    }

    private fun collectFromSafTree(
        treeUri: Uri,
        parentDocId: String? = null,
        depth: Int,
        onItem: (CandidateFile) -> Unit,
    ) {
        if (depth > 4) return
        val docId = parentDocId ?: runCatching { DocumentsContract.getTreeDocumentId(treeUri) }.getOrNull() ?: return
        val childrenUri = DocumentsContract.buildChildDocumentsUriUsingTree(treeUri, docId)
        val projection = arrayOf(
            DocumentsContract.Document.COLUMN_DOCUMENT_ID,
            DocumentsContract.Document.COLUMN_DISPLAY_NAME,
            DocumentsContract.Document.COLUMN_MIME_TYPE,
            DocumentsContract.Document.COLUMN_SIZE,
            DocumentsContract.Document.COLUMN_LAST_MODIFIED,
        )
        runCatching {
            context.contentResolver.query(childrenUri, projection, null, null, null)?.use { cursor ->
                val idCol = cursor.getColumnIndexOrThrow(DocumentsContract.Document.COLUMN_DOCUMENT_ID)
                val nameCol = cursor.getColumnIndexOrThrow(DocumentsContract.Document.COLUMN_DISPLAY_NAME)
                val mimeCol = cursor.getColumnIndexOrThrow(DocumentsContract.Document.COLUMN_MIME_TYPE)
                val sizeCol = cursor.getColumnIndexOrThrow(DocumentsContract.Document.COLUMN_SIZE)
                val modCol = cursor.getColumnIndexOrThrow(DocumentsContract.Document.COLUMN_LAST_MODIFIED)
                while (cursor.moveToNext()) {
                    val childId = cursor.getString(idCol) ?: continue
                    val name = cursor.getString(nameCol) ?: continue
                    val mime = cursor.getString(mimeCol) ?: "application/octet-stream"
                    if (mime == DocumentsContract.Document.MIME_TYPE_DIR) {
                        if (!name.startsWith(".")) {
                            collectFromSafTree(treeUri, childId, depth + 1, onItem)
                        }
                        continue
                    }
                    val size = cursor.getLong(sizeCol)
                    val modMs = cursor.getLong(modCol)
                    val docUri = DocumentsContract.buildDocumentUriUsingTree(treeUri, childId)
                    onItem(
                        CandidateFile(
                            fileKey = docUri.toString(),
                            uri = docUri,
                            name = name,
                            mimeType = mime,
                            sizeBytes = size,
                            lastModifiedMs = modMs,
                            createdMs = modMs,
                            category = "saf",
                        ),
                    )
                }
            }
        }
    }

    private fun matchesDateMode(item: CandidateFile, mode: String): Boolean {
        // Incremental backup relies primarily on our dedup index (URI + size + lastModified).
        // We still require at least one valid timestamp according to dateMatchMode.
        return when (mode) {
            "Created" -> item.createdMs >= 0L
            "Modified" -> item.lastModifiedMs >= 0L
            else -> item.createdMs >= 0L || item.lastModifiedMs >= 0L
        }
    }

    private fun shouldSkipFilename(name: String): Boolean {
        val lower = name.trim().lowercase(Locale.ROOT)
        if (lower.isEmpty() || lower.startsWith(".") || lower == "thumbs.db" || lower == "desktop.ini") {
            return true
        }
        return lower.endsWith(".tmp") || lower.endsWith(".part") || lower.endsWith(".crdownload")
    }

    private fun readTextExcerptIfSmall(uri: Uri, mimeType: String, sizeBytes: Long): String {
        if (sizeBytes <= 0L || sizeBytes > MAX_TEXT_EXCERPT_FILE_BYTES) return ""
        val lower = mimeType.lowercase(Locale.ROOT)
        val isText = lower.startsWith("text/") ||
            lower == "application/json" ||
            lower == "application/xml" ||
            lower == "application/csv"
        if (!isText) return ""
        return runCatching {
            context.contentResolver.openInputStream(uri)?.use { input ->
                val buf = ByteArray(4096)
                val read = input.read(buf)
                if (read > 0) String(buf, 0, read, Charsets.UTF_8) else ""
            }.orEmpty()
        }.getOrDefault("")
    }

    private fun shouldAttachBase64(mimeType: String, sizeBytes: Long): Boolean {
        if (sizeBytes <= 0L || sizeBytes > MAX_CLASSIFY_BASE64_BYTES) return false
        val lower = mimeType.lowercase(Locale.ROOT)
        return lower == "application/pdf" || lower.startsWith("image/")
    }

    private fun readBase64Capped(uri: Uri, maxBytes: Int): String? {
        return runCatching {
            context.contentResolver.openInputStream(uri)?.use { input ->
                val out = java.io.ByteArrayOutputStream()
                val buf = ByteArray(16 * 1024)
                var total = 0
                while (true) {
                    val read = input.read(buf)
                    if (read <= 0) break
                    total += read
                    if (total > maxBytes) return null
                    out.write(buf, 0, read)
                }
                val bytes = out.toByteArray()
                if (bytes.isEmpty()) null else Base64.encodeToString(bytes, Base64.NO_WRAP)
            }
        }.getOrNull()
    }

    private fun guessMime(name: String, fallback: String): String {
        val ext = name.substringAfterLast('.', "").lowercase(Locale.ROOT)
        return MimeTypeMap.getSingleton().getMimeTypeFromExtension(ext) ?: fallback
    }

    private fun postCompletionNotification(status: String, uploaded: Int, skipped: Int, errorMsg: String) {
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU &&
            ContextCompat.checkSelfPermission(context, Manifest.permission.POST_NOTIFICATIONS) !=
            PackageManager.PERMISSION_GRANTED
        ) {
            return
        }
        val nm = context.getSystemService(Context.NOTIFICATION_SERVICE) as? NotificationManager ?: return
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) {
            val ch = NotificationChannel(
                NOTIFICATION_CHANNEL_ID,
                "Auto Backup",
                NotificationManager.IMPORTANCE_LOW,
            ).apply {
                description = "Status updates for scheduled File Studio Google Drive backups"
            }
            nm.createNotificationChannel(ch)
        }
        val text = when (status) {
            "ok" -> "Uploaded $uploaded file(s) ($skipped unchanged)."
            "ok-empty" -> return
            "partial" -> "Uploaded $uploaded file(s) with errors: ${errorMsg.take(80)}"
            else -> "Backup failed: ${errorMsg.ifBlank { "check Auto Backup settings" }.take(100)}"
        }
        val notification = NotificationCompat.Builder(context, NOTIFICATION_CHANNEL_ID)
            .setSmallIcon(R.mipmap.ic_launcher)
            .setContentTitle("File Studio Auto Backup")
            .setContentText(text)
            .setAutoCancel(true)
            .setPriority(NotificationCompat.PRIORITY_LOW)
            .build()
        nm.notify(NOTIFICATION_ID, notification)
    }

    companion object {
        private const val NOTIFICATION_CHANNEL_ID = "filelock_auto_backup"
        private const val NOTIFICATION_ID = 4102
        private const val MAX_FILES_PER_SOURCE = 200
        private const val MAX_FILES_PER_RUN = 250
        private const val MAX_TEXT_EXCERPT_FILE_BYTES = 128 * 1024L
        private const val MAX_CLASSIFY_BASE64_BYTES = 2 * 1024 * 1024

        fun requiredPermissions(): Array<String> = when {
            Build.VERSION.SDK_INT >= Build.VERSION_CODES.UPSIDE_DOWN_CAKE -> arrayOf(
                Manifest.permission.READ_MEDIA_IMAGES,
                Manifest.permission.READ_MEDIA_VIDEO,
                Manifest.permission.READ_MEDIA_VISUAL_USER_SELECTED,
                Manifest.permission.POST_NOTIFICATIONS,
            )
            Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU -> arrayOf(
                Manifest.permission.READ_MEDIA_IMAGES,
                Manifest.permission.READ_MEDIA_VIDEO,
                Manifest.permission.POST_NOTIFICATIONS,
            )
            else -> arrayOf(
                Manifest.permission.READ_EXTERNAL_STORAGE,
            )
        }

        fun hasMediaPermission(context: Context): Boolean = when {
            Build.VERSION.SDK_INT >= Build.VERSION_CODES.UPSIDE_DOWN_CAKE -> {
                ContextCompat.checkSelfPermission(context, Manifest.permission.READ_MEDIA_IMAGES) == PackageManager.PERMISSION_GRANTED ||
                    ContextCompat.checkSelfPermission(context, Manifest.permission.READ_MEDIA_VIDEO) == PackageManager.PERMISSION_GRANTED ||
                    ContextCompat.checkSelfPermission(context, Manifest.permission.READ_MEDIA_VISUAL_USER_SELECTED) == PackageManager.PERMISSION_GRANTED
            }
            Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU -> {
                ContextCompat.checkSelfPermission(context, Manifest.permission.READ_MEDIA_IMAGES) == PackageManager.PERMISSION_GRANTED ||
                    ContextCompat.checkSelfPermission(context, Manifest.permission.READ_MEDIA_VIDEO) == PackageManager.PERMISSION_GRANTED
            }
            else -> hasLegacyReadPermission(context)
        }

        fun hasLegacyReadPermission(context: Context): Boolean =
            ContextCompat.checkSelfPermission(context, Manifest.permission.READ_EXTERNAL_STORAGE) ==
                PackageManager.PERMISSION_GRANTED

        fun formatDateUtc(epochMs: Long): String = SimpleDateFormat("yyyy-MM-dd", Locale.US).apply {
            timeZone = TimeZone.getTimeZone("UTC")
        }.format(Date(epochMs))

        fun formatIsoUtc(epochMs: Long): String = SimpleDateFormat("yyyy-MM-dd'T'HH:mm:ss'Z'", Locale.US).apply {
            timeZone = TimeZone.getTimeZone("UTC")
        }.format(Date(epochMs))

        fun mergeManifestJson(
            existingText: String?,
            dateStr: String,
            rootFolder: String,
            useMcp: Boolean,
            folderLayout: String,
            newEntries: JSONArray,
        ): JSONObject {
            val base = existingText?.takeIf { it.isNotBlank() }?.let {
                runCatching { JSONObject(it) }.getOrNull()
            } ?: JSONObject()
            val files = base.optJSONArray("files") ?: JSONArray()
            for (i in 0 until newEntries.length()) {
                files.put(newEntries.getJSONObject(i))
            }
            base.put("date", dateStr)
            base.put("deviceType", "android")
            base.put("remoteRootFolder", rootFolder)
            base.put("useMcp", useMcp)
            base.put("folderLayout", folderLayout)
            base.put("updatedAt", formatIsoUtc(System.currentTimeMillis()))
            base.put("totalRecordedFiles", files.length())
            base.put("files", files)
            return base
        }
    }
}
