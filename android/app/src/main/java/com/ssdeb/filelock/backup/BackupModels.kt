package com.ssdeb.filelock.backup

import org.json.JSONArray
import org.json.JSONObject
import java.util.Locale

data class BackupSettings(
    val enabled: Boolean = false,
    val scheduleMode: String = "daily",
    val scheduleTime: String = "23:45",
    val intervalHours: Int = 24,
    val daysOfWeek: List<Int> = listOf(0, 1, 2, 3, 4, 5, 6),
    val useMcp: Boolean = true,
    val mcpSortUseOcr: Boolean = true,
    val mcpSortUseAi: Boolean = false,
    val remoteRootFolder: String = "DailyBackup",
    val folderLayout: String = "domain/date",
    val dateMatchMode: String = "Both",
    val maxFileSizeMB: Int = 500,
    val sourceFolders: List<String> = listOf("AUTO_DOCUMENTS", "AUTO_PICTURES", "AUTO_DOWNLOADS"),
    val mobileCategories: List<String> = listOf("photos", "documents", "downloads"),
    val pcExcludeDirs: List<String> = emptyList(),
    val pcExcludeFilePatterns: List<String> = emptyList(),
    val wifiOnly: Boolean = true,
    val chargingOnly: Boolean = false,
    val updatedAt: Double = 0.0,
) {
    fun normalized(): BackupSettings {
        val cleanMode = when (scheduleMode.trim().lowercase(Locale.ROOT)) {
            "interval" -> "interval"
            "manual" -> "manual"
            else -> "daily"
        }
        val cleanTime = sanitizeScheduleTime(scheduleTime)
        val cleanInterval = intervalHours.coerceIn(1, 168)
        val cleanDays = daysOfWeek
            .filter { it in 0..6 }
            .distinct()
            .sorted()
            .ifEmpty { listOf(0, 1, 2, 3, 4, 5, 6) }
        val cleanRoot = sanitizeFolderSegment(remoteRootFolder, fallback = "DailyBackup")
        val cleanLayout = if (useMcp) "domain/date" else "date"
        val cleanDateMode = when (dateMatchMode.trim().lowercase(Locale.ROOT)) {
            "created" -> "Created"
            "modified" -> "Modified"
            else -> "Both"
        }
        val cleanMaxMb = maxFileSizeMB.coerceIn(0, 5000)
        val cleanCategories = mobileCategories
            .map { it.trim().lowercase(Locale.ROOT) }
            .filter { it in ALLOWED_CATEGORIES }
            .distinct()
        return copy(
            scheduleMode = cleanMode,
            scheduleTime = cleanTime,
            intervalHours = cleanInterval,
            daysOfWeek = cleanDays,
            remoteRootFolder = cleanRoot,
            folderLayout = cleanLayout,
            dateMatchMode = cleanDateMode,
            maxFileSizeMB = cleanMaxMb,
            mobileCategories = cleanCategories,
        )
    }

    fun layoutPreview(dateStr: String = "YYYY-MM-DD"): String {
        val root = sanitizeFolderSegment(remoteRootFolder, fallback = "DailyBackup")
        return if (useMcp) {
            "$root/<Domain>/$dateStr/"
        } else {
            "$root/$dateStr/"
        }
    }

    fun toJson(includePcFields: Boolean = true): JSONObject {
        val norm = normalized()
        val obj = JSONObject()
        obj.put("enabled", norm.enabled)
        obj.put("scheduleMode", norm.scheduleMode)
        obj.put("scheduleTime", norm.scheduleTime)
        obj.put("intervalHours", norm.intervalHours)
        obj.put("daysOfWeek", JSONArray().apply { norm.daysOfWeek.forEach { put(it) } })
        obj.put("useMcp", norm.useMcp)
        obj.put("mcpSortUseOcr", norm.mcpSortUseOcr)
        obj.put("mcpSortUseAi", norm.mcpSortUseAi)
        obj.put("remoteRootFolder", norm.remoteRootFolder)
        obj.put("folderLayout", norm.folderLayout)
        obj.put("dateMatchMode", norm.dateMatchMode)
        obj.put("maxFileSizeMB", norm.maxFileSizeMB)
        if (includePcFields) {
            obj.put("sourceFolders", JSONArray().apply { norm.sourceFolders.forEach { put(it) } })
        }
        obj.put("mobileCategories", JSONArray().apply { norm.mobileCategories.forEach { put(it) } })
        val androidOverrides = JSONObject()
            .put("wifiOnly", norm.wifiOnly)
            .put("chargingOnly", norm.chargingOnly)
        val overrides = JSONObject().put("android", androidOverrides)
        if (includePcFields) {
            val pcOverrides = JSONObject()
                .put("excludeDirs", JSONArray().apply { norm.pcExcludeDirs.forEach { put(it) } })
                .put("excludeFilePatterns", JSONArray().apply { norm.pcExcludeFilePatterns.forEach { put(it) } })
            overrides.put("pc", pcOverrides)
        }
        obj.put("platformOverrides", overrides)
        if (norm.updatedAt > 0.0) {
            obj.put("updatedAt", norm.updatedAt)
        }
        return obj
    }

    /**
     * Build a partial PUT payload tailored for Android edits so we do not
     * accidentally overwrite the user's PC sourceFolders or PC exclude lists.
     */
    fun toAndroidPatchJson(): JSONObject {
        val norm = normalized()
        return JSONObject().apply {
            put("enabled", norm.enabled)
            put("scheduleMode", norm.scheduleMode)
            put("scheduleTime", norm.scheduleTime)
            put("intervalHours", norm.intervalHours)
            put("daysOfWeek", JSONArray().apply { norm.daysOfWeek.forEach { put(it) } })
            put("useMcp", norm.useMcp)
            put("mcpSortUseOcr", norm.mcpSortUseOcr)
            put("mcpSortUseAi", norm.mcpSortUseAi)
            put("remoteRootFolder", norm.remoteRootFolder)
            put("folderLayout", norm.folderLayout)
            put("dateMatchMode", norm.dateMatchMode)
            put("maxFileSizeMB", norm.maxFileSizeMB)
            put("mobileCategories", JSONArray().apply { norm.mobileCategories.forEach { put(it) } })
            put(
                "platformOverrides",
                JSONObject().put(
                    "android",
                    JSONObject()
                        .put("wifiOnly", norm.wifiOnly)
                        .put("chargingOnly", norm.chargingOnly),
                ),
            )
        }
    }

    companion object {
        val ALLOWED_CATEGORIES = setOf("photos", "documents", "downloads")

        fun fromJson(obj: JSONObject, fallback: BackupSettings = BackupSettings()): BackupSettings {
            val settingsObj = obj.optJSONObject("settings") ?: obj
            val overrides = settingsObj.optJSONObject("platformOverrides")
            val androidOverrides = overrides?.optJSONObject("android")
            val pcOverrides = overrides?.optJSONObject("pc")

            val days = if (settingsObj.has("daysOfWeek")) {
                parseDaysArray(settingsObj.optJSONArray("daysOfWeek"))
            } else {
                fallback.daysOfWeek
            }
            val sourceFolders = if (settingsObj.has("sourceFolders")) {
                parseStringList(settingsObj.optJSONArray("sourceFolders"))
            } else {
                fallback.sourceFolders
            }
            val categories = if (settingsObj.has("mobileCategories")) {
                parseStringList(settingsObj.optJSONArray("mobileCategories"))
            } else {
                fallback.mobileCategories
            }
            val pcExcludeDirs = if (pcOverrides != null && pcOverrides.has("excludeDirs")) {
                parseStringList(pcOverrides.optJSONArray("excludeDirs"))
            } else {
                fallback.pcExcludeDirs
            }
            val pcExcludePatterns = if (pcOverrides != null && pcOverrides.has("excludeFilePatterns")) {
                parseStringList(pcOverrides.optJSONArray("excludeFilePatterns"))
            } else {
                fallback.pcExcludeFilePatterns
            }

            return BackupSettings(
                enabled = settingsObj.optBoolean("enabled", fallback.enabled),
                scheduleMode = settingsObj.optString("scheduleMode", fallback.scheduleMode),
                scheduleTime = settingsObj.optString("scheduleTime", fallback.scheduleTime),
                intervalHours = settingsObj.optInt("intervalHours", fallback.intervalHours),
                daysOfWeek = days,
                useMcp = settingsObj.optBoolean("useMcp", fallback.useMcp),
                mcpSortUseOcr = settingsObj.optBoolean("mcpSortUseOcr", fallback.mcpSortUseOcr),
                mcpSortUseAi = settingsObj.optBoolean("mcpSortUseAi", fallback.mcpSortUseAi),
                remoteRootFolder = settingsObj.optString("remoteRootFolder", fallback.remoteRootFolder),
                folderLayout = settingsObj.optString("folderLayout", fallback.folderLayout),
                dateMatchMode = settingsObj.optString("dateMatchMode", fallback.dateMatchMode),
                maxFileSizeMB = settingsObj.optInt("maxFileSizeMB", fallback.maxFileSizeMB),
                sourceFolders = sourceFolders,
                mobileCategories = categories,
                pcExcludeDirs = pcExcludeDirs,
                pcExcludeFilePatterns = pcExcludePatterns,
                wifiOnly = androidOverrides?.optBoolean("wifiOnly", fallback.wifiOnly) ?: fallback.wifiOnly,
                chargingOnly = androidOverrides?.optBoolean("chargingOnly", fallback.chargingOnly) ?: fallback.chargingOnly,
                updatedAt = settingsObj.optDouble("updatedAt", fallback.updatedAt),
            ).normalized()
        }

        private fun parseDaysArray(arr: JSONArray?): List<Int> {
            if (arr == null) return listOf(0, 1, 2, 3, 4, 5, 6)
            val result = mutableListOf<Int>()
            for (i in 0 until arr.length()) {
                val raw = arr.opt(i)
                when (raw) {
                    is Number -> {
                        val d = raw.toInt()
                        if (d in 0..6) result.add(d)
                    }
                    is String -> {
                        when (raw.trim().lowercase(Locale.ROOT).take(3)) {
                            "sun" -> result.add(0)
                            "mon" -> result.add(1)
                            "tue" -> result.add(2)
                            "wed" -> result.add(3)
                            "thu" -> result.add(4)
                            "fri" -> result.add(5)
                            "sat" -> result.add(6)
                            else -> raw.toIntOrNull()?.takeIf { it in 0..6 }?.let { result.add(it) }
                        }
                    }
                }
            }
            return result.distinct().sorted().ifEmpty { listOf(0, 1, 2, 3, 4, 5, 6) }
        }

        private fun parseStringList(arr: JSONArray?): List<String> {
            if (arr == null) return emptyList()
            val out = mutableListOf<String>()
            for (i in 0 until arr.length()) {
                val value = arr.optString(i, "").trim()
                if (value.isNotEmpty()) out.add(value)
            }
            return out
        }

        fun sanitizeScheduleTime(raw: String): String {
            val parts = raw.trim().split(":")
            if (parts.size != 2) return "23:45"
            val hour = parts[0].toIntOrNull() ?: return "23:45"
            val minute = parts[1].toIntOrNull() ?: return "23:45"
            if (hour !in 0..23 || minute !in 0..59) return "23:45"
            return String.format(Locale.US, "%02d:%02d", hour, minute)
        }

        fun sanitizeFolderSegment(raw: String, fallback: String = "Uncategorized"): String {
            val cleaned = raw
                .replace('\\', '_')
                .replace('/', '_')
                .replace("..", "_")
                .replace(Regex("[\\x00-\\x1F\\x7F:*?\"<>|]"), "_")
                .trim()
                .trim('.')
                .take(80)
            return if (cleaned.isBlank() || cleaned == "_manifests" || cleaned.all { it == '_' || it == '.' }) {
                fallback
            } else {
                cleaned
            }
        }

        fun sanitizeFilename(raw: String, fallback: String = "backup_file"): String {
            val base = raw.substringAfterLast('/').substringAfterLast('\\')
            val cleaned = base
                .replace(Regex("[\\x00-\\x1F\\x7F/:*?\"<>|]"), "_")
                .trim()
                .trimStart('.')
            val candidate = if (cleaned.isBlank()) fallback else cleaned
            if (candidate.length <= 160) return candidate
            val dot = candidate.lastIndexOf('.')
            return if (dot > 0 && candidate.length - dot <= 12) {
                val ext = candidate.substring(dot)
                candidate.substring(0, 160 - ext.length) + ext
            } else {
                candidate.substring(0, 160)
            }
        }
    }
}

data class DriveStatus(
    val connected: Boolean,
    val driveEmail: String?,
    val expectedEmail: String,
    val emailMatches: Boolean,
    val scope: String,
    val grantedScope: String?,
    val tokenExpiresAt: Double?,
    val oauthConfigured: Boolean,
    val connectUrl: String,
    val authHint: String,
) {
    val isReadyForBackup: Boolean
        get() = connected &&
            emailMatches &&
            !driveEmail.isNullOrBlank() &&
            expectedEmail.isNotBlank() &&
            driveEmail.equals(expectedEmail, ignoreCase = true)

    companion object {
        fun fromJson(obj: JSONObject): DriveStatus = DriveStatus(
            connected = obj.optBoolean("connected", false),
            driveEmail = obj.optNullableString("driveEmail"),
            expectedEmail = obj.optString("expectedEmail", "").trim(),
            emailMatches = obj.optBoolean("emailMatches", false),
            scope = obj.optString("scope", "https://www.googleapis.com/auth/drive.file"),
            grantedScope = obj.optNullableString("grantedScope"),
            tokenExpiresAt = if (obj.isNull("tokenExpiresAt")) null else obj.optDouble("tokenExpiresAt"),
            oauthConfigured = obj.optBoolean("oauthConfigured", true),
            connectUrl = obj.optString("connectUrl", "/api/backup/drive/connect"),
            authHint = obj.optString("authHint", ""),
        )
    }
}

data class DriveAccessToken(
    val accessToken: String,
    val tokenType: String,
    val expiresAtEpochSec: Double,
    val driveEmail: String,
    val expectedEmail: String,
    val emailMatches: Boolean,
    val scope: String,
) {
    fun matchesExpected(signedInEmail: String): Boolean {
        val exp = signedInEmail.trim().lowercase(Locale.ROOT)
        if (exp.isEmpty()) return false
        return emailMatches &&
            driveEmail.trim().lowercase(Locale.ROOT) == exp &&
            expectedEmail.trim().lowercase(Locale.ROOT) == exp &&
            accessToken.isNotBlank()
    }

    companion object {
        fun fromJson(obj: JSONObject): DriveAccessToken = DriveAccessToken(
            accessToken = obj.optString("accessToken", ""),
            tokenType = obj.optString("tokenType", "Bearer"),
            expiresAtEpochSec = obj.optDouble("expiresAt", 0.0),
            driveEmail = obj.optString("driveEmail", "").trim(),
            expectedEmail = obj.optString("expectedEmail", "").trim(),
            emailMatches = obj.optBoolean("emailMatches", false),
            scope = obj.optString("scope", "https://www.googleapis.com/auth/drive.file"),
        )
    }
}

data class ClassifyFolderHint(
    val name: String,
    val description: String = "",
)

data class ClassifyResult(
    val folder: String?,
    val folderDescription: String,
    val isNewFolder: Boolean,
    val summary: String,
    val tags: List<String>,
    val reason: String,
    val confidence: Double,
    val engine: String,
    val useMcp: Boolean,
    val folderLayout: String,
) {
    companion object {
        fun fromJson(obj: JSONObject): ClassifyResult {
            val tagsArr = obj.optJSONArray("tags")
            val tagsList = mutableListOf<String>()
            if (tagsArr != null) {
                for (i in 0 until tagsArr.length()) {
                    val t = tagsArr.optString(i, "").trim()
                    if (t.isNotEmpty()) tagsList.add(t)
                }
            }
            return ClassifyResult(
                folder = obj.optNullableString("folder"),
                folderDescription = obj.optString("folderDescription", ""),
                isNewFolder = obj.optBoolean("isNewFolder", false),
                summary = obj.optString("summary", ""),
                tags = tagsList,
                reason = obj.optString("reason", ""),
                confidence = obj.optDouble("confidence", 0.0),
                engine = obj.optString("engine", ""),
                useMcp = obj.optBoolean("useMcp", false),
                folderLayout = obj.optString("folderLayout", "date"),
            )
        }
    }
}

data class BackupRunResult(
    val status: String,
    val uploadedCount: Int,
    val skippedCount: Int,
    val errorCount: Int,
    val useMcp: Boolean,
    val folderLayout: String,
    val remoteSummary: String,
    val errorMessage: String = "",
    val retryable: Boolean = false,
)

data class LastRunSummary(
    val status: String = "never",
    val timestampMs: Long = 0L,
    val uploadedCount: Int = 0,
    val skippedCount: Int = 0,
    val useMcp: Boolean = true,
    val remoteSummary: String = "",
    val errorMessage: String = "",
)

data class BackupApiError(
    val httpStatus: Int,
    val code: String,
    override val message: String,
) : Exception(message)

internal fun JSONObject.optNullableString(key: String): String? {
    if (!has(key) || isNull(key)) return null
    val v = optString(key, "").trim()
    return v.ifEmpty { null }
}
