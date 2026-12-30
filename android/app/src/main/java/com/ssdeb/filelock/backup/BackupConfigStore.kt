package com.ssdeb.filelock.backup

import android.content.Context
import android.content.SharedPreferences
import android.security.keystore.KeyGenParameterSpec
import android.security.keystore.KeyProperties
import android.util.Base64
import org.json.JSONArray
import org.json.JSONObject
import java.security.KeyStore
import javax.crypto.Cipher
import javax.crypto.KeyGenerator
import javax.crypto.SecretKey
import javax.crypto.spec.GCMParameterSpec

/**
 * Persists File Lock Auto Backup configuration, deduplication index, SAF folder URIs,
 * and last-run metadata. Sensitive credentials (pairing token, expected email, cached
 * short-lived Drive token) are encrypted at rest with an AndroidKeyStore AES-256-GCM key.
 */
class BackupConfigStore(context: Context) {

    private val appContext = context.applicationContext
    private val prefs: SharedPreferences =
        appContext.getSharedPreferences(PREFS_NAME, Context.MODE_PRIVATE)
    private val dedupPrefs: SharedPreferences =
        appContext.getSharedPreferences(DEDUP_PREFS_NAME, Context.MODE_PRIVATE)

    // --- Session & credentials (encrypted at rest) ---

    var expectedEmail: String
        get() = decryptString(prefs.getString(KEY_EXPECTED_EMAIL_ENC, null)).orEmpty().trim()
        set(value) {
            val clean = value.trim()
            if (clean.isEmpty()) {
                prefs.edit().remove(KEY_EXPECTED_EMAIL_ENC).apply()
            } else {
                prefs.edit().putString(KEY_EXPECTED_EMAIL_ENC, encryptString(clean)).apply()
            }
        }

    var pairingToken: String
        get() = decryptString(prefs.getString(KEY_PAIRING_TOKEN_ENC, null)).orEmpty().trim()
        set(value) {
            val clean = value.trim()
            if (clean.isEmpty()) {
                prefs.edit().remove(KEY_PAIRING_TOKEN_ENC).apply()
            } else {
                prefs.edit().putString(KEY_PAIRING_TOKEN_ENC, encryptString(clean)).apply()
            }
        }

    var pairingTokenId: String
        get() = prefs.getString(KEY_PAIRING_TOKEN_ID, "").orEmpty()
        set(value) {
            prefs.edit().putString(KEY_PAIRING_TOKEN_ID, value.trim()).apply()
        }

    var apiBaseUrl: String
        get() = prefs.getString(KEY_API_BASE_URL, "").orEmpty().trim()
        set(value) {
            prefs.edit().putString(KEY_API_BASE_URL, value.trim().trimEnd('/')).apply()
        }

    fun saveCachedDriveToken(token: String, driveEmail: String, expiresAtEpochSec: Double) {
        prefs.edit()
            .putString(KEY_DRIVE_TOKEN_ENC, encryptString(token))
            .putString(KEY_DRIVE_EMAIL_ENC, encryptString(driveEmail.trim()))
            .putLong(KEY_DRIVE_TOKEN_EXP_SEC, expiresAtEpochSec.toLong())
            .apply()
    }

    fun getCachedDriveToken(expectedUserEmail: String): String? {
        val nowSec = System.currentTimeMillis() / 1000L
        val expSec = prefs.getLong(KEY_DRIVE_TOKEN_EXP_SEC, 0L)
        if (expSec <= nowSec + 120L) return null
        val cachedEmail = decryptString(prefs.getString(KEY_DRIVE_EMAIL_ENC, null)).orEmpty().trim()
        if (cachedEmail.isEmpty() || !cachedEmail.equals(expectedUserEmail.trim(), ignoreCase = true)) {
            clearCachedDriveToken()
            return null
        }
        return decryptString(prefs.getString(KEY_DRIVE_TOKEN_ENC, null))?.takeIf { it.isNotBlank() }
    }

    fun clearCachedDriveToken() {
        prefs.edit()
            .remove(KEY_DRIVE_TOKEN_ENC)
            .remove(KEY_DRIVE_EMAIL_ENC)
            .remove(KEY_DRIVE_TOKEN_EXP_SEC)
            .apply()
    }

    fun isSignedIn(): Boolean = expectedEmail.isNotBlank() && pairingToken.isNotBlank()

    fun clearSession() {
        prefs.edit()
            .remove(KEY_EXPECTED_EMAIL_ENC)
            .remove(KEY_PAIRING_TOKEN_ENC)
            .remove(KEY_PAIRING_TOKEN_ID)
            .remove(KEY_DRIVE_TOKEN_ENC)
            .remove(KEY_DRIVE_EMAIL_ENC)
            .remove(KEY_DRIVE_TOKEN_EXP_SEC)
            .remove(KEY_DRIVE_STATUS_JSON)
            .putBoolean(KEY_SETTINGS_ENABLED_OVERRIDE, false)
            .apply()
        // Disable cached settings enabled flag so workers stop immediately on sign-out.
        val current = loadSettings()
        if (current.enabled) {
            saveSettings(current.copy(enabled = false))
        }
    }

    // --- Backup settings ---

    fun saveSettings(settings: BackupSettings) {
        val norm = settings.normalized()
        prefs.edit()
            .putString(KEY_SETTINGS_JSON, norm.toJson(includePcFields = true).toString())
            .remove(KEY_SETTINGS_ENABLED_OVERRIDE)
            .apply()
    }

    fun loadSettings(): BackupSettings {
        val raw = prefs.getString(KEY_SETTINGS_JSON, null)
        if (raw.isNullOrBlank()) return BackupSettings()
        return runCatching {
            BackupSettings.fromJson(JSONObject(raw))
        }.getOrDefault(BackupSettings())
    }

    fun saveDriveStatusJson(json: JSONObject) {
        prefs.edit().putString(KEY_DRIVE_STATUS_JSON, json.toString()).apply()
    }

    fun loadDriveStatus(): DriveStatus? {
        val raw = prefs.getString(KEY_DRIVE_STATUS_JSON, null) ?: return null
        return runCatching { DriveStatus.fromJson(JSONObject(raw)) }.getOrNull()
    }

    // --- SAF persisted folder tree URIs ---

    fun getSafFolderUris(): List<String> {
        val raw = prefs.getString(KEY_SAF_URIS_JSON, null) ?: return emptyList()
        return runCatching {
            val arr = JSONArray(raw)
            buildList {
                for (i in 0 until arr.length()) {
                    val uri = arr.optString(i, "").trim()
                    if (uri.isNotEmpty()) add(uri)
                }
            }
        }.getOrDefault(emptyList())
    }

    fun addSafFolderUri(uriString: String) {
        val clean = uriString.trim()
        if (clean.isEmpty()) return
        val existing = getSafFolderUris().toMutableList()
        if (!existing.contains(clean)) {
            existing.add(clean)
            prefs.edit().putString(KEY_SAF_URIS_JSON, JSONArray(existing).toString()).apply()
        }
    }

    fun clearSafFolderUris() {
        prefs.edit().remove(KEY_SAF_URIS_JSON).apply()
    }

    // --- Last run summary ---

    fun saveLastRun(summary: LastRunSummary) {
        val obj = JSONObject()
            .put("status", summary.status)
            .put("timestampMs", summary.timestampMs)
            .put("uploadedCount", summary.uploadedCount)
            .put("skippedCount", summary.skippedCount)
            .put("useMcp", summary.useMcp)
            .put("remoteSummary", summary.remoteSummary)
            .put("errorMessage", summary.errorMessage.take(500))
        prefs.edit().putString(KEY_LAST_RUN_JSON, obj.toString()).apply()
    }

    fun loadLastRun(): LastRunSummary {
        val raw = prefs.getString(KEY_LAST_RUN_JSON, null) ?: return LastRunSummary()
        return runCatching {
            val obj = JSONObject(raw)
            LastRunSummary(
                status = obj.optString("status", "never"),
                timestampMs = obj.optLong("timestampMs", 0L),
                uploadedCount = obj.optInt("uploadedCount", 0),
                skippedCount = obj.optInt("skippedCount", 0),
                useMcp = obj.optBoolean("useMcp", true),
                remoteSummary = obj.optString("remoteSummary", ""),
                errorMessage = obj.optString("errorMessage", ""),
            )
        }.getOrDefault(LastRunSummary())
    }

    // --- Incremental deduplication store (URI/path + size + lastModified) ---

    fun isAlreadyUploaded(
        fileKey: String,
        sizeBytes: Long,
        lastModifiedMs: Long,
        remoteRootFolder: String,
        accountEmail: String,
    ): Boolean {
        val raw = dedupPrefs.getString(dedupStorageKey(accountEmail, remoteRootFolder, fileKey), null)
            ?: return false
        val obj = runCatching { JSONObject(raw) }.getOrNull() ?: return false
        return obj.optLong("size", -1L) == sizeBytes &&
            obj.optLong("lastModified", -1L) == lastModifiedMs
    }

    fun markUploaded(
        fileKey: String,
        sizeBytes: Long,
        lastModifiedMs: Long,
        remoteRootFolder: String,
        accountEmail: String,
        driveFileId: String,
        remotePath: String,
        domain: String?,
        remoteDate: String,
    ) {
        val obj = JSONObject()
            .put("size", sizeBytes)
            .put("lastModified", lastModifiedMs)
            .put("driveFileId", driveFileId)
            .put("remotePath", remotePath)
            .put("domain", domain ?: "")
            .put("remoteDate", remoteDate)
            .put("uploadedAtMs", System.currentTimeMillis())
        dedupPrefs.edit()
            .putString(dedupStorageKey(accountEmail, remoteRootFolder, fileKey), obj.toString())
            .apply()
    }

    fun getDedupCount(): Int = dedupPrefs.all.size

    fun clearDedupCache() {
        dedupPrefs.edit().clear().apply()
    }

    // --- Export compact state JSON for WebView bridge ---

    fun toBridgeStateJson(permissionsGranted: Boolean): JSONObject {
        val settings = loadSettings()
        val lastRun = loadLastRun()
        val driveStatus = loadDriveStatus()
        return JSONObject().apply {
            put("signedIn", isSignedIn())
            put("hasEmail", expectedEmail.isNotBlank())
            put("expectedEmail", expectedEmail)
            put("hasPairingToken", pairingToken.isNotBlank())
            put("settings", settings.toJson(includePcFields = false))
            put("enabled", settings.enabled)
            put("useMcp", settings.useMcp)
            put("scheduleMode", settings.scheduleMode)
            put("scheduleTime", settings.scheduleTime)
            put("intervalHours", settings.intervalHours)
            put("wifiOnly", settings.wifiOnly)
            put("chargingOnly", settings.chargingOnly)
            put("categories", JSONArray(settings.mobileCategories))
            put("layoutPreview", settings.layoutPreview())
            put("permissionsGranted", permissionsGranted)
            put("safFolderCount", getSafFolderUris().size)
            put("dedupCount", getDedupCount())
            put("driveConnected", driveStatus?.connected ?: false)
            put("driveEmailMatches", driveStatus?.emailMatches ?: false)
            put("driveEmail", driveStatus?.driveEmail ?: JSONObject.NULL)
            put("lastRunStatus", lastRun.status)
            put("lastRunAt", lastRun.timestampMs)
            put("lastRunUploaded", lastRun.uploadedCount)
            put("lastRunSkipped", lastRun.skippedCount)
            put("lastRunUseMcp", lastRun.useMcp)
            put("lastRunSummary", lastRun.remoteSummary)
            put("lastRunError", lastRun.errorMessage)
        }
    }

    private fun dedupStorageKey(accountEmail: String, remoteRoot: String, fileKey: String): String {
        val acct = accountEmail.trim().lowercase()
        val root = BackupSettings.sanitizeFolderSegment(remoteRoot, "DailyBackup").lowercase()
        val raw = "$acct|$root|$fileKey"
        val digest = java.security.MessageDigest.getInstance("SHA-256")
            .digest(raw.toByteArray(Charsets.UTF_8))
        return digest.joinToString("") { "%02x".format(it) }
    }

    // --- AndroidKeyStore AES-256-GCM encryption ---

    private fun getOrCreateSecretKey(): SecretKey {
        val keyStore = KeyStore.getInstance(ANDROID_KEYSTORE).apply { load(null) }
        val existing = keyStore.getKey(KEY_ALIAS, null) as? SecretKey
        if (existing != null) return existing
        val keyGen = KeyGenerator.getInstance(KeyProperties.KEY_ALGORITHM_AES, ANDROID_KEYSTORE)
        val spec = KeyGenParameterSpec.Builder(
            KEY_ALIAS,
            KeyProperties.PURPOSE_ENCRYPT or KeyProperties.PURPOSE_DECRYPT,
        )
            .setBlockModes(KeyProperties.BLOCK_MODE_GCM)
            .setEncryptionPaddings(KeyProperties.ENCRYPTION_PADDING_NONE)
            .setKeySize(256)
            .build()
        keyGen.init(spec)
        return keyGen.generateKey()
    }

    private fun encryptString(plaintext: String): String {
        val cipher = Cipher.getInstance(AES_GCM_TRANSFORMATION)
        cipher.init(Cipher.ENCRYPT_MODE, getOrCreateSecretKey())
        val iv = cipher.iv
        val ciphertext = cipher.doFinal(plaintext.toByteArray(Charsets.UTF_8))
        val combined = ByteArray(1 + iv.size + ciphertext.size)
        combined[0] = iv.size.toByte()
        System.arraycopy(iv, 0, combined, 1, iv.size)
        System.arraycopy(ciphertext, 0, combined, 1 + iv.size, ciphertext.size)
        return Base64.encodeToString(combined, Base64.NO_WRAP)
    }

    private fun decryptString(encoded: String?): String? {
        if (encoded.isNullOrBlank()) return null
        return runCatching {
            val combined = Base64.decode(encoded, Base64.NO_WRAP)
            if (combined.size < 2) return null
            val ivLen = combined[0].toInt() and 0xFF
            if (ivLen < 12 || combined.size <= 1 + ivLen) return null
            val iv = combined.copyOfRange(1, 1 + ivLen)
            val ciphertext = combined.copyOfRange(1 + ivLen, combined.size)
            val cipher = Cipher.getInstance(AES_GCM_TRANSFORMATION)
            cipher.init(Cipher.DECRYPT_MODE, getOrCreateSecretKey(), GCMParameterSpec(128, iv))
            String(cipher.doFinal(ciphertext), Charsets.UTF_8)
        }.getOrNull()
    }

    companion object {
        private const val PREFS_NAME = "filelock_backup_prefs"
        private const val DEDUP_PREFS_NAME = "filelock_backup_dedup"
        private const val ANDROID_KEYSTORE = "AndroidKeyStore"
        private const val KEY_ALIAS = "filelock_backup_master_v1"
        private const val AES_GCM_TRANSFORMATION = "AES/GCM/NoPadding"

        private const val KEY_EXPECTED_EMAIL_ENC = "expected_email_enc"
        private const val KEY_PAIRING_TOKEN_ENC = "pairing_token_enc"
        private const val KEY_PAIRING_TOKEN_ID = "pairing_token_id"
        private const val KEY_API_BASE_URL = "api_base_url"
        private const val KEY_DRIVE_TOKEN_ENC = "drive_token_enc"
        private const val KEY_DRIVE_EMAIL_ENC = "drive_email_enc"
        private const val KEY_DRIVE_TOKEN_EXP_SEC = "drive_token_exp_sec"
        private const val KEY_DRIVE_STATUS_JSON = "drive_status_json"
        private const val KEY_SETTINGS_JSON = "settings_json"
        private const val KEY_SETTINGS_ENABLED_OVERRIDE = "settings_enabled_override"
        private const val KEY_SAF_URIS_JSON = "saf_uris_json"
        private const val KEY_LAST_RUN_JSON = "last_run_json"
    }
}
