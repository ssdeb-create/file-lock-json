package com.ssdeb.filelock.backup

import android.webkit.CookieManager
import com.ssdeb.filelock.BuildConfig
import org.json.JSONArray
import org.json.JSONObject
import java.io.BufferedReader
import java.io.IOException
import java.io.InputStreamReader
import java.net.HttpURLConnection
import java.net.URI
import java.net.URL
import java.net.URLEncoder
import java.util.Locale

/**
 * HTTPS-only client for File Lock's /api/backup/ REST API endpoints.
 * Supports either long-lived revocable Bearer pairing tokens (`lfc_bak_...`) or
 * the WebView `lfc_auth` session cookie for initial session bootstrapping.
 */
class BackupApiClient(
    private val configStore: BackupConfigStore,
    private val cookieHeaderOverride: String? = null,
) {
    fun resolveBaseUrl(): String {
        val candidate = configStore.apiBaseUrl.ifBlank { BuildConfig.API_BASE_URL }
        return if (isAllowedBaseUrl(candidate)) {
            candidate.trimEnd('/')
        } else {
            BuildConfig.API_BASE_URL.trimEnd('/')
        }
    }

    private fun resolveAuthHeader(baseUrl: String): Pair<String, String>? {
        val token = configStore.pairingToken
        if (token.isNotBlank()) {
            return "Authorization" to "Bearer $token"
        }
        val cookie = resolveSessionCookie(baseUrl)
        if (!cookie.isNullOrBlank()) {
            return "Cookie" to cookie
        }
        return null
    }

    private fun resolveSessionCookie(baseUrl: String): String? {
        if (!cookieHeaderOverride.isNullOrBlank()) return cookieHeaderOverride
        return runCatching {
            val cm = CookieManager.getInstance()
            val appCookie = cm.getCookie(BuildConfig.APP_URL)
            if (!appCookie.isNullOrBlank() && appCookie.contains("lfc_auth=")) {
                return appCookie
            }
            val apiCookie = cm.getCookie(baseUrl)
            apiCookie?.takeIf { it.contains("lfc_auth=") }
        }.getOrNull()
    }

    fun hasAuthAvailable(): Boolean = resolveAuthHeader(resolveBaseUrl()) != null

    fun hasWebViewSessionCookie(): Boolean = !resolveSessionCookie(resolveBaseUrl()).isNullOrBlank()

    /**
     * Fetches GET /api/backup/status using Bearer token or WebView cookie.
     * Useful when opening Backup Settings inside the app before the web UI calls syncBackupSession().
     */
    fun getStatus(): JSONObject = requestJson("GET", "/api/backup/status", null)

    fun getSettings(): Pair<String, BackupSettings> {
        val obj = requestJson("GET", "/api/backup/settings", null)
        val expectedEmail = obj.optString("expectedEmail", "").trim()
        val settings = BackupSettings.fromJson(obj, fallback = configStore.loadSettings())
        if (expectedEmail.isNotBlank()) {
            configStore.expectedEmail = expectedEmail
        }
        configStore.saveSettings(settings)
        return expectedEmail to settings
    }

    fun updateSettings(patch: JSONObject): Pair<String, BackupSettings> {
        val obj = requestJson("PUT", "/api/backup/settings", patch)
        val expectedEmail = obj.optString("expectedEmail", "").trim()
        val settings = BackupSettings.fromJson(obj, fallback = configStore.loadSettings())
        if (expectedEmail.isNotBlank()) {
            configStore.expectedEmail = expectedEmail
        }
        configStore.saveSettings(settings)
        return expectedEmail to settings
    }

    fun getDriveStatus(): DriveStatus {
        val obj = requestJson("GET", "/api/backup/drive/status", null)
        configStore.saveDriveStatusJson(obj)
        return DriveStatus.fromJson(obj)
    }

    fun startDriveConnect(redirectAfter: String = "${BuildConfig.APP_URL}?tab=backup"): String {
        val body = JSONObject().put("redirectAfter", redirectAfter)
        val obj = requestJson("POST", "/api/backup/drive/connect", body)
        return obj.optString("authUrl", "").trim().also { url ->
            if (!url.startsWith("https://", ignoreCase = true)) {
                throw BackupApiError(502, "invalid_auth_url", "Server returned an invalid Google OAuth URL.")
            }
        }
    }

    fun disconnectDrive(): JSONObject {
        configStore.clearCachedDriveToken()
        return requestJson("POST", "/api/backup/drive/disconnect", JSONObject())
    }

    /**
     * Fetches a fresh short-lived Google Drive access token and enforces same-email match.
     */
    fun fetchDriveAccessToken(signedInEmail: String): DriveAccessToken {
        val expected = signedInEmail.trim()
        if (expected.isEmpty()) {
            throw BackupApiError(401, "not_signed_in", "Sign in to File Studio before backing up.")
        }
        val obj = requestJson("POST", "/api/backup/drive/token", JSONObject())
        val token = DriveAccessToken.fromJson(obj)
        if (!token.matchesExpected(expected)) {
            configStore.clearCachedDriveToken()
            throw BackupApiError(
                403,
                "email_mismatch",
                "Google Drive account (${token.driveEmail.ifBlank { "unknown" }}) does not match signed-in account ($expected).",
            )
        }
        configStore.saveCachedDriveToken(token.accessToken, token.driveEmail, token.expiresAtEpochSec)
        return token
    }

    /**
     * Calls POST /api/backup/pairing-token (e.g. from an existing WebView session cookie)
     * to mint a revocable Bearer pairing token for reliable background WorkManager backups.
     */
    fun createPairingToken(label: String = "Android Auto Backup"): Pair<String, String> {
        val body = JSONObject()
            .put("label", label.take(64))
            .put("deviceType", "android")
            .put("expiresInDays", 180)
        // Use cookie header explicitly when minting from WebView session if no pairing token exists yet.
        val obj = requestJson("POST", "/api/backup/pairing-token", body)
        val rawToken = obj.optString("token", "").trim()
        val tokenId = obj.optString("id", "").trim()
        val returnedBackend = obj.optString("backendUrl", "").trim()
        if (rawToken.isBlank()) {
            throw BackupApiError(502, "missing_token", "Server did not return a pairing token.")
        }
        configStore.pairingToken = rawToken
        configStore.pairingTokenId = tokenId
        if (returnedBackend.isNotBlank() && isAllowedBaseUrl(returnedBackend)) {
            configStore.apiBaseUrl = returnedBackend
        }
        return tokenId to rawToken
    }

    fun revokePairingTokenWithCredentials(
        baseUrl: String,
        bearerToken: String,
        tokenId: String,
    ) {
        if (tokenId.isBlank() || bearerToken.isBlank()) return
        val resolvedBase = if (isAllowedBaseUrl(baseUrl)) baseUrl.trimEnd('/') else BuildConfig.API_BASE_URL.trimEnd('/')
        runCatching {
            val url = URL("$resolvedBase/api/backup/pairing-token/${URLEncoder.encode(tokenId, "UTF-8")}")
            if (!url.protocol.equals("https", ignoreCase = true)) return
            val conn = (url.openConnection() as HttpURLConnection).apply {
                requestMethod = "DELETE"
                instanceFollowRedirects = false
                connectTimeout = 15_000
                readTimeout = 15_000
                setRequestProperty("Accept", "application/json")
                setRequestProperty("X-Requested-With", REQUESTED_WITH_HEADER)
                setRequestProperty("Authorization", "Bearer $bearerToken")
            }
            try {
                conn.responseCode
            } finally {
                conn.disconnect()
            }
        }
    }

    fun classifyFile(
        fileName: String,
        mimeType: String,
        sizeBytes: Long,
        excerpt: String,
        contentBase64: String?,
        knownFolders: List<ClassifyFolderHint>,
        useMcp: Boolean,
        useAi: Boolean,
        useOcr: Boolean,
    ): ClassifyResult {
        val foldersArr = JSONArray()
        for (hint in knownFolders.take(40)) {
            foldersArr.put(
                JSONObject()
                    .put("name", hint.name)
                    .put("description", hint.description.take(200)),
            )
        }
        val body = JSONObject().apply {
            put("fileName", fileName)
            put("mimeType", mimeType)
            put("size", sizeBytes)
            put("excerpt", excerpt.take(4000))
            if (!contentBase64.isNullOrBlank()) {
                put("contentBase64", contentBase64)
            }
            put("folders", foldersArr)
            put("useMcp", useMcp)
            put("useAi", useAi)
            put("useOcr", useOcr)
        }
        val obj = requestJson("POST", "/api/backup/classify", body, readTimeoutMs = 45_000)
        return ClassifyResult.fromJson(obj)
    }

    fun reportRun(
        runId: String? = null,
        status: String,
        fileCount: Int,
        skippedCount: Int,
        useMcp: Boolean,
        folderLayout: String,
        remoteSummary: String,
        errorMessage: String = "",
        startedAtEpochSec: Double? = null,
        finishedAtEpochSec: Double? = null,
    ): String? {
        val body = JSONObject().apply {
            if (!runId.isNullOrBlank()) put("id", runId)
            put("deviceType", "android")
            put("platform", "android")
            put("status", status)
            put("fileCount", fileCount.coerceAtLeast(0))
            put("skippedCount", skippedCount.coerceAtLeast(0))
            put("useMcp", useMcp)
            put("folderLayout", folderLayout)
            put("remoteSummary", remoteSummary.take(400))
            put("errorMessage", errorMessage.take(500))
            if (startedAtEpochSec != null && startedAtEpochSec > 0.0) {
                put("startedAt", startedAtEpochSec)
            }
            if (finishedAtEpochSec != null && finishedAtEpochSec > 0.0) {
                put("finishedAt", finishedAtEpochSec)
            }
        }
        val obj = requestJson("POST", "/api/backup/runs", body)
        return obj.optJSONObject("run")?.optNullableString("id")
    }

    private fun requestJson(
        method: String,
        path: String,
        body: JSONObject?,
        readTimeoutMs: Int = 25_000,
    ): JSONObject {
        val baseUrl = resolveBaseUrl()
        val auth = resolveAuthHeader(baseUrl)
            ?: throw BackupApiError(401, "not_signed_in", "Sign in to File Studio to sync Auto Backup.")

        val fullUrl = "$baseUrl$path"
        val parsed = URL(fullUrl)
        if (!parsed.protocol.equals("https", ignoreCase = true)) {
            throw BackupApiError(400, "insecure_url", "Refusing non-HTTPS backend URL.")
        }

        val conn = (parsed.openConnection() as HttpURLConnection).apply {
            requestMethod = method
            instanceFollowRedirects = false
            connectTimeout = 20_000
            readTimeout = readTimeoutMs
            setRequestProperty("Accept", "application/json")
            setRequestProperty("X-Requested-With", REQUESTED_WITH_HEADER)
            setRequestProperty(auth.first, auth.second)
            setRequestProperty("User-Agent", "FileLockAndroid/${BuildConfig.VERSION_NAME}")
            if (body != null) {
                doOutput = true
                setRequestProperty("Content-Type", "application/json; charset=UTF-8")
            }
        }

        try {
            if (body != null) {
                val payload = body.toString().toByteArray(Charsets.UTF_8)
                conn.setFixedLengthStreamingMode(payload.size)
                conn.outputStream.use { it.write(payload) }
            }

            val code = conn.responseCode
            val stream = if (code in 200..299) conn.inputStream else conn.errorStream
            val rawText = stream?.use { input ->
                BufferedReader(InputStreamReader(input, Charsets.UTF_8)).readText()
            }.orEmpty()

            if (code in 200..299) {
                return if (rawText.isBlank()) JSONObject() else JSONObject(rawText)
            }

            val errJson = runCatching { JSONObject(rawText) }.getOrNull()
            val errCode = errJson?.optString("code", "http_$code").orEmpty().ifBlank { "http_$code" }
            val errMsg = errJson?.optString("error", "").orEmpty()
                .ifBlank { "Backend request failed (HTTP $code)." }
            throw BackupApiError(code, errCode, errMsg)
        } catch (e: BackupApiError) {
            throw e
        } catch (e: IOException) {
            throw BackupApiError(0, "network_error", e.message ?: "Network error contacting File Studio backend.")
        } finally {
            conn.disconnect()
        }
    }

    companion object {
        const val REQUESTED_WITH_HEADER = "LocalFileStudio"

        fun isAllowedBaseUrl(
            rawUrl: String,
            allowedHosts: Set<String> = defaultAllowedHosts(),
        ): Boolean {
            val uri = runCatching { URI(rawUrl.trim()) }.getOrNull() ?: return false
            if (!uri.scheme.equals("https", ignoreCase = true)) return false
            if (uri.port != -1 || !uri.userInfo.isNullOrEmpty()) return false
            val host = uri.host?.lowercase(Locale.ROOT).orEmpty()
            return host.isNotEmpty() && host in allowedHosts
        }

        private fun defaultAllowedHosts(): Set<String> = buildSet {
            add(BuildConfig.APP_HOST.lowercase(Locale.ROOT))
            runCatching { URI(BuildConfig.API_BASE_URL).host?.lowercase(Locale.ROOT) }
                .getOrNull()?.takeIf { it.isNotEmpty() }?.let { add(it) }
        }
    }
}
