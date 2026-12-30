package com.ssdeb.filelock.backup

import org.json.JSONObject
import java.io.BufferedReader
import java.io.ByteArrayOutputStream
import java.io.InputStream
import java.io.InputStreamReader
import java.net.HttpURLConnection
import java.net.URI
import java.net.URL
import java.net.URLEncoder
import java.util.Locale
import java.util.UUID

data class DriveFileEntry(
    val id: String,
    val name: String,
    val sizeBytes: Long,
)

/**
 * Minimal Google Drive REST API v3 client using a short-lived `drive.file` access token.
 * - Verifies returned account email matches signed-in File Lock email when available.
 * - Creates folders cleanly with escaped Drive query literals.
 * - Uses multipart upload (<= 5 MB) and resumable upload (> 5 MB).
 * - Never deletes existing Google Drive files.
 */
class GoogleDriveClient(
    private val accessToken: String,
) {
    private val folderCache = HashMap<String, String>()

    /**
     * Best-effort verification against Drive API v3 `about.get?fields=user(emailAddress)`.
     * Returns null if Drive omits emailAddress for the token scope; otherwise returns the email.
     */
    fun fetchAccountEmail(): String? {
        val url = "$DRIVE_API_BASE/about?fields=user(emailAddress)"
        val (code, body) = executeJson("GET", url, null)
        if (code == 401 || code == 403) {
            throw BackupApiError(code, "drive_auth_error", "Google Drive rejected the access token (HTTP $code).")
        }
        if (code !in 200..299) {
            return null
        }
        return runCatching {
            JSONObject(body).optJSONObject("user")?.optNullableString("emailAddress")
        }.getOrNull()
    }

    fun verifyEmailMatchesIfAvailable(expectedEmail: String) {
        val expected = expectedEmail.trim().lowercase(Locale.ROOT)
        if (expected.isEmpty()) {
            throw BackupApiError(401, "not_signed_in", "Missing signed-in File Studio email.")
        }
        val driveEmail = fetchAccountEmail()
        if (!driveEmail.isNullOrBlank() && driveEmail.trim().lowercase(Locale.ROOT) != expected) {
            throw BackupApiError(
                403,
                "email_mismatch",
                "Google Drive account ($driveEmail) does not match signed-in account ($expectedEmail).",
            )
        }
    }

    fun ensureFolderPath(segments: List<String>): String {
        var parentId = "root"
        val pathKey = StringBuilder("root")
        for (rawSegment in segments) {
            val seg = BackupSettings.sanitizeFolderSegment(rawSegment, fallback = "Backup")
            pathKey.append('/').append(seg)
            val key = pathKey.toString()
            val cached = folderCache[key]
            if (cached != null) {
                parentId = cached
                continue
            }
            val found = findFolder(seg, parentId)
            val id = found ?: createFolder(seg, parentId)
            folderCache[key] = id
            parentId = id
        }
        return parentId
    }

    private fun findFolder(name: String, parentId: String): String? {
        val q = "mimeType = '$FOLDER_MIME' and name = '${escapeQueryLiteral(name)}' and '${escapeQueryLiteral(parentId)}' in parents and trashed = false"
        val encodedQ = URLEncoder.encode(q, "UTF-8")
        val url = "$DRIVE_API_BASE/files?q=$encodedQ&fields=files(id,name)&pageSize=1&spaces=drive"
        val (code, body) = executeJson("GET", url, null)
        if (code !in 200..299) {
            throw BackupApiError(code, "drive_list_failed", "Failed to query Drive folder '$name' (HTTP $code).")
        }
        val files = JSONObject(body).optJSONArray("files") ?: return null
        if (files.length() == 0) return null
        return files.optJSONObject(0)?.optNullableString("id")
    }

    private fun createFolder(name: String, parentId: String): String {
        val meta = JSONObject()
            .put("name", name)
            .put("mimeType", FOLDER_MIME)
            .put("parents", org.json.JSONArray().put(parentId))
        val (code, body) = executeJson("POST", "$DRIVE_API_BASE/files?fields=id,name", meta)
        if (code !in 200..299) {
            throw BackupApiError(code, "drive_folder_failed", "Failed to create Drive folder '$name' (HTTP $code).")
        }
        return JSONObject(body).optString("id").takeIf { it.isNotBlank() }
            ?: throw BackupApiError(502, "drive_folder_failed", "Drive did not return folder ID for '$name'.")
    }

    fun findFileInFolder(name: String, parentId: String): DriveFileEntry? {
        val q = "mimeType != '$FOLDER_MIME' and name = '${escapeQueryLiteral(name)}' and '${escapeQueryLiteral(parentId)}' in parents and trashed = false"
        val encodedQ = URLEncoder.encode(q, "UTF-8")
        val url = "$DRIVE_API_BASE/files?q=$encodedQ&fields=files(id,name,size)&pageSize=1&spaces=drive"
        val (code, body) = executeJson("GET", url, null)
        if (code !in 200..299) return null
        val files = JSONObject(body).optJSONArray("files") ?: return null
        if (files.length() == 0) return null
        val obj = files.optJSONObject(0) ?: return null
        val id = obj.optNullableString("id") ?: return null
        return DriveFileEntry(
            id = id,
            name = obj.optString("name", name),
            sizeBytes = obj.optString("size", "0").toLongOrNull() ?: 0L,
        )
    }

    fun downloadTextFile(fileId: String): String? {
        val url = URL("$DRIVE_API_BASE/files/${URLEncoder.encode(fileId, "UTF-8")}?alt=media")
        val conn = openAuthConnection(url, "GET")
        return try {
            val code = conn.responseCode
            if (code !in 200..299) return null
            conn.inputStream.use { it.readBytes().toString(Charsets.UTF_8) }
        } catch (_: Exception) {
            null
        } finally {
            conn.disconnect()
        }
    }

    /**
     * Uploads a file to Drive without deleting existing Drive files.
     * If a file with the exact same name and size already exists in the parent folder,
     * returns that existing file ID without duplicating. If the same name exists with a
     * different size, uploads with a collision-safe suffix `name (n).ext`.
     */
    fun uploadFileSafe(
        parentId: String,
        filename: String,
        mimeType: String,
        sizeBytes: Long,
        openStream: () -> InputStream?,
    ): Pair<String, String> {
        val safeName = BackupSettings.sanitizeFilename(filename)
        val existing = findFileInFolder(safeName, parentId)
        if (existing != null && existing.sizeBytes == sizeBytes && sizeBytes >= 0L) {
            return existing.id to existing.name
        }
        val targetName = if (existing == null) {
            safeName
        } else {
            chooseNonCollidingName(parentId, safeName)
        }

        val id = if (sizeBytes in 0L..MULTIPART_THRESHOLD_BYTES) {
            val data = openStream()?.use { it.readBytes() }
                ?: throw BackupApiError(0, "file_unreadable", "Unable to open '$safeName' for upload.")
            uploadMultipart(parentId, targetName, mimeType, data)
        } else {
            uploadResumable(parentId, targetName, mimeType, sizeBytes, openStream)
        }
        return id to targetName
    }

    private fun chooseNonCollidingName(parentId: String, filename: String): String {
        val dot = filename.lastIndexOf('.')
        val stem = if (dot > 0) filename.substring(0, dot) else filename
        val ext = if (dot > 0) filename.substring(dot) else ""
        for (i in 1..25) {
            val candidate = "$stem ($i)$ext"
            if (findFileInFolder(candidate, parentId) == null) return candidate
        }
        return "${stem}_${System.currentTimeMillis()}$ext"
    }

    /**
     * Creates or updates a JSON manifest file in-place (PATCH by file ID; never deletes).
     */
    fun upsertJsonFile(parentId: String, filename: String, contentJson: String): String {
        val safeName = BackupSettings.sanitizeFilename(filename)
        val existing = findFileInFolder(safeName, parentId)
        val bytes = contentJson.toByteArray(Charsets.UTF_8)
        if (existing == null) {
            return uploadMultipart(parentId, safeName, "application/json", bytes)
        }
        val url = URL("$DRIVE_UPLOAD_BASE/files/${URLEncoder.encode(existing.id, "UTF-8")}?uploadType=media&fields=id")
        val conn = openAuthConnection(url, "PATCH").apply {
            doOutput = true
            setRequestProperty("Content-Type", "application/json; charset=UTF-8")
            setFixedLengthStreamingMode(bytes.size)
        }
        return try {
            conn.outputStream.use { it.write(bytes) }
            val code = conn.responseCode
            val body = readResponseBody(conn, code)
            if (code !in 200..299) {
                throw BackupApiError(code, "drive_manifest_failed", "Failed to update manifest (HTTP $code).")
            }
            JSONObject(body).optString("id", existing.id)
        } finally {
            conn.disconnect()
        }
    }

    private fun uploadMultipart(
        parentId: String,
        name: String,
        mimeType: String,
        data: ByteArray,
    ): String {
        val boundary = "filelock_${UUID.randomUUID().toString().replace("-", "")}"
        val metadata = JSONObject()
            .put("name", name)
            .put("parents", org.json.JSONArray().put(parentId))
            .toString()

        val payload = ByteArrayOutputStream().apply {
            write("--$boundary\r\n".toByteArray(Charsets.UTF_8))
            write("Content-Type: application/json; charset=UTF-8\r\n\r\n".toByteArray(Charsets.UTF_8))
            write(metadata.toByteArray(Charsets.UTF_8))
            write("\r\n--$boundary\r\n".toByteArray(Charsets.UTF_8))
            write("Content-Type: $mimeType\r\n\r\n".toByteArray(Charsets.UTF_8))
            write(data)
            write("\r\n--$boundary--\r\n".toByteArray(Charsets.UTF_8))
        }.toByteArray()

        val url = URL("$DRIVE_UPLOAD_BASE/files?uploadType=multipart&fields=id,name")
        val conn = openAuthConnection(url, "POST").apply {
            doOutput = true
            readTimeout = 90_000
            setRequestProperty("Content-Type", "multipart/related; boundary=$boundary")
            setFixedLengthStreamingMode(payload.size)
        }
        return try {
            conn.outputStream.use { it.write(payload) }
            val code = conn.responseCode
            val body = readResponseBody(conn, code)
            if (code !in 200..299) {
                throw BackupApiError(code, "drive_upload_failed", "Drive multipart upload failed (HTTP $code).")
            }
            JSONObject(body).optString("id").takeIf { it.isNotBlank() }
                ?: throw BackupApiError(502, "drive_upload_failed", "Drive did not return file ID for '$name'.")
        } finally {
            conn.disconnect()
        }
    }

    private fun uploadResumable(
        parentId: String,
        name: String,
        mimeType: String,
        sizeBytes: Long,
        openStream: () -> InputStream?,
    ): String {
        val initMeta = JSONObject()
            .put("name", name)
            .put("parents", org.json.JSONArray().put(parentId))
            .toString()
            .toByteArray(Charsets.UTF_8)

        val initUrl = URL("$DRIVE_UPLOAD_BASE/files?uploadType=resumable&fields=id,name")
        val initConn = openAuthConnection(initUrl, "POST").apply {
            doOutput = true
            setRequestProperty("Content-Type", "application/json; charset=UTF-8")
            setRequestProperty("X-Upload-Content-Type", mimeType)
            if (sizeBytes >= 0L) {
                setRequestProperty("X-Upload-Content-Length", sizeBytes.toString())
            }
            setFixedLengthStreamingMode(initMeta.size)
        }
        val sessionUrl = try {
            initConn.outputStream.use { it.write(initMeta) }
            val code = initConn.responseCode
            if (code !in 200..299) {
                throw BackupApiError(code, "drive_upload_failed", "Failed to start resumable upload (HTTP $code).")
            }
            initConn.getHeaderField("Location")?.trim()
                ?.takeIf { isValidGoogleUploadUrl(it) }
                ?: throw BackupApiError(502, "drive_upload_failed", "Drive did not return a valid resumable upload URI.")
        } finally {
            initConn.disconnect()
        }

        val uploadConn = (URL(sessionUrl).openConnection() as HttpURLConnection).apply {
            requestMethod = "PUT"
            instanceFollowRedirects = false
            connectTimeout = 25_000
            readTimeout = 180_000
            doOutput = true
            setRequestProperty("Authorization", "Bearer $accessToken")
            setRequestProperty("Content-Type", mimeType)
            if (sizeBytes >= 0L) {
                setFixedLengthStreamingMode(sizeBytes)
            } else {
                setChunkedStreamingMode(64 * 1024)
            }
        }
        return try {
            val stream = openStream()
                ?: throw BackupApiError(0, "file_unreadable", "Unable to open '$name' for resumable upload.")
            stream.use { input ->
                uploadConn.outputStream.use { out ->
                    val buffer = ByteArray(64 * 1024)
                    while (true) {
                        val read = input.read(buffer)
                        if (read <= 0) break
                        out.write(buffer, 0, read)
                    }
                    out.flush()
                }
            }
            val code = uploadConn.responseCode
            val body = readResponseBody(uploadConn, code)
            if (code !in 200..299) {
                throw BackupApiError(code, "drive_upload_failed", "Drive resumable upload failed (HTTP $code).")
            }
            JSONObject(body).optString("id").takeIf { it.isNotBlank() }
                ?: throw BackupApiError(502, "drive_upload_failed", "Drive did not return file ID for '$name'.")
        } finally {
            uploadConn.disconnect()
        }
    }

    private fun executeJson(method: String, urlStr: String, body: JSONObject?): Pair<Int, String> {
        val conn = openAuthConnection(URL(urlStr), method).apply {
            if (body != null) {
                doOutput = true
                setRequestProperty("Content-Type", "application/json; charset=UTF-8")
            }
        }
        return try {
            if (body != null) {
                val payload = body.toString().toByteArray(Charsets.UTF_8)
                conn.setFixedLengthStreamingMode(payload.size)
                conn.outputStream.use { it.write(payload) }
            }
            val code = conn.responseCode
            code to readResponseBody(conn, code)
        } finally {
            conn.disconnect()
        }
    }

    private fun openAuthConnection(url: URL, method: String): HttpURLConnection {
        if (!url.protocol.equals("https", ignoreCase = true)) {
            throw BackupApiError(400, "insecure_url", "Refusing non-HTTPS Google Drive URL.")
        }
        return (url.openConnection() as HttpURLConnection).apply {
            requestMethod = method
            instanceFollowRedirects = false
            connectTimeout = 20_000
            readTimeout = 30_000
            setRequestProperty("Authorization", "Bearer $accessToken")
            setRequestProperty("Accept", "application/json")
        }
    }

    private fun readResponseBody(conn: HttpURLConnection, code: Int): String {
        val stream = if (code in 200..299) conn.inputStream else conn.errorStream
        return stream?.use { input ->
            BufferedReader(InputStreamReader(input, Charsets.UTF_8)).readText()
        }.orEmpty()
    }

    companion object {
        private const val DRIVE_API_BASE = "https://www.googleapis.com/drive/v3"
        private const val DRIVE_UPLOAD_BASE = "https://www.googleapis.com/upload/drive/v3"
        private const val FOLDER_MIME = "application/vnd.google-apps.folder"
        const val MULTIPART_THRESHOLD_BYTES = 5L * 1024L * 1024L

        fun escapeQueryLiteral(value: String): String =
            value.replace("\\", "\\\\").replace("'", "\\'")

        fun isValidGoogleUploadUrl(rawUrl: String): Boolean {
            val uri = runCatching { URI(rawUrl.trim()) }.getOrNull() ?: return false
            if (!uri.scheme.equals("https", ignoreCase = true)) return false
            if (!uri.userInfo.isNullOrEmpty()) return false
            val host = uri.host?.lowercase(Locale.ROOT).orEmpty()
            return host == "googleapis.com" || host.endsWith(".googleapis.com")
        }
    }
}
