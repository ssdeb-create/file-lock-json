package com.ssdeb.filelock

import android.content.ActivityNotFoundException
import android.content.ClipData
import android.content.ContentValues
import android.content.Intent
import android.media.MediaScannerConnection
import android.net.Uri
import android.os.Build
import android.os.Environment
import android.provider.MediaStore
import android.util.Base64
import android.webkit.JavascriptInterface
import android.webkit.MimeTypeMap
import android.widget.Toast
import androidx.appcompat.app.AppCompatActivity
import androidx.core.content.FileProvider
import java.io.BufferedOutputStream
import java.io.File
import java.io.FileOutputStream
import java.util.Locale
import java.util.UUID
import java.util.concurrent.ConcurrentHashMap
import java.util.concurrent.Executors

class FileLockJsBridge(
    private val activity: AppCompatActivity,
    private val trustedHost: String,
    private val currentUrlProvider: () -> String,
    private val openExternalHandler: (String) -> Boolean,
    private val legacyDownloadHandler: (File, String, String) -> Unit,
) {
    private data class TransferSession(
        val id: String,
        val mode: String,
        val filename: String,
        val mimeType: String,
        val extraText: String,
        val tempFile: File,
        val stream: BufferedOutputStream,
        @Volatile var bytesWritten: Long = 0L,
    )

    private val transfers = ConcurrentHashMap<String, TransferSession>()
    private val ioExecutor = Executors.newSingleThreadExecutor()

    private val transfersDir: File
        get() = File(activity.cacheDir, "transfers").apply { mkdirs() }
    private val sharedDir: File
        get() = File(activity.cacheDir, "shared").apply { mkdirs() }
    private val previewsDir: File
        get() = File(activity.cacheDir, "previews").apply { mkdirs() }

    private fun isTrustedOrigin(): Boolean {
        val raw = currentUrlProvider().trim()
        if (raw.isEmpty()) return false
        val uri = runCatching { Uri.parse(raw) }.getOrNull() ?: return false
        return uri.scheme.equals("https", ignoreCase = true) &&
            uri.host.equals(trustedHost, ignoreCase = true) &&
            uri.port == -1 &&
            uri.userInfo.isNullOrEmpty()
    }

    @JavascriptInterface
    fun isAndroidApp(): Boolean = true

    @JavascriptInterface
    fun getAppVersion(): String = BuildConfig.VERSION_NAME

    @JavascriptInterface
    fun beginTransfer(mode: String?, filename: String?, mimeType: String?, extraText: String?): String {
        if (!isTrustedOrigin()) return ""
        if (transfers.size >= MAX_ACTIVE_TRANSFERS) {
            showToast("Too many active downloads. Please wait a moment.")
            return ""
        }
        val cleanMode = when ((mode ?: "save").trim().lowercase(Locale.ROOT)) {
            "share" -> "share"
            "open_pdf", "open" -> "open_pdf"
            else -> "save"
        }
        val safeName = sanitizeFilename(filename ?: "download")
        val resolvedMime = resolveMimeType(safeName, mimeType)
        val id = UUID.randomUUID().toString()
        val tempFile = File(transfersDir, "$id.part")

        return try {
            val stream = BufferedOutputStream(FileOutputStream(tempFile), 32 * 1024)
            transfers[id] = TransferSession(
                id = id,
                mode = cleanMode,
                filename = safeName,
                mimeType = resolvedMime,
                extraText = (extraText ?: "").take(2000),
                tempFile = tempFile,
                stream = stream,
            )
            id
        } catch (_: Exception) {
            tempFile.delete()
            ""
        }
    }

    @JavascriptInterface
    fun appendTransferChunk(transferId: String?, base64Chunk: String?): Boolean {
        if (!isTrustedOrigin() || transferId.isNullOrBlank() || base64Chunk == null) return false
        val session = transfers[transferId] ?: return false
        if (base64Chunk.isEmpty()) return true
        return try {
            val bytes = Base64.decode(base64Chunk, Base64.DEFAULT)
            if (session.bytesWritten + bytes.size > MAX_TRANSFER_BYTES) {
                cancelTransfer(transferId)
                showToast("File exceeds the 150 MB mobile transfer limit.")
                return false
            }
            synchronized(session.stream) {
                session.stream.write(bytes)
                session.bytesWritten += bytes.size
            }
            true
        } catch (_: Exception) {
            cancelTransfer(transferId)
            false
        }
    }

    @JavascriptInterface
    fun finishTransfer(transferId: String?): Boolean {
        if (!isTrustedOrigin() || transferId.isNullOrBlank()) return false
        val session = transfers.remove(transferId) ?: return false
        return try {
            synchronized(session.stream) {
                session.stream.flush()
                session.stream.close()
            }
            ioExecutor.execute {
                try {
                    when (session.mode) {
                        "share" -> handleShare(session)
                        "open_pdf" -> handleOpenPreview(session)
                        else -> handleSave(session)
                    }
                } catch (_: Exception) {
                    session.tempFile.delete()
                    showToast("Could not complete file action for ${session.filename}.")
                }
            }
            true
        } catch (_: Exception) {
            session.tempFile.delete()
            false
        }
    }

    @JavascriptInterface
    fun cancelTransfer(transferId: String?) {
        if (!isTrustedOrigin() || transferId.isNullOrBlank()) return
        val session = transfers.remove(transferId) ?: return
        runCatching { session.stream.close() }
        runCatching { session.tempFile.delete() }
    }

    @JavascriptInterface
    fun shareText(title: String?, text: String?, url: String?): Boolean {
        if (!isTrustedOrigin()) return false
        val bodyParts = buildList {
            if (!text.isNullOrBlank()) add(text.trim())
            if (!url.isNullOrBlank()) add(url.trim())
        }
        if (bodyParts.isEmpty()) return false
        val shareIntent = Intent(Intent.ACTION_SEND).apply {
            type = "text/plain"
            if (!title.isNullOrBlank()) putExtra(Intent.EXTRA_SUBJECT, title.trim())
            putExtra(Intent.EXTRA_TEXT, bodyParts.joinToString("\n"))
        }
        activity.runOnUiThread {
            if (!activity.isFinishing && !activity.isDestroyed) {
                runCatching {
                    activity.startActivity(Intent.createChooser(shareIntent, title?.takeIf { it.isNotBlank() } ?: "Share"))
                }.onFailure {
                    showToast("No app available to share this content.")
                }
            }
        }
        return true
    }

    @JavascriptInterface
    fun openExternalUrl(url: String?): Boolean {
        if (!isTrustedOrigin() || url.isNullOrBlank()) return false
        val trimmed = url.trim()
        val parsed = runCatching { Uri.parse(trimmed) }.getOrNull() ?: return false
        val scheme = parsed.scheme?.lowercase(Locale.ROOT).orEmpty()
        if (scheme !in setOf("https", "http", "mailto", "tel", "sms", "whatsapp")) return false
        activity.runOnUiThread {
            if (!activity.isFinishing && !activity.isDestroyed) {
                openExternalHandler(trimmed)
            }
        }
        return true
    }

    @JavascriptInterface
    fun showToast(message: String?) {
        if (message.isNullOrBlank()) return
        val text = message.trim().take(240)
        activity.runOnUiThread {
            if (!activity.isFinishing && !activity.isDestroyed) {
                Toast.makeText(activity, text, Toast.LENGTH_SHORT).show()
            }
        }
    }

    private fun handleSave(session: TransferSession) {
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.Q) {
            saveViaMediaStore(session.tempFile, session.filename, session.mimeType)
            session.tempFile.delete()
        } else {
            legacyDownloadHandler(session.tempFile, session.filename, session.mimeType)
        }
    }

    fun saveViaMediaStore(sourceFile: File, safeName: String, mimeType: String) {
        if (Build.VERSION.SDK_INT < Build.VERSION_CODES.Q) return
        val resolver = activity.contentResolver
        val values = ContentValues().apply {
            put(MediaStore.Downloads.DISPLAY_NAME, safeName)
            put(MediaStore.Downloads.MIME_TYPE, mimeType)
            put(MediaStore.Downloads.RELATIVE_PATH, Environment.DIRECTORY_DOWNLOADS)
            put(MediaStore.Downloads.IS_PENDING, 1)
        }
        val collection = MediaStore.Downloads.getContentUri(MediaStore.VOLUME_EXTERNAL_PRIMARY)
        val uri = resolver.insert(collection, values)
            ?: throw IllegalStateException("MediaStore insert failed")
        try {
            resolver.openOutputStream(uri)?.use { out ->
                sourceFile.inputStream().use { input -> input.copyTo(out, bufferSize = 32 * 1024) }
            } ?: throw IllegalStateException("OutputStream unavailable")
            values.clear()
            values.put(MediaStore.Downloads.IS_PENDING, 0)
            resolver.update(uri, values, null, null)
            showToast("Saved to Downloads: $safeName")
        } catch (e: Exception) {
            resolver.delete(uri, null, null)
            throw e
        }
    }

    fun writeLegacyDownloadFile(sourceFile: File, safeName: String, mimeType: String) {
        @Suppress("DEPRECATION")
        val downloadsDir = Environment.getExternalStoragePublicDirectory(Environment.DIRECTORY_DOWNLOADS)
        if (!downloadsDir.exists()) downloadsDir.mkdirs()
        val destFile = uniqueDestinationFile(downloadsDir, safeName)
        try {
            sourceFile.copyTo(destFile, overwrite = true)
            MediaScannerConnection.scanFile(
                activity,
                arrayOf(destFile.absolutePath),
                arrayOf(mimeType),
                null,
            )
            showToast("Saved to Downloads: ${destFile.name}")
        } finally {
            sourceFile.delete()
        }
    }

    private fun handleShare(session: TransferSession) {
        val bucket = File(sharedDir, UUID.randomUUID().toString()).apply { mkdirs() }
        val destFile = File(bucket, session.filename)
        try {
            session.tempFile.copyTo(destFile, overwrite = true)
        } finally {
            session.tempFile.delete()
        }
        val uri = FileProvider.getUriForFile(activity, "${activity.packageName}.fileprovider", destFile)
        val sendIntent = Intent(Intent.ACTION_SEND).apply {
            type = session.mimeType
            putExtra(Intent.EXTRA_STREAM, uri)
            putExtra(Intent.EXTRA_SUBJECT, session.filename)
            if (session.extraText.isNotBlank()) putExtra(Intent.EXTRA_TEXT, session.extraText)
            clipData = ClipData.newRawUri(session.filename, uri)
            addFlags(Intent.FLAG_GRANT_READ_URI_PERMISSION)
        }
        activity.runOnUiThread {
            if (!activity.isFinishing && !activity.isDestroyed) {
                try {
                    activity.startActivity(Intent.createChooser(sendIntent, "Share ${session.filename}"))
                } catch (_: ActivityNotFoundException) {
                    showToast("No app found to share this file.")
                }
            }
        }
    }

    private fun handleOpenPreview(session: TransferSession) {
        val bucket = File(previewsDir, UUID.randomUUID().toString()).apply { mkdirs() }
        val destFile = File(bucket, session.filename)
        try {
            session.tempFile.copyTo(destFile, overwrite = true)
        } finally {
            session.tempFile.delete()
        }
        val uri = FileProvider.getUriForFile(activity, "${activity.packageName}.fileprovider", destFile)
        val viewIntent = Intent(Intent.ACTION_VIEW).apply {
            setDataAndType(uri, session.mimeType)
            clipData = ClipData.newRawUri(session.filename, uri)
            addFlags(Intent.FLAG_GRANT_READ_URI_PERMISSION)
        }
        activity.runOnUiThread {
            if (!activity.isFinishing && !activity.isDestroyed) {
                try {
                    activity.startActivity(viewIntent)
                } catch (_: ActivityNotFoundException) {
                    if (!ioExecutor.isShutdown) {
                        runCatching {
                            ioExecutor.execute {
                                runCatching {
                                    if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.Q) {
                                        saveViaMediaStore(destFile, session.filename, session.mimeType)
                                        destFile.delete()
                                    } else {
                                        legacyDownloadHandler(destFile, session.filename, session.mimeType)
                                    }
                                }.onSuccess {
                                    showToast("No viewer app installed — saved to Downloads.")
                                }.onFailure {
                                    showToast("No app installed to open this file.")
                                }
                            }
                        }.onFailure {
                            showToast("No app installed to open this file.")
                        }
                    } else {
                        showToast("No app installed to open this file.")
                    }
                }
            }
        }
    }

    fun cleanupStaleFiles() {
        ioExecutor.execute {
            runCatching {
                transfersDir.listFiles()?.forEach { it.delete() }
                val cutoff = System.currentTimeMillis() - STALE_CACHE_MS
                listOf(sharedDir, previewsDir, File(activity.cacheDir, "camera")).forEach { dir ->
                    dir.listFiles()?.forEach { entry ->
                        if (entry.lastModified() < cutoff) entry.deleteRecursively()
                    }
                }
            }
        }
    }

    fun cleanupOnDestroy() {
        transfers.keys.toList().forEach { id ->
            val session = transfers.remove(id) ?: return@forEach
            runCatching { session.stream.close() }
            runCatching { session.tempFile.delete() }
        }
        // Leave shared/, previews/, and camera/ intact so external apps still reading
        // FileProvider URIs succeed; cleanupStaleFiles() purges them after STALE_CACHE_MS (30m).
        runCatching {
            transfersDir.listFiles()?.forEach { it.delete() }
        }
        ioExecutor.shutdown()
    }

    fun shutdown() {
        cleanupOnDestroy()
    }

    companion object {
        private const val MAX_ACTIVE_TRANSFERS = 8
        private const val MAX_TRANSFER_BYTES = 150L * 1024L * 1024L
        private const val STALE_CACHE_MS = 30L * 60L * 1000L

        fun sanitizeFilename(raw: String): String {
            val base = raw.substringAfterLast('/').substringAfterLast('\\')
            val cleaned = base
                .replace(Regex("[\\x00-\\x1F\\x7F/:*?\"<>|]"), "_")
                .trim()
                .trimStart('.')
            val fallback = if (cleaned.isBlank()) "file_lock_download" else cleaned
            if (fallback.length <= 160) return fallback
            val dot = fallback.lastIndexOf('.')
            return if (dot > 0 && fallback.length - dot <= 12) {
                val ext = fallback.substring(dot)
                fallback.substring(0, 160 - ext.length) + ext
            } else {
                fallback.substring(0, 160)
            }
        }

        fun resolveMimeType(filename: String, provided: String?): String {
            val clean = provided?.substringBefore(';')?.trim()?.lowercase(Locale.ROOT).orEmpty()
            if (clean.isNotEmpty() && clean != "application/octet-stream" && clean.contains('/')) {
                return clean
            }
            val ext = filename.substringAfterLast('.', "").lowercase(Locale.ROOT)
            return when (ext) {
                "pdf" -> "application/pdf"
                "jpg", "jpeg" -> "image/jpeg"
                "png" -> "image/png"
                "webp" -> "image/webp"
                "svg" -> "image/svg+xml"
                "doc" -> "application/msword"
                "docx" -> "application/vnd.openxmlformats-officedocument.wordprocessingml.document"
                "zip" -> "application/zip"
                "md" -> "text/markdown"
                "txt" -> "text/plain"
                else -> MimeTypeMap.getSingleton().getMimeTypeFromExtension(ext) ?: "application/octet-stream"
            }
        }

        private fun uniqueDestinationFile(dir: File, filename: String): File {
            var candidate = File(dir, filename)
            if (!candidate.exists()) return candidate
            val dot = filename.lastIndexOf('.')
            val stem = if (dot > 0) filename.substring(0, dot) else filename
            val ext = if (dot > 0) filename.substring(dot) else ""
            for (i in 1..999) {
                candidate = File(dir, "$stem ($i)$ext")
                if (!candidate.exists()) return candidate
            }
            return File(dir, "${stem}_${System.currentTimeMillis()}$ext")
        }
    }
}
