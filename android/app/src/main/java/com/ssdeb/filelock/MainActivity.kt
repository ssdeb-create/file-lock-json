package com.ssdeb.filelock

import android.Manifest
import android.annotation.SuppressLint
import android.app.Activity
import android.app.AlertDialog
import android.app.DownloadManager
import android.content.ActivityNotFoundException
import android.content.Context
import android.content.Intent
import android.content.pm.PackageManager
import android.graphics.Bitmap
import android.net.Uri
import android.os.Build
import android.os.Bundle
import android.os.Environment
import android.os.Message
import android.provider.MediaStore
import android.util.Base64
import android.view.View
import android.webkit.CookieManager
import android.webkit.GeolocationPermissions
import android.webkit.JsPromptResult
import android.webkit.JsResult
import android.webkit.MimeTypeMap
import android.webkit.PermissionRequest
import android.webkit.URLUtil
import android.webkit.ValueCallback
import android.webkit.WebChromeClient
import android.webkit.WebResourceError
import android.webkit.WebResourceRequest
import android.webkit.WebResourceResponse
import android.webkit.WebSettings
import android.webkit.WebView
import android.webkit.WebViewClient
import android.widget.Button
import android.widget.EditText
import android.widget.FrameLayout
import android.widget.LinearLayout
import android.widget.ProgressBar
import android.widget.Toast
import androidx.activity.OnBackPressedCallback
import androidx.activity.enableEdgeToEdge
import androidx.activity.result.contract.ActivityResultContracts
import androidx.appcompat.app.AppCompatActivity
import androidx.core.content.ContextCompat
import androidx.core.content.FileProvider
import androidx.core.splashscreen.SplashScreen.Companion.installSplashScreen
import androidx.core.view.ViewCompat
import androidx.core.view.WindowInsetsCompat
import androidx.core.view.WindowInsetsControllerCompat
import com.ssdeb.filelock.backup.AndroidBackupRunner
import com.ssdeb.filelock.backup.BackupConfigStore
import com.ssdeb.filelock.backup.BackupSettingsActivity
import java.io.File
import java.util.Locale

class MainActivity : AppCompatActivity() {

    private lateinit var webView: WebView
    private lateinit var progressBar: ProgressBar
    private lateinit var errorOverlay: LinearLayout
    private lateinit var jsBridge: FileLockJsBridge

    @Volatile
    private var currentPageUrl: String = APP_URL
    private var initialPageSettled: Boolean = false
    private var hasMainFrameError: Boolean = false

    private var filePathCallback: ValueCallback<Array<Uri>>? = null
    private var pendingCameraFile: File? = null
    private var pendingCameraUri: Uri? = null

    private var pendingWebPermissionRequest: PermissionRequest? = null
    private var pendingGeoOrigin: String? = null
    private var pendingGeoCallback: GeolocationPermissions.Callback? = null

    private data class LegacyPendingDownload(val file: File, val filename: String, val mimeType: String)
    private var pendingLegacyDownload: LegacyPendingDownload? = null
    private var notificationPermissionRequested: Boolean = false
    private var pendingTempWebView: WebView? = null
    private var pendingTempDestroyRunnable: Runnable? = null

    private val notificationPermissionLauncher = registerForActivityResult(
        ActivityResultContracts.RequestPermission()
    ) { _ -> }

    private val backupPermissionsLauncher = registerForActivityResult(
        ActivityResultContracts.RequestMultiplePermissions()
    ) { results ->
        val grantedAny = results.values.any { it }
        Toast.makeText(
            this,
            if (grantedAny) "Auto Backup media permissions granted." else "Permission denied. Use Add folder for SAF backup.",
            Toast.LENGTH_SHORT,
        ).show()
    }

    private val backupFolderPickerLauncher = registerForActivityResult(
        ActivityResultContracts.OpenDocumentTree()
    ) { uri: Uri? ->
        if (uri != null) {
            runCatching {
                contentResolver.takePersistableUriPermission(
                    uri,
                    Intent.FLAG_GRANT_READ_URI_PERMISSION,
                )
            }
            BackupConfigStore(applicationContext).addSafFolderUri(uri.toString())
            Toast.makeText(this, "Folder added to Auto Backup.", Toast.LENGTH_SHORT).show()
        }
    }

    private val fileChooserLauncher = registerForActivityResult(
        ActivityResultContracts.StartActivityForResult()
    ) { result ->
        val callback = filePathCallback
        filePathCallback = null
        val camUri = pendingCameraUri
        val camFile = pendingCameraFile
        pendingCameraUri = null
        pendingCameraFile = null

        if (callback == null) return@registerForActivityResult
        if (result.resultCode != Activity.RESULT_OK) {
            camFile?.delete()
            callback.onReceiveValue(null)
            return@registerForActivityResult
        }

        val uris = mutableListOf<Uri>()
        val data = result.data
        val clip = data?.clipData
        if (clip != null && clip.itemCount > 0) {
            for (i in 0 until clip.itemCount) {
                clip.getItemAt(i).uri?.let { uris.add(it) }
            }
        } else if (data?.data != null) {
            uris.add(data.data!!)
        } else if (camUri != null && camFile != null && camFile.exists() && camFile.length() > 0L) {
            uris.add(camUri)
        }

        if (uris.isEmpty()) {
            camFile?.delete()
            callback.onReceiveValue(null)
        } else {
            callback.onReceiveValue(uris.toTypedArray())
        }
    }

    private val cameraPermissionLauncher = registerForActivityResult(
        ActivityResultContracts.RequestPermission()
    ) { granted ->
        val req = pendingWebPermissionRequest
        pendingWebPermissionRequest = null
        if (req == null) return@registerForActivityResult
        if (granted) {
            req.grant(arrayOf(PermissionRequest.RESOURCE_VIDEO_CAPTURE))
        } else {
            req.deny()
            Toast.makeText(this, "Camera permission denied. You can still upload a photo.", Toast.LENGTH_SHORT).show()
        }
    }

    private val locationPermissionLauncher = registerForActivityResult(
        ActivityResultContracts.RequestMultiplePermissions()
    ) { results ->
        val origin = pendingGeoOrigin
        val cb = pendingGeoCallback
        pendingGeoOrigin = null
        pendingGeoCallback = null
        if (origin != null && cb != null) {
            val granted = results[Manifest.permission.ACCESS_FINE_LOCATION] == true ||
                results[Manifest.permission.ACCESS_COARSE_LOCATION] == true
            cb.invoke(origin, granted, false)
        }
    }

    private val storagePermissionLauncher = registerForActivityResult(
        ActivityResultContracts.RequestPermission()
    ) { granted ->
        val pending = pendingLegacyDownload
        pendingLegacyDownload = null
        if (pending == null) return@registerForActivityResult
        if (granted) {
            runCatching {
                jsBridge.writeLegacyDownloadFile(pending.file, pending.filename, pending.mimeType)
            }.onFailure {
                pending.file.delete()
                Toast.makeText(this, "Could not save ${pending.filename}.", Toast.LENGTH_SHORT).show()
            }
        } else {
            pending.file.delete()
            Toast.makeText(this, "Storage permission is needed to save downloads.", Toast.LENGTH_SHORT).show()
        }
    }

    override fun onCreate(savedInstanceState: Bundle?) {
        val splashScreen = installSplashScreen()
        super.onCreate(savedInstanceState)
        enableEdgeToEdge()
        setContentView(R.layout.activity_main)

        val rootContainer = findViewById<FrameLayout>(R.id.rootContainer)
        webView = findViewById(R.id.webView)
        progressBar = findViewById(R.id.progressBar)
        errorOverlay = findViewById(R.id.errorOverlay)

        val insetsController = WindowInsetsControllerCompat(window, window.decorView)
        insetsController.isAppearanceLightStatusBars = true
        insetsController.isAppearanceLightNavigationBars = true

        ViewCompat.setOnApplyWindowInsetsListener(rootContainer) { view, insets ->
            val barsAndIme = insets.getInsets(
                WindowInsetsCompat.Type.systemBars() or
                    WindowInsetsCompat.Type.displayCutout() or
                    WindowInsetsCompat.Type.ime()
            )
            view.setPadding(barsAndIme.left, barsAndIme.top, barsAndIme.right, barsAndIme.bottom)
            insets
        }

        // Keep splash visible briefly for first paint, never hanging if slow/offline
        val splashStart = System.currentTimeMillis()
        splashScreen.setKeepOnScreenCondition {
            !initialPageSettled && (System.currentTimeMillis() - splashStart) < 1600L
        }

        jsBridge = FileLockJsBridge(
            activity = this,
            trustedHost = APP_HOST,
            currentUrlProvider = { currentPageUrl },
            openExternalHandler = { url -> openExternalUri(url) },
            legacyDownloadHandler = { file, safeName, mime ->
                runOnUiThread { handleLegacyDownload(file, safeName, mime) }
            },
            openBackupSettingsHandler = {
                startActivity(Intent(this, BackupSettingsActivity::class.java))
            },
            requestBackupPermissionsHandler = {
                backupPermissionsLauncher.launch(AndroidBackupRunner.requiredPermissions())
            },
            pickBackupFolderHandler = {
                runCatching { backupFolderPickerLauncher.launch(null) }
                    .onFailure {
                        Toast.makeText(this, "No folder picker found on this device.", Toast.LENGTH_SHORT).show()
                    }
            },
        )
        jsBridge.cleanupStaleFiles()

        configureWebView()

        findViewById<Button>(R.id.retryButton).setOnClickListener {
            hasMainFrameError = false
            errorOverlay.visibility = View.GONE
            webView.visibility = View.VISIBLE
            val target = webView.url?.takeIf { isAppHostUrl(it) } ?: resolveInitialUrl(intent)
            webView.loadUrl(target)
        }

        findViewById<Button>(R.id.openBrowserButton).setOnClickListener {
            openExternalUri(APP_URL)
        }

        onBackPressedDispatcher.addCallback(this, object : OnBackPressedCallback(true) {
            override fun handleOnBackPressed() {
                if (errorOverlay.visibility == View.VISIBLE) {
                    finish()
                    return
                }
                webView.evaluateJavascript(
                    "(function(){try{return !!(window.FileLockAndroidHooks&&window.FileLockAndroidHooks.handleBack&&window.FileLockAndroidHooks.handleBack());}catch(e){return false;}})()"
                ) { result ->
                    if (isFinishing || isDestroyed) return@evaluateJavascript
                    if (result == "true") return@evaluateJavascript
                    if (webView.canGoBack()) {
                        webView.goBack()
                    } else {
                        finish()
                    }
                }
            }
        })

        val startUrl = resolveInitialUrl(intent)
        currentPageUrl = startUrl
        webView.loadUrl(startUrl)
    }

    override fun onNewIntent(intent: Intent) {
        super.onNewIntent(intent)
        setIntent(intent)
        val deepLink = intent.dataString
        if (!deepLink.isNullOrBlank() && isAppHostUrl(deepLink)) {
            currentPageUrl = deepLink
            hasMainFrameError = false
            errorOverlay.visibility = View.GONE
            webView.visibility = View.VISIBLE
            webView.loadUrl(deepLink)
        }
    }

    @SuppressLint("SetJavaScriptEnabled")
    private fun configureWebView() {
        val settings = webView.settings
        settings.javaScriptEnabled = true
        settings.domStorageEnabled = true
        settings.databaseEnabled = true
        settings.allowFileAccess = false
        settings.allowContentAccess = true
        settings.loadWithOverviewMode = true
        settings.useWideViewPort = true
        settings.setSupportZoom(true)
        settings.builtInZoomControls = true
        settings.displayZoomControls = false
        settings.mediaPlaybackRequiresUserGesture = false
        settings.setSupportMultipleWindows(true)
        settings.javaScriptCanOpenWindowsAutomatically = false
        settings.mixedContentMode = WebSettings.MIXED_CONTENT_NEVER_ALLOW
        settings.cacheMode = WebSettings.LOAD_DEFAULT
        settings.textZoom = 100
        settings.userAgentString = "${settings.userAgentString} FileLockAndroid/${BuildConfig.VERSION_NAME}"

        val cookies = CookieManager.getInstance()
        cookies.setAcceptCookie(true)
        cookies.setAcceptThirdPartyCookies(webView, false)

        webView.addJavascriptInterface(jsBridge, "FileLockAndroid")

        webView.webViewClient = object : WebViewClient() {
            override fun onPageStarted(view: WebView?, url: String?, favicon: Bitmap?) {
                super.onPageStarted(view, url, favicon)
                if (!url.isNullOrBlank()) currentPageUrl = url
                hasMainFrameError = false
                progressBar.visibility = View.VISIBLE
            }

            override fun doUpdateVisitedHistory(view: WebView?, url: String?, isReload: Boolean) {
                super.doUpdateVisitedHistory(view, url, isReload)
                if (!url.isNullOrBlank()) currentPageUrl = url
            }

            override fun onPageFinished(view: WebView?, url: String?) {
                super.onPageFinished(view, url)
                if (!url.isNullOrBlank()) currentPageUrl = url
                initialPageSettled = true
                progressBar.visibility = View.GONE
                if (!hasMainFrameError) {
                    errorOverlay.visibility = View.GONE
                    webView.visibility = View.VISIBLE
                }
                CookieManager.getInstance().flush()
            }

            override fun shouldOverrideUrlLoading(view: WebView?, request: WebResourceRequest?): Boolean {
                val uri = request?.url ?: return false
                return handleNavigationUri(uri)
            }

            override fun onReceivedError(
                view: WebView?,
                request: WebResourceRequest?,
                error: WebResourceError?,
            ) {
                super.onReceivedError(view, request, error)
                if (request?.isForMainFrame == true) {
                    initialPageSettled = true
                    hasMainFrameError = true
                    progressBar.visibility = View.GONE
                    webView.visibility = View.GONE
                    errorOverlay.visibility = View.VISIBLE
                }
            }

            override fun onReceivedHttpError(
                view: WebView?,
                request: WebResourceRequest?,
                errorResponse: WebResourceResponse?,
            ) {
                super.onReceivedHttpError(view, request, errorResponse)
                val status = errorResponse?.statusCode ?: 0
                if (request?.isForMainFrame == true && status >= 500) {
                    initialPageSettled = true
                    hasMainFrameError = true
                    progressBar.visibility = View.GONE
                    webView.visibility = View.GONE
                    errorOverlay.visibility = View.VISIBLE
                }
            }
        }

        webView.webChromeClient = object : WebChromeClient() {
            override fun onProgressChanged(view: WebView?, newProgress: Int) {
                progressBar.progress = newProgress
                progressBar.visibility = if (newProgress in 1..99) View.VISIBLE else View.GONE
            }

            override fun onShowFileChooser(
                webView: WebView?,
                filePathCallback: ValueCallback<Array<Uri>>?,
                fileChooserParams: FileChooserParams?,
            ): Boolean {
                this@MainActivity.filePathCallback?.onReceiveValue(null)
                this@MainActivity.filePathCallback = filePathCallback
                return launchFileChooser(fileChooserParams)
            }

            override fun onPermissionRequest(request: PermissionRequest?) {
                if (request == null) return
                val isTrusted = isAppHostUrl(request.origin?.toString().orEmpty())
                val wantsVideo = request.resources.contains(PermissionRequest.RESOURCE_VIDEO_CAPTURE)
                if (!isTrusted || !wantsVideo) {
                    request.deny()
                    return
                }
                runOnUiThread {
                    if (ContextCompat.checkSelfPermission(this@MainActivity, Manifest.permission.CAMERA) ==
                        PackageManager.PERMISSION_GRANTED
                    ) {
                        request.grant(arrayOf(PermissionRequest.RESOURCE_VIDEO_CAPTURE))
                    } else {
                        pendingWebPermissionRequest?.deny()
                        pendingWebPermissionRequest = request
                        cameraPermissionLauncher.launch(Manifest.permission.CAMERA)
                    }
                }
            }

            override fun onGeolocationPermissionsShowPrompt(
                origin: String?,
                callback: GeolocationPermissions.Callback?,
            ) {
                if (origin.isNullOrBlank() || callback == null || !isAppHostUrl(origin)) {
                    callback?.invoke(origin, false, false)
                    return
                }
                val hasFine = ContextCompat.checkSelfPermission(
                    this@MainActivity,
                    Manifest.permission.ACCESS_FINE_LOCATION,
                ) == PackageManager.PERMISSION_GRANTED
                val hasCoarse = ContextCompat.checkSelfPermission(
                    this@MainActivity,
                    Manifest.permission.ACCESS_COARSE_LOCATION,
                ) == PackageManager.PERMISSION_GRANTED
                if (hasFine || hasCoarse) {
                    callback.invoke(origin, true, false)
                } else {
                    pendingGeoCallback?.invoke(pendingGeoOrigin, false, false)
                    pendingGeoOrigin = origin
                    pendingGeoCallback = callback
                    locationPermissionLauncher.launch(
                        arrayOf(
                            Manifest.permission.ACCESS_FINE_LOCATION,
                            Manifest.permission.ACCESS_COARSE_LOCATION,
                        )
                    )
                }
            }

            override fun onCreateWindow(
                view: WebView?,
                isDialog: Boolean,
                isUserGesture: Boolean,
                resultMsg: Message?,
            ): Boolean {
                if (!isUserGesture) return false
                val transport = resultMsg?.obj as? WebView.WebViewTransport ?: return false
                val tempWebView = WebView(this@MainActivity)
                pendingTempDestroyRunnable?.let { pendingTempWebView?.removeCallbacks(it) }
                pendingTempWebView?.destroy()
                pendingTempWebView = tempWebView
                var tempDestroyed = false
                fun destroyTemp() {
                    if (!tempDestroyed) {
                        tempDestroyed = true
                        pendingTempDestroyRunnable?.let { tempWebView.removeCallbacks(it) }
                        if (pendingTempWebView === tempWebView) {
                            pendingTempWebView = null
                            pendingTempDestroyRunnable = null
                        }
                        tempWebView.destroy()
                    }
                }
                tempWebView.webViewClient = object : WebViewClient() {
                    override fun shouldOverrideUrlLoading(v: WebView?, request: WebResourceRequest?): Boolean {
                        val uri = request?.url
                        if (uri != null) {
                            if (isAppHostUrl(uri.toString())) {
                                webView.loadUrl(uri.toString())
                            } else {
                                openExternalUri(uri.toString())
                            }
                        }
                        v?.post { destroyTemp() }
                        return true
                    }
                }
                val timeoutRunnable = Runnable { destroyTemp() }
                pendingTempDestroyRunnable = timeoutRunnable
                tempWebView.postDelayed(timeoutRunnable, 15_000L)
                transport.webView = tempWebView
                resultMsg.sendToTarget()
                return true
            }

            override fun onJsAlert(view: WebView?, url: String?, message: String?, result: JsResult?): Boolean {
                if (isFinishing || isDestroyed) {
                    result?.cancel()
                    return true
                }
                AlertDialog.Builder(this@MainActivity)
                    .setTitle(getString(R.string.app_name))
                    .setMessage(message ?: "")
                    .setPositiveButton("OK") { _, _ -> result?.confirm() }
                    .setOnCancelListener { result?.cancel() }
                    .show()
                return true
            }

            override fun onJsConfirm(view: WebView?, url: String?, message: String?, result: JsResult?): Boolean {
                if (isFinishing || isDestroyed) {
                    result?.cancel()
                    return true
                }
                AlertDialog.Builder(this@MainActivity)
                    .setTitle(getString(R.string.app_name))
                    .setMessage(message ?: "")
                    .setPositiveButton("OK") { _, _ -> result?.confirm() }
                    .setNegativeButton("Cancel") { _, _ -> result?.cancel() }
                    .setOnCancelListener { result?.cancel() }
                    .show()
                return true
            }

            override fun onJsPrompt(
                view: WebView?,
                url: String?,
                message: String?,
                defaultValue: String?,
                result: JsPromptResult?,
            ): Boolean {
                if (isFinishing || isDestroyed) {
                    result?.cancel()
                    return true
                }
                val input = EditText(this@MainActivity).apply {
                    setText(defaultValue ?: "")
                }
                AlertDialog.Builder(this@MainActivity)
                    .setTitle(message ?: getString(R.string.app_name))
                    .setView(input)
                    .setPositiveButton("OK") { _, _ -> result?.confirm(input.text.toString()) }
                    .setNegativeButton("Cancel") { _, _ -> result?.cancel() }
                    .setOnCancelListener { result?.cancel() }
                    .show()
                return true
            }
        }

        webView.setDownloadListener { url, userAgent, contentDisposition, mimetype, _ ->
            if (url.isNullOrBlank()) return@setDownloadListener
            val guessedName = FileLockJsBridge.sanitizeFilename(
                URLUtil.guessFileName(url, contentDisposition, mimetype)
            )
            if (url.startsWith("data:", ignoreCase = true)) {
                handleDataUrlDownload(url, guessedName, mimetype)
                return@setDownloadListener
            }
            if (url.startsWith("blob:", ignoreCase = true)) {
                Toast.makeText(this, "Use the app download button to save this file.", Toast.LENGTH_SHORT).show()
                return@setDownloadListener
            }
            if (!url.startsWith("https://", ignoreCase = true)) return@setDownloadListener
            try {
                if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU && !notificationPermissionRequested &&
                    ContextCompat.checkSelfPermission(this, Manifest.permission.POST_NOTIFICATIONS) !=
                    PackageManager.PERMISSION_GRANTED
                ) {
                    notificationPermissionRequested = true
                    notificationPermissionLauncher.launch(Manifest.permission.POST_NOTIFICATIONS)
                }
                val request = DownloadManager.Request(Uri.parse(url)).apply {
                    setTitle(guessedName)
                    setDescription("Downloading via File Studio")
                    if (!mimetype.isNullOrBlank()) setMimeType(mimetype)
                    val cookie = CookieManager.getInstance().getCookie(url)
                    if (!cookie.isNullOrBlank()) addRequestHeader("Cookie", cookie)
                    if (!userAgent.isNullOrBlank()) addRequestHeader("User-Agent", userAgent)
                    setNotificationVisibility(DownloadManager.Request.VISIBILITY_VISIBLE_NOTIFY_COMPLETED)
                    setDestinationInExternalPublicDir(Environment.DIRECTORY_DOWNLOADS, guessedName)
                }
                val dm = getSystemService(Context.DOWNLOAD_SERVICE) as DownloadManager
                dm.enqueue(request)
                Toast.makeText(this, "Downloading $guessedName...", Toast.LENGTH_SHORT).show()
            } catch (_: Exception) {
                openExternalUri(url)
            }
        }
    }

    private fun launchFileChooser(params: WebChromeClient.FileChooserParams?): Boolean {
        val allowMultiple = params?.mode == WebChromeClient.FileChooserParams.MODE_OPEN_MULTIPLE
        val rawAccept = params?.acceptTypes?.filter { it.isNotBlank() }.orEmpty()
        val mappedMimes = mapAcceptTypesToMimeTypes(rawAccept)
        val imageOnly = mappedMimes.isNotEmpty() && mappedMimes.all { it.startsWith("image/") }
        val acceptsImages = mappedMimes.isEmpty() || mappedMimes.any { it.startsWith("image/") || it == "*/*" }

        // Keep picker permissive for documents so .doc/.docx are never greyed out by OEM file managers
        val contentIntent = Intent(Intent.ACTION_GET_CONTENT).apply {
            addCategory(Intent.CATEGORY_OPENABLE)
            type = if (imageOnly) "image/*" else "*/*"
            if (allowMultiple) putExtra(Intent.EXTRA_ALLOW_MULTIPLE, true)
        }

        val extraIntents = mutableListOf<Intent>()
        if (acceptsImages && ContextCompat.checkSelfPermission(this, Manifest.permission.CAMERA) ==
            PackageManager.PERMISSION_GRANTED
        ) {
            createCameraCaptureIntent()?.let { extraIntents.add(it) }
        }

        val finalIntent = if (extraIntents.isNotEmpty()) {
            Intent.createChooser(contentIntent, "Select file").apply {
                putExtra(Intent.EXTRA_INITIAL_INTENTS, extraIntents.toTypedArray())
            }
        } else {
            Intent.createChooser(contentIntent, "Select file")
        }

        return try {
            fileChooserLauncher.launch(finalIntent)
            true
        } catch (_: ActivityNotFoundException) {
            pendingCameraFile?.delete()
            pendingCameraFile = null
            pendingCameraUri = null
            filePathCallback?.onReceiveValue(null)
            filePathCallback = null
            Toast.makeText(this, "No file manager found on this device.", Toast.LENGTH_SHORT).show()
            false
        }
    }

    private fun createCameraCaptureIntent(): Intent? {
        return try {
            pendingCameraFile?.delete()
            pendingCameraFile = null
            pendingCameraUri = null
            val camDir = File(cacheDir, "camera").apply { mkdirs() }
            val photoFile = File(camDir, "capture_${System.currentTimeMillis()}.jpg")
            val photoUri = FileProvider.getUriForFile(this, "${packageName}.fileprovider", photoFile)
            pendingCameraFile = photoFile
            pendingCameraUri = photoUri
            Intent(MediaStore.ACTION_IMAGE_CAPTURE).apply {
                putExtra(MediaStore.EXTRA_OUTPUT, photoUri)
                addFlags(Intent.FLAG_GRANT_WRITE_URI_PERMISSION or Intent.FLAG_GRANT_READ_URI_PERMISSION)
            }
        } catch (_: Exception) {
            pendingCameraFile = null
            pendingCameraUri = null
            null
        }
    }

    private fun handleDataUrlDownload(dataUrl: String, filename: String, fallbackMime: String?) {
        val commaIdx = dataUrl.indexOf(',')
        if (commaIdx <= 5) return
        val header = dataUrl.substring(5, commaIdx)
        val payload = dataUrl.substring(commaIdx + 1)
        val mime = header.substringBefore(';').ifBlank { fallbackMime ?: "application/octet-stream" }
        val isBase64 = header.contains(";base64", ignoreCase = true)
        val bytes = try {
            if (isBase64) Base64.decode(payload, Base64.DEFAULT) else Uri.decode(payload).toByteArray(Charsets.UTF_8)
        } catch (_: Exception) {
            Toast.makeText(this, "Could not decode download data.", Toast.LENGTH_SHORT).show()
            return
        }
        val transfersDir = File(cacheDir, "transfers").apply { mkdirs() }
        Thread {
            val tmp = File.createTempFile("data_", ".bin", transfersDir)
            try {
                tmp.writeBytes(bytes)
                if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.Q) {
                    jsBridge.saveViaMediaStore(tmp, filename, FileLockJsBridge.resolveMimeType(filename, mime))
                    tmp.delete()
                } else {
                    runOnUiThread {
                        if (!isFinishing && !isDestroyed) {
                            handleLegacyDownload(tmp, filename, FileLockJsBridge.resolveMimeType(filename, mime))
                        } else {
                            tmp.delete()
                        }
                    }
                }
            } catch (_: Exception) {
                tmp.delete()
                runOnUiThread {
                    if (!isFinishing && !isDestroyed) {
                        Toast.makeText(this, "Could not save $filename.", Toast.LENGTH_SHORT).show()
                    }
                }
            }
        }.start()
    }

    private fun handleLegacyDownload(sourceFile: File, safeName: String, mimeType: String) {
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.Q) {
            Thread {
                runCatching {
                    jsBridge.saveViaMediaStore(sourceFile, safeName, mimeType)
                }.onFailure {
                    runOnUiThread {
                        if (!isFinishing && !isDestroyed) {
                            Toast.makeText(this, "Could not save $safeName.", Toast.LENGTH_SHORT).show()
                        }
                    }
                }
                sourceFile.delete()
            }.start()
            return
        }
        val hasPerm = ContextCompat.checkSelfPermission(
            this,
            Manifest.permission.WRITE_EXTERNAL_STORAGE,
        ) == PackageManager.PERMISSION_GRANTED
        if (hasPerm) {
            Thread {
                runCatching {
                    jsBridge.writeLegacyDownloadFile(sourceFile, safeName, mimeType)
                }.onFailure {
                    sourceFile.delete()
                    runOnUiThread {
                        if (!isFinishing && !isDestroyed) {
                            Toast.makeText(this, "Could not save $safeName.", Toast.LENGTH_SHORT).show()
                        }
                    }
                }
            }.start()
        } else {
            pendingLegacyDownload?.file?.delete()
            pendingLegacyDownload = LegacyPendingDownload(sourceFile, safeName, mimeType)
            storagePermissionLauncher.launch(Manifest.permission.WRITE_EXTERNAL_STORAGE)
        }
    }

    private fun handleNavigationUri(uri: Uri): Boolean {
        val raw = uri.toString()
        val scheme = uri.scheme?.lowercase(Locale.ROOT).orEmpty()
        if (isAppHostUrl(raw)) {
            return false
        }
        if (scheme == "blob" || scheme == "about") {
            return false
        }
        if (scheme in ALLOWED_EXTERNAL_SCHEMES) {
            openExternalUri(raw)
            return true
        }
        return true
    }

    private fun openExternalUri(rawUrl: String): Boolean {
        val uri = runCatching { Uri.parse(rawUrl) }.getOrNull() ?: return false
        val scheme = uri.scheme?.lowercase(Locale.ROOT).orEmpty()
        if (scheme !in ALLOWED_EXTERNAL_SCHEMES) return false
        val intent = Intent(Intent.ACTION_VIEW, uri).apply {
            addFlags(Intent.FLAG_ACTIVITY_NEW_TASK)
        }
        return try {
            startActivity(intent)
            true
        } catch (_: ActivityNotFoundException) {
            Toast.makeText(this, "No app installed to open this link.", Toast.LENGTH_SHORT).show()
            false
        }
    }

    private fun resolveInitialUrl(intent: Intent?): String {
        val deepLink = intent?.dataString
        return if (!deepLink.isNullOrBlank() && isAppHostUrl(deepLink)) deepLink else APP_URL
    }

    private fun isAppHostUrl(raw: String): Boolean {
        val uri = runCatching { Uri.parse(raw) }.getOrNull() ?: return false
        return uri.scheme.equals("https", ignoreCase = true) &&
            uri.host.equals(APP_HOST, ignoreCase = true) &&
            uri.port == -1 &&
            uri.userInfo.isNullOrEmpty()
    }

    private fun mapAcceptTypesToMimeTypes(acceptTypes: List<String>): List<String> {
        val result = mutableSetOf<String>()
        for (entry in acceptTypes) {
            for (token in entry.split(',')) {
                val t = token.trim().lowercase(Locale.ROOT)
                if (t.isEmpty()) continue
                if (t.contains('/')) {
                    result.add(t)
                } else if (t.startsWith('.')) {
                    val ext = t.removePrefix(".")
                    val mapped = FileLockJsBridge.resolveMimeType("f.$ext", null)
                    result.add(mapped)
                } else {
                    MimeTypeMap.getSingleton().getMimeTypeFromExtension(t)?.let { result.add(it) }
                }
            }
        }
        return result.toList()
    }

    override fun onPause() {
        CookieManager.getInstance().flush()
        webView.onPause()
        super.onPause()
    }

    override fun onResume() {
        super.onResume()
        webView.onResume()
    }

    override fun onDestroy() {
        pendingWebPermissionRequest?.deny()
        pendingWebPermissionRequest = null
        pendingGeoCallback?.invoke(pendingGeoOrigin, false, false)
        pendingGeoCallback = null
        filePathCallback?.onReceiveValue(null)
        filePathCallback = null
        pendingLegacyDownload?.file?.delete()
        pendingLegacyDownload = null
        pendingTempDestroyRunnable?.let { pendingTempWebView?.removeCallbacks(it) }
        pendingTempWebView?.destroy()
        pendingTempWebView = null
        pendingTempDestroyRunnable = null
        jsBridge.cleanupOnDestroy()
        webView.stopLoading()
        webView.destroy()
        super.onDestroy()
    }

    companion object {
        val APP_HOST: String = BuildConfig.APP_HOST
        val APP_URL: String = BuildConfig.APP_URL
        private val ALLOWED_EXTERNAL_SCHEMES = setOf("https", "http", "mailto", "tel", "sms", "whatsapp")
    }
}
