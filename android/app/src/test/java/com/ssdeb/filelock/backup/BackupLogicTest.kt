package com.ssdeb.filelock.backup

import org.json.JSONArray
import org.json.JSONObject
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test
import java.util.Calendar
import java.util.TimeZone

class BackupLogicTest {

    @Test
    fun settingsNormalizationDerivesLayoutFromMcpToggle() {
        val mcpOn = BackupSettings(useMcp = true, remoteRootFolder = "My/Root..Dir").normalized()
        assertEquals("domain/date", mcpOn.folderLayout)
        assertEquals("My_Root_Dir", mcpOn.remoteRootFolder)
        assertEquals("My_Root_Dir/<Domain>/2026-12-30/", mcpOn.layoutPreview("2026-12-30"))

        val mcpOff = mcpOn.copy(useMcp = false).normalized()
        assertEquals("date", mcpOff.folderLayout)
        assertEquals("My_Root_Dir/2026-12-30/", mcpOff.layoutPreview("2026-12-30"))
    }

    @Test
    fun settingsFromJsonAndAndroidPatchPreserveContract() {
        val raw = JSONObject(
            """
            {
              "expectedEmail": "user@example.com",
              "settings": {
                "enabled": true,
                "scheduleMode": "interval",
                "scheduleTime": "09:30",
                "intervalHours": 6,
                "daysOfWeek": ["mon", "wed", "fri"],
                "useMcp": false,
                "mcpSortUseOcr": false,
                "mcpSortUseAi": true,
                "remoteRootFolder": "DailyBackup",
                "folderLayout": "domain/date",
                "dateMatchMode": "Modified",
                "maxFileSizeMB": 250,
                "sourceFolders": ["C:/Users/Test/Documents"],
                "mobileCategories": ["photos", "documents", "invalid_cat"],
                "platformOverrides": {
                  "pc": { "excludeDirs": ["node_modules"], "excludeFilePatterns": ["*.tmp"] },
                  "android": { "wifiOnly": false, "chargingOnly": true }
                }
              }
            }
            """.trimIndent(),
        )
        val parsed = BackupSettings.fromJson(raw)
        assertTrue(parsed.enabled)
        assertEquals("interval", parsed.scheduleMode)
        assertEquals("09:30", parsed.scheduleTime)
        assertEquals(6, parsed.intervalHours)
        assertEquals(listOf(1, 3, 5), parsed.daysOfWeek)
        assertFalse(parsed.useMcp)
        assertEquals("date", parsed.folderLayout)
        assertEquals("Modified", parsed.dateMatchMode)
        assertEquals(250, parsed.maxFileSizeMB)
        assertEquals(listOf("photos", "documents"), parsed.mobileCategories)
        assertFalse(parsed.wifiOnly)
        assertTrue(parsed.chargingOnly)

        val patch = parsed.toAndroidPatchJson()
        assertFalse("Android patch must not overwrite PC sourceFolders", patch.has("sourceFolders"))
        assertFalse("Android patch must not overwrite PC overrides", patch.getJSONObject("platformOverrides").has("pc"))
        assertTrue(patch.getJSONObject("platformOverrides").getJSONObject("android").getBoolean("chargingOnly"))
    }

    @Test
    fun driveTokenEnforcesSameEmailCaseInsensitive() {
        val matching = DriveAccessToken(
            accessToken = "ya29.test",
            tokenType = "Bearer",
            expiresAtEpochSec = 1900000000.0,
            driveEmail = "Alice@Example.com",
            expectedEmail = "alice@example.com",
            emailMatches = true,
            scope = "https://www.googleapis.com/auth/drive.file",
        )
        assertTrue(matching.matchesExpected("alice@example.com"))
        assertFalse(matching.matchesExpected("bob@example.com"))

        val mismatched = matching.copy(driveEmail = "other@example.com")
        assertFalse(mismatched.matchesExpected("alice@example.com"))
    }

    @Test
    fun driveStatusReadinessChecksAllFlags() {
        val ready = DriveStatus.fromJson(
            JSONObject(
                """
                {
                  "connected": true,
                  "driveEmail": "user@example.com",
                  "expectedEmail": "USER@example.com",
                  "emailMatches": true,
                  "scope": "https://www.googleapis.com/auth/drive.file",
                  "oauthConfigured": true
                }
                """.trimIndent(),
            ),
        )
        assertTrue(ready.isReadyForBackup)

        val mismatch = ready.copy(emailMatches = false)
        assertFalse(mismatch.isReadyForBackup)
    }

    @Test
    fun classifyResultHandlesDisabledAndEnabledResponses() {
        val disabled = ClassifyResult.fromJson(
            JSONObject("""{"folder": null, "useMcp": false, "folderLayout": "date", "engine": "disabled"}"""),
        )
        assertNull(disabled.folder)
        assertFalse(disabled.useMcp)
        assertEquals("date", disabled.folderLayout)

        val enabled = ClassifyResult.fromJson(
            JSONObject("""{"folder": "Finance", "useMcp": true, "folderLayout": "domain/date", "tags": ["invoice"]}"""),
        )
        assertEquals("Finance", enabled.folder)
        assertTrue(enabled.useMcp)
        assertEquals(listOf("invoice"), enabled.tags)
    }

    @Test
    fun sanitizersBlockTraversalAndInvalidChars() {
        assertEquals("Uncategorized", BackupSettings.sanitizeFolderSegment("_manifests"))
        assertEquals("Uncategorized", BackupSettings.sanitizeFolderSegment("..."))
        assertEquals("a_b_c", BackupSettings.sanitizeFolderSegment("a/b\\c"))
        assertEquals("report.pdf", BackupSettings.sanitizeFilename("../../secret/report.pdf"))
        assertEquals("23:45", BackupSettings.sanitizeScheduleTime("25:99"))
        assertEquals("08:05", BackupSettings.sanitizeScheduleTime("8:5"))
    }

    @Test
    fun urlAllowlistsRejectHttpAndUntrustedHosts() {
        val hosts = setOf("file-lock-json.vercel.app", "file-lock-json-sg.onrender.com")
        assertTrue(BackupApiClient.isAllowedBaseUrl("https://file-lock-json-sg.onrender.com", hosts))
        assertTrue(BackupApiClient.isAllowedBaseUrl("https://file-lock-json.vercel.app/", hosts))
        assertFalse(BackupApiClient.isAllowedBaseUrl("http://file-lock-json-sg.onrender.com", hosts))
        assertFalse(BackupApiClient.isAllowedBaseUrl("https://evil.example.com", hosts))
        assertFalse(BackupApiClient.isAllowedBaseUrl("https://user@file-lock-json.vercel.app", hosts))
        assertFalse(BackupApiClient.isAllowedBaseUrl("https://file-lock-json.vercel.app:8443", hosts))

        assertTrue(GoogleDriveClient.isValidGoogleUploadUrl("https://www.googleapis.com/upload/drive/v3/files?uploadType=resumable"))
        assertFalse(GoogleDriveClient.isValidGoogleUploadUrl("http://www.googleapis.com/upload/drive/v3/files"))
        assertFalse(GoogleDriveClient.isValidGoogleUploadUrl("https://googleapis.com.evil.com/upload"))
    }

    @Test
    fun driveQueryLiteralEscapesBackslashesAndQuotes() {
        assertEquals("Bob\\'s \\\\ Folder", GoogleDriveClient.escapeQueryLiteral("Bob's \\ Folder"))
    }

    @Test
    fun dailyDelayComputesNextMatchingDay() {
        val cal = Calendar.getInstance(TimeZone.getDefault()).apply {
            set(2026, Calendar.DECEMBER, 28, 10, 0, 0)
            set(Calendar.MILLISECOND, 0)
        }
        val expectedDay = BackupScheduler.calendarDayToApiDay(cal.get(Calendar.DAY_OF_WEEK))
        val delaySameDay = BackupScheduler.computeNextDailyDelayMs(
            nowMillis = cal.timeInMillis,
            scheduleTime = "12:00",
            daysOfWeek = listOf(expectedDay),
        )
        assertEquals(2L * 60L * 60L * 1000L, delaySameDay)

        val delayNextWeek = BackupScheduler.computeNextDailyDelayMs(
            nowMillis = cal.timeInMillis,
            scheduleTime = "09:00",
            daysOfWeek = listOf(expectedDay),
        )
        assertEquals(((7L * 24L) - 1L) * 60L * 60L * 1000L, delayNextWeek)
    }

    @Test
    fun mergeManifestAppendsEntriesWithoutDeletingPrevious() {
        val existing = """{"date":"2026-12-30","files":[{"name":"old.jpg"}]}"""
        val newEntries = JSONArray().put(JSONObject().put("name", "new.pdf"))
        val merged = AndroidBackupRunner.mergeManifestJson(
            existingText = existing,
            dateStr = "2026-12-30",
            rootFolder = "DailyBackup",
            useMcp = true,
            folderLayout = "domain/date",
            newEntries = newEntries,
        )
        assertEquals("android", merged.getString("deviceType"))
        assertEquals(2, merged.getInt("totalRecordedFiles"))
        assertEquals("old.jpg", merged.getJSONArray("files").getJSONObject(0).getString("name"))
        assertEquals("new.pdf", merged.getJSONArray("files").getJSONObject(1).getString("name"))
    }
}
