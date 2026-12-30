package com.ssdeb.filelock.backup

import android.content.Context
import androidx.work.Constraints
import androidx.work.Data
import androidx.work.ExistingPeriodicWorkPolicy
import androidx.work.ExistingWorkPolicy
import androidx.work.NetworkType
import androidx.work.OneTimeWorkRequestBuilder
import androidx.work.PeriodicWorkRequestBuilder
import androidx.work.WorkManager
import java.util.Calendar
import java.util.concurrent.TimeUnit

/**
 * Schedules and cancels File Lock Android Auto Backup via WorkManager.
 * Honors signed-in state, enabled flag, scheduleMode (daily/interval/manual),
 * scheduleTime, intervalHours, daysOfWeek, wifiOnly, and chargingOnly.
 */
object BackupScheduler {
    const val PERIODIC_WORK_NAME = "filelock_auto_backup_periodic"
    const val MANUAL_WORK_NAME = "filelock_auto_backup_manual"
    const val KEY_FORCE_MANUAL = "force_manual"

    fun applySchedule(context: Context, configStore: BackupConfigStore = BackupConfigStore(context)) {
        val wm = WorkManager.getInstance(context.applicationContext)
        val settings = configStore.loadSettings()

        if (!configStore.isSignedIn() || !settings.enabled || settings.scheduleMode == "manual") {
            wm.cancelUniqueWork(PERIODIC_WORK_NAME)
            return
        }

        val constraints = Constraints.Builder()
            .setRequiredNetworkType(if (settings.wifiOnly) NetworkType.UNMETERED else NetworkType.CONNECTED)
            .setRequiresCharging(settings.chargingOnly)
            .build()

        val request = if (settings.scheduleMode == "daily") {
            val initialDelayMs = computeNextDailyDelayMs(
                nowMillis = System.currentTimeMillis(),
                scheduleTime = settings.scheduleTime,
                daysOfWeek = settings.daysOfWeek,
            )
            PeriodicWorkRequestBuilder<BackupWorker>(24L, TimeUnit.HOURS)
                .setInitialDelay(initialDelayMs, TimeUnit.MILLISECONDS)
                .setConstraints(constraints)
                .setInputData(Data.Builder().putBoolean(KEY_FORCE_MANUAL, false).build())
                .addTag(PERIODIC_WORK_NAME)
                .build()
        } else {
            val interval = settings.intervalHours.coerceIn(1, 168).toLong()
            PeriodicWorkRequestBuilder<BackupWorker>(interval, TimeUnit.HOURS)
                .setConstraints(constraints)
                .setInputData(Data.Builder().putBoolean(KEY_FORCE_MANUAL, false).build())
                .addTag(PERIODIC_WORK_NAME)
                .build()
        }

        // Cancel & re-enqueue so changes to interval, initial delay, or constraints apply immediately.
        wm.enqueueUniquePeriodicWork(
            PERIODIC_WORK_NAME,
            ExistingPeriodicWorkPolicy.CANCEL_AND_REENQUEUE,
            request,
        )
    }

    fun cancelAll(context: Context) {
        val wm = WorkManager.getInstance(context.applicationContext)
        wm.cancelUniqueWork(PERIODIC_WORK_NAME)
        wm.cancelUniqueWork(MANUAL_WORK_NAME)
    }

    fun enqueueManualBackup(context: Context): Boolean {
        val configStore = BackupConfigStore(context)
        if (!configStore.isSignedIn()) return false
        val constraints = Constraints.Builder()
            .setRequiredNetworkType(NetworkType.CONNECTED)
            .build()
        val request = OneTimeWorkRequestBuilder<BackupWorker>()
            .setConstraints(constraints)
            .setInputData(Data.Builder().putBoolean(KEY_FORCE_MANUAL, true).build())
            .addTag(MANUAL_WORK_NAME)
            .build()
        WorkManager.getInstance(context.applicationContext)
            .enqueueUniqueWork(MANUAL_WORK_NAME, ExistingWorkPolicy.KEEP, request)
        return true
    }

    /**
     * Computes milliseconds until the next valid HH:MM occurrence matching daysOfWeek
     * (0 = Sun, 1 = Mon, ..., 6 = Sat). Pure JVM helper for easy unit testing.
     */
    fun computeNextDailyDelayMs(
        nowMillis: Long,
        scheduleTime: String,
        daysOfWeek: List<Int>,
    ): Long {
        val cleanTime = BackupSettings.sanitizeScheduleTime(scheduleTime)
        val parts = cleanTime.split(":")
        val targetHour = parts[0].toInt()
        val targetMinute = parts[1].toInt()
        val allowedDays = daysOfWeek.filter { it in 0..6 }.toSet().ifEmpty { (0..6).toSet() }

        val cal = Calendar.getInstance().apply {
            timeInMillis = nowMillis
            set(Calendar.HOUR_OF_DAY, targetHour)
            set(Calendar.MINUTE, targetMinute)
            set(Calendar.SECOND, 0)
            set(Calendar.MILLISECOND, 0)
        }
        // Check today through the next 7 days (up to 8 checks covers wrap-around).
        for (offset in 0..7) {
            if (offset > 0) cal.add(Calendar.DAY_OF_YEAR, 1)
            val apiDay = calendarDayToApiDay(cal.get(Calendar.DAY_OF_WEEK))
            if (apiDay in allowedDays && cal.timeInMillis > nowMillis + 1_000L) {
                return cal.timeInMillis - nowMillis
            }
        }
        return TimeUnit.HOURS.toMillis(24L)
    }

    fun calendarDayToApiDay(calendarDayOfWeek: Int): Int = when (calendarDayOfWeek) {
        Calendar.SUNDAY -> 0
        Calendar.MONDAY -> 1
        Calendar.TUESDAY -> 2
        Calendar.WEDNESDAY -> 3
        Calendar.THURSDAY -> 4
        Calendar.FRIDAY -> 5
        Calendar.SATURDAY -> 6
        else -> 0
    }
}
