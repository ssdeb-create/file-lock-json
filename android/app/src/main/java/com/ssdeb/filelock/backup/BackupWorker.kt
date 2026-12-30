package com.ssdeb.filelock.backup

import android.content.Context
import androidx.work.Worker
import androidx.work.WorkerParameters

/**
 * WorkManager background worker that executes periodic or manual File Lock Auto Backup runs.
 */
class BackupWorker(
    context: Context,
    workerParams: WorkerParameters,
) : Worker(context, workerParams) {

    override fun doWork(): Result {
        val forceManual = inputData.getBoolean(BackupScheduler.KEY_FORCE_MANUAL, false)
        val runner = AndroidBackupRunner(applicationContext)
        val outcome = runner.run(forceManual = forceManual)
        return when {
            outcome.status == "error" && outcome.retryable && runAttemptCount < MAX_RETRIES -> {
                Result.retry()
            }
            outcome.status == "error" -> Result.failure()
            else -> Result.success()
        }
    }

    companion object {
        private const val MAX_RETRIES = 3
    }
}
