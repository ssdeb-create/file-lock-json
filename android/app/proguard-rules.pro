# Keep JavascriptInterface bridge and annotations intact under R8
-keepattributes JavascriptInterface,*Annotation*,Signature
-keep class com.ssdeb.filelock.FileLockJsBridge {
    @android.webkit.JavascriptInterface <methods>;
}
-keepclassmembers class * {
    @android.webkit.JavascriptInterface <methods>;
}

# Keep WorkManager worker constructor for reflective instantiation under R8
-keep class com.ssdeb.filelock.backup.BackupWorker {
    public <init>(android.content.Context, androidx.work.WorkerParameters);
}

# Keep BackupSettingsActivity invoked via explicit Intent
-keep class com.ssdeb.filelock.backup.BackupSettingsActivity { *; }
