# Keep JavascriptInterface bridge and annotations intact under R8
-keepattributes JavascriptInterface,*Annotation*,Signature
-keep class com.ssdeb.filelock.FileLockJsBridge {
    @android.webkit.JavascriptInterface <methods>;
}
-keepclassmembers class * {
    @android.webkit.JavascriptInterface <methods>;
}
