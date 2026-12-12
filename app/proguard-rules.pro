# ProGuard / R8 optimization and obfuscation rules

# Keep WebView JavaScript interfaces
-keepclassmembers class * {
    @android.webkit.JavascriptInterface <methods>;
}

# Keep annotated members
-keepattributes *Annotation*
-keep @androidx.annotation.Keep class * {*;}
-keepclassmembers class * {
    @androidx.annotation.Keep <fields>;
    @androidx.annotation.Keep <methods>;
}

# Retain signature attributes for generic types
-keepattributes Signature
-keepattributes InnerClasses
-keepattributes EnclosingMethod

# Allow aggressive obfuscation of internal security and data classes
-allowaccessmodification
-repackageclasses 'com.example.o'

# Keep Application class name for manifest and integrity check
-keep class com.example.App { *; }

# Keep AndroidViewModel reflection constructor used by by viewModels()
-keepclassmembers class * extends androidx.lifecycle.AndroidViewModel {
    public <init>(android.app.Application);
}

# Suppress harmless warnings for optional third-party references
-dontwarn okhttp3.**
-dontwarn retrofit2.**
