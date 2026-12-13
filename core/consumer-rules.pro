# JNI: имена native-методов должны сохраняться
-keepclasseswithmembernames class dev.zvpn.core.** {
    native <methods>;
}

# JNI вызывает protect(int) и ownerApp(...) у объекта CoreCallbacks по имени
-keep interface dev.zvpn.core.CoreCallbacks { *; }
-keepclassmembers class * implements dev.zvpn.core.CoreCallbacks {
    boolean protect(int);
    java.lang.String ownerApp(int, java.lang.String, int, java.lang.String, int);
}
