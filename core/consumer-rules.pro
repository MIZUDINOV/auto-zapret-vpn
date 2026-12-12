# JNI: имена native-методов должны сохраняться
-keepclasseswithmembernames class dev.zvpn.core.** {
    native <methods>;
}

# JNI вызывает protect(int) у объекта SocketProtector по имени
-keep interface dev.zvpn.core.SocketProtector { *; }
-keepclassmembers class * implements dev.zvpn.core.SocketProtector {
    boolean protect(int);
}
