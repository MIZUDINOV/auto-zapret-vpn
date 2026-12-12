# JNI: имена native-методов должны сохраняться
-keepclasseswithmembernames class dev.zvpn.core.** {
    native <methods>;
}
