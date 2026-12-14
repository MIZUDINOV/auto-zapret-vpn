// Замеры YouTube «как пользователь» через UI Automator 2.
//
// Модуль-библиотека без своего кода: весь смысл — в androidTest. Тестовый APK
// библиотеки самоинструментирующийся (targetPackage = собственный пакет
// dev.zvpn.uitest.test), поэтому запуск замеров не ставит, не убивает и не
// перезапускает dev.zvpn — VPN живёт в его процессе.
//
// Сборка:  .\gradlew.bat :uitest:assembleDebugAndroidTest
// Запуск:  python uitest/scripts/run_ui.py --mode video --n 10 --query "..."
plugins {
    alias(libs.plugins.android.library)
}

android {
    namespace = "dev.zvpn.uitest"
    compileSdk {
        version = release(37) { minorApiLevel = 2 }
    }

    defaultConfig {
        // 31: UiAutomation.executeShellCommandRw — команды оболочки с кавычками
        // (JSON правок, метки с пробелами) подаём в sh через stdin.
        minSdk = 31
        testInstrumentationRunner = "androidx.test.runner.AndroidJUnitRunner"
    }

    compileOptions {
        sourceCompatibility = JavaVersion.VERSION_17
        targetCompatibility = JavaVersion.VERSION_17
    }
}

dependencies {
    androidTestImplementation(libs.androidx.test.uiautomator)
    androidTestImplementation(libs.androidx.test.runner)
    androidTestImplementation(libs.androidx.test.rules)
    androidTestImplementation(libs.androidx.test.ext.junit)
    androidTestImplementation(libs.junit)
}
