pluginManagement {
    repositories {
        google()
        mavenCentral()
        gradlePluginPortal()
    }
}

dependencyResolutionManagement {
    repositoriesMode.set(RepositoriesMode.FAIL_ON_PROJECT_REPOS)
    repositories {
        google()
        mavenCentral()
    }
}

rootProject.name = "zapret-vpn-auto"

include(":app")   // UI: Compose + Material 3 Expressive
include(":vpn")   // VpnService, сети, связь UI с ядром
include(":core")  // нативное ядро: стек, роутер, обход, WireGuard (JNI)
include(":uitest") // замеры YouTube через UI Automator (самоинструментирующийся тестовый APK)
