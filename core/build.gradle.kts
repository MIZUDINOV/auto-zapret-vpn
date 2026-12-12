plugins {
    alias(libs.plugins.android.library)
}

android {
    namespace = "dev.zvpn.core"
    compileSdk {
        version = release(37) { minorApiLevel = 2 }
    }
    ndkVersion = "28.2.13676358"

    defaultConfig {
        minSdk = 29
        ndk {
            // Основное устройство — arm64. Остальные ABI добавим при необходимости.
            abiFilters += listOf("arm64-v8a")
        }
        externalNativeBuild {
            cmake {
                arguments += listOf("-DANDROID_STL=none")
                cFlags += listOf("-std=c11", "-Wall", "-Wextra")
            }
        }
        consumerProguardFiles("consumer-rules.pro")
    }

    externalNativeBuild {
        cmake {
            path = file("src/main/cpp/CMakeLists.txt")
            version = "3.22.1"
        }
    }

    compileOptions {
        sourceCompatibility = JavaVersion.VERSION_17
        targetCompatibility = JavaVersion.VERSION_17
    }
}

// Go-ядро (core/go) собирается в libzvgo.so; CMake подключает её как IMPORTED-библиотеку
// (src/main/cpp/CMakeLists.txt), и AGP сам кладёт её в APK рядом с libzvpncore.so.
// Нужен Go 1.21+ в PATH (или путь к нему в свойстве zvpn.go, например в
// ~/.gradle/gradle.properties: zvpn.go=C:/Go/bin/go.exe). Нужная версия тулчейна
// (см. go.mod) скачается сама при первой сборке.
val goBinary = providers.gradleProperty("zvpn.go").orElse("go")
val goSrcDir = layout.projectDirectory.dir("go")
val goOutDir = layout.buildDirectory.dir("go/arm64-v8a")

val buildGoCore = tasks.register<Exec>("buildGoCore") {
    description = "Builds the Go core (core/go) into libzvgo.so for arm64-v8a"
    group = "build"
    inputs.files(fileTree(goSrcDir) { include("**/*.go", "go.mod", "go.sum") })
    outputs.dir(goOutDir)

    val os = System.getProperty("os.name").lowercase()
    val windows = "win" in os
    val host = when {
        windows -> "windows-x86_64"
        "mac" in os -> "darwin-x86_64"
        else -> "linux-x86_64"
    }
    val ndk = androidComponents.sdkComponents.ndkDirectory.get().asFile
    val cc = ndk.resolve("toolchains/llvm/prebuilt/$host/bin/aarch64-linux-android29-clang" + if (windows) ".cmd" else "")

    workingDir = goSrcDir.asFile
    environment("GOOS", "android")
    environment("GOARCH", "arm64")
    environment("CGO_ENABLED", "1")
    environment("CC", cc.absolutePath)
    commandLine(
        goBinary.get(), "build",
        "-buildmode=c-shared",
        "-trimpath",
        // 16 КБ-выравнивание страниц (требование Android 15+) и SONAME для линковки из CMake.
        "-ldflags", "-s -w -buildid= -extldflags=-Wl,-z,max-page-size=16384,-soname=libzvgo.so",
        "-o", goOutDir.get().file("libzvgo.so").asFile.absolutePath,
        "./bridge",
    )
}

tasks.named("preBuild") { dependsOn(buildGoCore) }
