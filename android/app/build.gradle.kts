import java.util.Properties

plugins {
    id("com.android.application")
    id("org.jetbrains.kotlin.plugin.compose")
}

// 正式签名的密钥不进仓库：放在 keystore.properties 里（storeFile、storePassword、keyAlias、keyPassword）。
// 没有它时用本机的测试签名，两种签名的包不能互相覆盖安装。
val signing = Properties().apply {
    rootProject.file("keystore.properties").takeIf { it.exists() }?.inputStream()?.use { load(it) }
}
val abis = (findProperty("wwg.abis") as String? ?: "arm64-v8a,armeabi-v7a,x86_64").split(",")

android {
    namespace = "io.github.neetnxo.wwg"
    compileSdk { version = release(37) { minorApiLevel = 1 } }
    ndkVersion = "29.0.14206865"

    defaultConfig {
        applicationId = "io.github.neetnxo.wwg"
        minSdk = 26
        targetSdk = 36
        versionCode = 1
        versionName = Regex("""version = "([^"]+)"""").find(rootProject.file("../Cargo.toml").readText())!!.groupValues[1]
        ndk { abiFilters += abis }
    }
    signingConfigs {
        if (!signing.isEmpty) {
            create("release") {
                storeFile = rootProject.file(signing.getProperty("storeFile"))
                storePassword = signing.getProperty("storePassword")
                keyAlias = signing.getProperty("keyAlias")
                keyPassword = signing.getProperty("keyPassword")
            }
        }
    }
    buildTypes {
        release {
            isMinifyEnabled = true
            isShrinkResources = true
            proguardFiles(getDefaultProguardFile("proguard-android-optimize.txt"), "proguard-rules.pro")
            signingConfig = signingConfigs.findByName("release") ?: signingConfigs.getByName("debug")
        }
    }
    buildFeatures {
        compose = true
        buildConfig = true
    }
    androidResources { generateLocaleConfig = true }
    // 安装包里压缩存放，省一半下载；系统安装时解开。
    packaging { jniLibs { useLegacyPackaging = true } }
    lint {
        warningsAsErrors = true
        // 依赖的版本由人决定什么时候升。
        disable += listOf("GradleDependency", "AndroidGradlePluginVersion", "NewerVersionAvailable", "OldTargetApi")
        disable += "ChromeOsAbiSupport" // 架构由参数给出，它看不出来
        disable += "ObsoleteSdkInt" // 图标的目录去掉 -v26 就编译不过
    }
    compileOptions {
        sourceCompatibility = JavaVersion.VERSION_17
        targetCompatibility = JavaVersion.VERSION_17
    }
}

// Rust 部分由 native.sh 编译到 jniLibs。
val native by tasks.registering(Exec::class) {
    workingDir = rootDir
    commandLine("./native.sh", *abis.toTypedArray())
    environment("ANDROID_NDK_HOME", androidComponents.sdkComponents.ndkDirectory.get().asFile.path)
}
tasks.named("preBuild") { dependsOn(native) }

dependencies {
    implementation(platform("androidx.compose:compose-bom:2026.12.00"))
    implementation("androidx.compose.material3:material3")
    implementation("androidx.activity:activity-compose:1.13.1")
    implementation("androidx.lifecycle:lifecycle-runtime-compose:2.11.1")
    implementation("com.journeyapps:zxing-android-embedded:4.3.0") // 扫加入码的二维码
    testImplementation("junit:junit:4.13.2")
    testImplementation("org.json:json:20251224") // 单元测试里没有系统自带的
}
