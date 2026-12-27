# Rust 按名称找到这几个，见 crates/wwg-android。
-keep class io.github.neetnxo.wwg.Core { *; }
-keep interface io.github.neetnxo.wwg.Host { *; }
-keepclassmembers class * implements io.github.neetnxo.wwg.Host {
    boolean protect(int);
    int establish(java.lang.String);
    java.lang.String resolve(java.lang.String);
    java.lang.String dns();
}
