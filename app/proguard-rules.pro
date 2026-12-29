# スタックトレースを読めるようにする（縮小のみ行い、難読化しない）
-dontobfuscate
-keepattributes Signature,InnerClasses,EnclosingMethod,SourceFile,LineNumberTable

# OkHttp 2.7.5 / Okio
-keep class com.squareup.okhttp.** { *; }
-keep interface com.squareup.okhttp.** { *; }
-dontwarn com.squareup.okhttp.**
-dontwarn okio.**

# BouncyCastle（org.bouncycastle は bcshaded で下記の名前に変更済み）
# Provider はアルゴリズムをクラス名の文字列からリフレクションで読み込む
-keep class io.github.ahahanoda.shaded.bc.jcajce.provider.** { *; }
-keep class io.github.ahahanoda.shaded.bc.jce.provider.** { *; }
-dontwarn io.github.ahahanoda.shaded.bc.**
# Android に無い LDAP 関連 API
-dontwarn javax.naming.**
