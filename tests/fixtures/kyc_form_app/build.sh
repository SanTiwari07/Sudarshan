#!/usr/bin/env bash
# Builds kyc-form.apk (needs a JDK and the Android SDK build-tools).
set -euo pipefail
cd "$(dirname "$0")"
SDK="${ANDROID_HOME:-$LOCALAPPDATA/Android/Sdk}"; BT="$(ls -d "$SDK"/build-tools/* | tail -1)"; JAR="$SDK/platforms/android-36/android.jar"
rm -rf out; mkdir out
"$BT/aapt2" link -o out/base.apk -I "$JAR" --manifest AndroidManifest.xml
javac -nowarn --release 11 -cp "$JAR" -d out src/com/sudarshan/kyctest/MainActivity.java
java -cp "$BT/lib/d8.jar" com.android.tools.r8.D8 --lib "$JAR" --min-api 26 --output out out/com/sudarshan/kyctest/*.class
(cd out && jar uf base.apk classes.dex)
"$BT/zipalign" -f 4 out/base.apk out/aligned.apk
[ -f debug.keystore ] || keytool -genkeypair -keystore debug.keystore -storepass android -keypass android -alias k -keyalg RSA -validity 10000 -dname CN=test
java -jar "$BT/lib/apksigner.jar" sign --ks debug.keystore --ks-pass pass:android --out kyc-form.apk out/aligned.apk
rm -rf out kyc-form.apk.idsig
