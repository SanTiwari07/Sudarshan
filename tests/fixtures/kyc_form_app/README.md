# KYC form test app

A harmless app for checking automatic form filling on a real emulator. It has no permissions and sends nothing anywhere: it only writes what each field received to logcat.

- Page 1: hints inside the fields, plus a consent checkbox
- Page 2: captions above the fields, taller than the screen
- Page 3: a web form

```bash
./build.sh                       # needs a JDK and the Android SDK
adb logcat -s KYCTEST:I          # then run a dynamic scan on kyc-form.apk
```

Every line should carry a sensible value, and the last page prints `DONE`.
