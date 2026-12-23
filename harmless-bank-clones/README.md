# Harmless bank clones

Ten small Android apps that copy the look of Indian banking apps, for testing SUDARSHAN's look-alike detection. They are not malware and not real banking apps.

| File | Copies the look of |
| :--- | :--- |
| `BOI-test-clone.apk` | Bank of India |
| `SBI-test-clone.apk` | State Bank of India |
| `HDFC-test-clone.apk` | HDFC Bank |
| `ICICI-test-clone.apk` | ICICI Bank |
| `AXIS-test-clone.apk` | Axis Bank |
| `BOB-test-clone.apk` | Bank of Baroda |
| `PNB-test-clone.apk` | Punjab National Bank |
| `KOTAK-test-clone.apk` | Kotak Mahindra Bank |
| `INDUS-test-clone.apk` | IndusInd Bank |
| `UNION-test-clone.apk` | Union Bank of India |

## Why they are safe

- Every screen carries a red banner: **TEST CLONE – NOT A REAL BANK APP**.
- All names, balances and transactions are made up.
- A content policy in the page stops it from sending what you type to a server or submitting a form anywhere.
- They ask for no SMS, contacts, accessibility, overlay or camera permission. The only system permission is `INTERNET`, which the web view framework declares.
- They are signed with a throwaway key named `SUDARSHAN TEST CLONE - NOT A BANK`.

## Rules

- **Use an emulator, not your own phone.** Some package names match the real bank app (for example `com.boi.ua.android`), so a clone can block the real app from installing or updating.
- Never enter real credentials.
- Do not pass these files on as banking apps. The banks named here have no connection with this project.

## Scan one

Start SUDARSHAN and upload a file on the **New analysis** page. The expected result is **75, High Risk**: the app copies a bank's screens but is not signed by that bank. This was checked with the SBI clone (static scan) and the BOI clone (static scan and sandbox run).

## Rebuild

Needs a JDK and the Android SDK build-tools:

```bash
python scripts/build_bank_clones.py
```

The signing key is new each time, so rebuilt files have different hashes. `SHA256SUMS.txt` lists the hashes of the files in this folder:

```bash
cd harmless-bank-clones && sha256sum -c SHA256SUMS.txt
```
