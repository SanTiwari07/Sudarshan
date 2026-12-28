# SUDARSHAN — Performance Benchmarks & Scalability

> **Classification:** SUPPORTING / REFERENCE  

---

- **Static Analysis Latency:** 0.3 to 1.8 seconds with the Rust engine, on 12 apps of 3 to 49 MB (28 December 2026). Before the move to Rust it was ~3.5 seconds, or ~12 seconds with full JADX decompilation.
- **Dynamic Analysis Window:** 130 seconds default (configurable).
- **Risk Engine Scoring:** < 5 milliseconds per case.
- **Memory Footprint:** Controlled at ~450 MB per analysis worker via WARNING-level logging suppression.

## Rust engine against Androguard

The code-reading step only: `sudarshan-static scan` against Androguard's `AnalyzeAPK`, on the same files and the same Windows laptop, 28 December 2026. Rust is the middle of three runs and includes starting the program. Androguard ran once, with its logging switched off.

| App | Size | Androguard | Rust | Faster by |
|:--|--:|--:|--:|--:|
| Amaze File Manager | 12.3 MB | 6.7 s | 0.10 s | 67× |
| Fossify Calculator | 7.0 MB | 5.3 s | 0.06 s | 95× |
| KeePassDX | 16.6 MB | 13.1 s | 0.14 s | 92× |
| NewPipe | 10.9 MB | 8.9 s | 0.10 s | 86× |
| VLC | 49.4 MB | 24.5 s | 0.30 s | 81× |
| AndroGoat | 7.1 MB | 9.9 s | 0.12 s | 84× |
| DamnVulnerableBank | 3.8 MB | 2.1 s | 0.03 s | 75× |
| InjuredAndroid | 24.7 MB | 3.0 s | 0.20 s | 15× |
| InsecureBankv2 | 3.5 MB | 4.6 s | 0.06 s | 74× |
| MSTG-Android-Java | 11.6 MB | 2.2 s | 0.09 s | 24× |
| BOI test clone | 3.9 MB | 4.4 s | 0.10 s | 46× |

The gain is smallest where Androguard has little code to walk, as in InjuredAndroid.
