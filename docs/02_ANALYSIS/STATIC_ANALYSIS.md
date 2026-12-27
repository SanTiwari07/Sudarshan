# SUDARSHAN — Static Analysis Pipeline

> **Classification:** AUTHORITATIVE  
> **Source Modules:** `shared/sudarshan_core/analyzers/apk_analyzer.py`, `apktool_engine.py`, `jadx_engine.py`, `apk_repair.py`, `yara_scanner.py`  
> **Last Verified:** 2026-09-25  

---

## 1. Overview

The static analysis pipeline inspects Android packages without execution. It deconstructs Android binary XML, DEX bytecode, resources, and digital certificates to uncover indicators of malicious intent, credential theft capabilities, and institutional targeting.

```mermaid
graph LR
    APK[Suspect APK] --> REPAIR{Malformed / Corrupt?}
    REPAIR -->|Yes| REBUILD[apk_repair.py: Rebuild AXML & Resign]
    REPAIR -->|No| PARALLEL[Parallel Static Engines]
    REBUILD --> PARALLEL

    PARALLEL --> ANDRO[Rust sudarshan-static<br/>Manifest, DEX & Perms]
    PARALLEL --> APKTOOL[Rust sudarshan-static<br/>Layout XML & Resources]
    PARALLEL --> JADX[Rust sudarshan-static<br/>Class Facts]
    PARALLEL --> YARA[YARA Scanner<br/>Runtime String Rules]
    PARALLEL -.->|Optional| MOBSF[MobSF Client<br/>AppSec Score]

    ANDRO --> SYNTHESIS[Static Feature Synthesis]
    APKTOOL --> SYNTHESIS
    JADX --> SYNTHESIS
    YARA --> SYNTHESIS
    MOBSF -.-> SYNTHESIS

    SYNTHESIS --> MANIFEST[Investigation Manifest<br/>manifest.json]
```

---

## 2. Core Decompilation & Extraction Engines

### 2.0 Rust static engine (`rust-engine/`)
- One command-line program, `sudarshan-static`, reads the manifest, DEX files and resources. Python calls it through `shared/sudarshan_core/analyzers/native_static.py`.
- It replaces three slow steps: Androguard's whole-program analysis, and starting Java for APKTool and for JADX. Androguard and APKTool remain as fallbacks for a file it cannot read or a host without the binary; JADX runs when `SUDARSHAN_ENABLE_JADX=true`.
- It only extracts facts. Scoring stays in the deterministic Python risk engine.
- A second part, the library `sudarshan_native`, holds the slow calculations of the visual comparison (colour distance, layout similarity, labels in JavaScript and DEX files). Python loads it through `shared/sudarshan_core/native.py` and has its own version of each function for hosts without the library.
- Input files are hostile. The program runs in its own process with a time limit, and all DEX files of one app share a fixed memory allowance.

### 2.1 Bytecode and manifest analysis
- **File:** `shared/sudarshan_core/analyzers/apk_analyzer.py`
- Operates directly on ZIP bytecode structures, reading `AndroidManifest.xml` and `classes.dex` without unpacking everything onto disk.
- **Key Metrics Extracted:**
  - Package name and application label.
  - All declared permissions and dangerous permissions subset.
  - Exported and protected Android components: Activities, Services, Broadcast Receivers, Content Providers.
  - Reflection usage (`java.lang.reflect.Method.invoke`).
  - Concealed payload indicators: nested APKs in `assets/`, high-entropy DEX files.
  - Hardcoded URL and raw IP addresses.

### 2.2 Corrupted APK & AXML Recovery (`apk_repair.py`)
- Trojan authors intentionally corrupt AXML string pool headers or inject invalid resource IDs to crash analysis tools while allowing Android's lenient OS parser to install them.
- `apk_repair.py` detects malformed chunk lengths, repairs header tables, reconstructs valid AXML byte streams, and re-signs the package for decompiler compatibility.

### 2.3 Resource decoding (`apktool_engine.py`)
- Turns binary Android resources into the profile that VIDE compares: labels, colours, layouts and images.
- `sudarshan-static decode` writes only the files that are opened again (labels, colours, layouts, web pages, some images). It inspects every other resource in memory and returns what it found, such as suspicious strings and colours in use.

### 2.4 Class-level fraud patterns (`jadx_engine.py`)
- Checks each class's parent, calls and strings for known fraud patterns: overlay windows, accessibility services, SMS interception.
- Behaviour that ordinary libraries share (reflection, adding a window, sockets) is reported for the app's own classes only.

### 2.5 YARA String Scanner (`yara_scanner.py`)
- Employs 8 targeted YARA rules defined in `shared/sudarshan_core/engines/yara_rules/`:
  - `apk_dropper_packaging.yar`: Detects encrypted payload loaders and secondary stagers.
  - `banking_trojan_behaviour.yar`: Identifies known C2 command strings, overlay injection routines, and ATS script signatures.
