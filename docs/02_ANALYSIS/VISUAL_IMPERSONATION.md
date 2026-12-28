# SUDARSHAN — Visual Impersonation Detection Engine (VIDE)

> **Classification:** AUTHORITATIVE  
> **Source Modules:** `shared/sudarshan_core/engines/vide/`  
> **Last Verified:** 2026-09-25  

---

## 1. The Impersonation Problem

Targeted banking trojans copy the visual identity of official banking applications. An APK claiming to be "SBI YONO" or "HDFC Mobile Banking" may look identical to the victim, but carries a different developer certificate and steals credentials.

VIDE provides a mathematically rigorous, multi-modal clone detection engine.

---

## 2. The 4 VIDE Detection Axes

```mermaid
graph TD
    APK[Suspect APK] --> AST[Axis 1: Layout View AST<br/>Tree Edit Distance]
    APK --> COLOR[Axis 2: CIEDE2000 ΔE<br/>Perceptual Palette Matching]
    APK --> FUZZY[Axis 3: RapidFuzz Strings<br/>Token & Levenshtein Similarity]
    APK --> SIGNER[Axis 4: Signer Registry<br/>bank_signer_registry.json]

    AST --> COMPOSITE{VIDE Synthesizer}
    COLOR --> COMPOSITE
    FUZZY --> COMPOSITE
    SIGNER --> COMPOSITE

    COMPOSITE --> VERDICT[Clone Confidence & Attribution]
    COMPOSITE --> CH27[CH27 Triad Trigger Check]
```

### Axis 1: Layout View AST Comparison (`view_ast.py`, `compare.py`)
- Unpacks decompiled XML layout hierarchies into Abstract Syntax Trees.
- Measures tree edit distance against canonical layouts in the Banking Baseline Corpus.
- Threshold: `>= 0.20` similarity flags potential structural layout cloning.

### Axis 2: CIEDE2000 Color Palette Matching (`color_match.py`)
- Analyzes color swatches extracted from drawables, theme colors, and layout backgrounds.
- Uses the standard **CIEDE2000** $\Delta E$ perceptual color distance formula to determine if an app accurately mimics official brand colors.

### Axis 3: Fuzzy Text Matching (`fuzzy.py`)
- Employs token-sort and partial-ratio string matching algorithms (via RapidFuzz with pure-Python fallback).
- Threshold: `>= 82.0` string similarity on app labels, login hints, and dialog titles.

### Axis 4: Digital Signer Registry (`signer_registry.py`)
- Compares developer signing certificate SHA-256 fingerprints against the official Play Store signing certificates registered in `bank_signer_registry.json`.
- Covers 10 Indian banking baseline profiles (`BASE-01-SBI` through `BASE-10-UNION`).
- **Fail-Closed Doctrine:** If an APK claims a protected package name but its certificate fingerprint does not match the registry, it is classified as an impersonation attack.

---

### When a bank is named

A resemblance is reported as a clone of one bank only if all of this holds (`corpus_compare.py`, `discriminative.py`):
- The app wears the bank's name, or has at least two features that only this bank's baseline has, one of them a label. Labels any app may show ("Sign in", "Remember me", "Statement") never count as such a feature.
- Wearing a name means having at least two more titles with it than with any other bank's name. A title is the name with only words such as "Welcome to" or "Net Banking" around it, so an offer ("10% off with HDFC Bank"), a partner ("Powered by Axis Bank") or a list of banks is no title. "SBI YONO" and "HDFC Bank KYC Update" are titles.
- From 0.60 confidence on the app is a near copy, and any two texts with the name are enough. A near copy without them is still reported, but no bank is named. Any other match that cannot be pinned on one bank is reported from the same 0.60 on.
- The bank's bare name does not count as a copied label, except from 0.80 confidence on, where nearly everything else is copied too.
- A match below 0.45 confidence always needs the name.
- Bank names that are ordinary words count only next to a banking word: "Axis Bank" and "BOB UPI" do, "Axis" and "Union" alone do not.

Labels are compared in English when the app has them. A profile holds 300 labels, and those a baseline also has are kept first, so filler text cannot push them out (`relevance.py`). JavaScript escapes and invisible characters are resolved first, so labels are compared as the user sees them. Every web file is read, whatever it is called.

Known limits: a password or authenticator app in which the user saved several entries for one bank can be named after that bank, and a single title on one captured screen is not enough to name one.

---

## 3. The CH27 On-Device Fraud Triad

When an APK exhibits:
1. **High Visual Clone Confidence** ($> 0.85$) against a protected banking app, AND
2. **Developer Certificate Mismatch** against the official signing registry, AND
3. **Accessibility Abuse** (`has_accessibility_abuse == True`),

The Deterministic Risk Engine immediately escalates the sample to **$	ext{FRS} \ge 95$ (`Critical`)**.
