# SUDARSHAN — Platform Changelog

---

## Rust static analysis (2026-12)
- `rust-engine/` now reads manifests, DEX files, signatures and resources, and does the slow visual comparison work. Androguard, APKTool and the Python versions remain as fallbacks.
- Clones that translate their text, add filler labels or move labels to other layouts are recognised. Ordinary words such as "Axis" or "Union" no longer name a bank.
- MobSF can add findings but no longer removes permissions, flags or the signer.
- The shared package is version 1.1.0, so saved results from the old rules are not reused.

---

## Version 2.1.0 / 2.3.0 (2026-09-25)
- Full documentation reorganization into 11 specialized, code-verified directories.
- Verified test suite expanded to 2,841 automated tests.
- Hardened deterministic risk floors and CH27 Fraud Triad escalation.
- Zero-copy shared volume architecture between gateway and analysis engine.
- Gemini 2.5 Flash RAG integration with 3-state circuit breaker.
