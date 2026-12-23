# SUDARSHAN — Forensic Reporting & Export Subsystem

> **Classification:** AUTHORITATIVE  
> **Source Modules:** `shared/sudarshan_core/engines/pdf_layout.py`, `pdf_generator.py`, `report_generator.py`, `backend/app/routes/report.py`  

---

SUDARSHAN generates 3 primary report formats:
1. **PDF investigation report:** One document for both readers. Page 1 answers the case for a manager; the numbered sections after it carry the working for an analyst.
2. **Standalone Interactive HTML:** Self-contained single-page report with embedded visual assets and interactive timeline.
3. **STIX 2.1 JSON Bundle:** Machine-readable threat intelligence bundle formatted for SIEM ingestion.

## PDF layout

`pdf_generator.build_report_data` reads the case into `ReportData`, and `pdf_layout.ReportPDF` draws it.

| Part | Content |
| :--- | :--- |
| Page 1 | App name, verdict in one sentence, score on the four-band scale, why, what to do now, screenshots |
| Summary written by the AI | Only when a model wrote one; it is labelled as AI text |
| Compared with the real app | Look-alike match by wording, layout and colour |
| How the score was built | The engine's own arithmetic, including any fixed rule that raised the score |
| What the app did when run | Actions, servers, techniques and which planned checks were completed |
| What is in the file | Permissions, code findings and addresses |
| Threat databases, Evidence, Screens captured | What was checked, the evidence records and the screenshots |
| Document control | Identifiers, scope, technical record and sign-off |

Rules the report follows, each covered by `tests/unit/test_report_states_only_evidence.py`:

- A check that did not run is printed as not run. It is never printed as a clean result.
- An address found in the file is not called malicious unless a threat database said so.
- An app that can only send text messages is not said to read them.
- Ordinary app behaviour carries no MITRE ATT&CK technique.

A case is stored under the APK's SHA-256, so scanning a file again replaces the earlier run's evidence and screenshots (`shared/sudarshan_core/storage/run_artifacts.py`).
