from pydantic import BaseModel, Field
from typing import Any, Dict, List, Optional


# ─── Static Analysis Models ───────────────────────────────────────────────────

class StaticAnalysisFlags(BaseModel):
    has_accessibility_abuse: bool = False
    has_sms_read_write: bool = False
    has_system_alert_window: bool = False
    dangerous_apis_found: List[str] = Field(default_factory=list)
    hardcoded_urls_ips: List[str] = Field(default_factory=list)
    targets_indian_banks: bool = False
    indian_bank_packages_found: List[str] = Field(default_factory=list)
    # Obfuscation / reflection signals - used by 5-axis STEI
    obfuscation_score: float = 0.0   # 0.0–1.0 Shannon entropy ratio
    has_reflection: bool = False      # Class.forName / getDeclaredMethod / invoke

    # Packer / dropper concealment.
    #
    # A dropper ships its real payload as an encrypted asset or a nested APK/DEX
    # and unpacks it at runtime, so the manifest declares almost nothing. On the
    # labelled corpus Anubis declared 4 permissions and Hook just 1, which made
    # both score lower than a file manager. Concealment is itself the signal.
    has_concealed_payload: bool = False
    concealment_evidence: List[str] = Field(default_factory=list)

    # True when static analysis had so little to work with that a low score
    # says more about visibility than about safety.
    limited_static_visibility: bool = False


class AndroguardOutput(BaseModel):
    package_name: str
    permissions: List[str]
    flags: StaticAnalysisFlags
    suspicious_strings: List[str] = Field(default_factory=list)

    # The name the app shows the user (manifest application android:label).
    #
    # This is what the sample CLAIMS to be, and it is attacker-controlled -
    # measured on the labelled corpus, every trojan ships a disguise:
    # Cerberus is "Google Update", FluBot is "Voicemail", Octo is
    # "Google Chrome". That makes it evidence rather than metadata: judging a
    # sample's permissions against the identity it claims is what turns the
    # disguise into a finding. Octo asking for READ_SMS while calling itself
    # Chrome is only surprising once the claim is known.
    #
    # Defaults to "" so every existing construction site stays valid.
    app_label: str = ""
    version_name: Optional[str] = None
    apk_size: Optional[str] = None
    # Signer of the APK, in the shape VIDE's signer registry reads. Empty when
    # the certificate could not be extracted.
    certificate: Dict[str, Any] = Field(default_factory=dict)


# ─── Fraud Card Views ─────────────────────────────────────────────────────────

class FraudCardExecutiveView(BaseModel):
    risk_badge: str
    plain_english_narrative: str
    recommended_actions: List[str]
    customer_advisory_draft: str


class FraudCardTechnicalView(BaseModel):
    permissions_fired: List[str]
    strings_fired: List[str]
    apis_fired: List[str]
    matched_rule: str
    decoded_manifest_excerpts: List[str]


# ─── FRS Breakdown ────────────────────────────────────────────────────────────

class RiskExplanation(BaseModel):
    """Deterministic score justification - ledger lines from the risk engine."""
    evidence_lines: List[str] = Field(default_factory=list)
    component_evidence: Dict[str, List[str]] = Field(default_factory=dict)
    stei_evidence_by_axis: Dict[str, List[str]] = Field(default_factory=dict)


class FRSBreakdown(BaseModel):
    stei: float = 0.0
    dynamic: float = 0.0
    correlation: float = 0.0
    banking_impact: float = 0.0
    formula_used: str = "static_only_frs"
    dynamic_available: bool = False
    # STEI axis breakdown (PDF 5-axis formula)
    stei_axes: Dict[str, float] = Field(default_factory=dict)

    # Which STEI axes carried no evidence because the payload is concealed, and
    # the renormalised weights the remaining axes were scored at. The engine has
    # always computed both; undeclared here, response_model dropped them, so the
    # score ledger had to assume the nominal weights and mis-stated every
    # per-axis contribution for a concealed sample.
    stei_axes_excluded: List[str] = Field(default_factory=list)
    stei_weights_used: Dict[str, float] = Field(default_factory=dict)

    # Scoring provenance. FastAPI's response_model silently drops any key not
    # declared here, so omitting these made the API report `null` for fields the
    # engine had actually computed - the analyst could not see WHY a verdict was
    # reached, or that an axis had been excluded for lack of evidence.
    axes_used: Dict[str, float] = Field(default_factory=dict)
    axes_excluded: List[str] = Field(default_factory=list)

    # Why a verdict may be floored despite a low arithmetic score.
    concealed_payload: bool = False
    verdict_floored_for_visibility: bool = False
    verdict_floored_for_evasion: bool = False
    verdict_floored_for_static_evidence: bool = False
    verdict_floored_for_incomplete_exercise: bool = False

    # Set when an incomplete sandbox run was not allowed to lower the score.
    static_floor_applied: bool = False
    static_floor_score: Optional[float] = None
    static_floor_reason: Optional[str] = None

    # Distinguishes "the sandbox ran and saw nothing" from "the sandbox ran and
    # observed real behaviour" - only the latter is scored.
    dynamic_ran: bool = False
    dynamic_conclusive: bool = False

    # Coverage and validity, which are DIFFERENT questions and were previously
    # collapsed into `dynamic_conclusive` alone. `dynamic_conclusive` still
    # decides whether the axis is scored; these say what kind of run produced
    # that score, so the UI stops rendering "9 of 15 goals, 47 events observed"
    # and "we never got to look" as the same word.
    #
    # dynamic_status:   COMPLETE / PARTIAL / NO_BEHAVIOR_OBSERVED /
    #                   INSTRUMENTATION_FAILED / SKIPPED /
    #                   TIME_BUDGET_EXHAUSTED
    # dynamic_valid:    trustworthy runtime evidence was obtained
    # dynamic_complete: every planned investigation goal was confirmed
    #
    # 60% coverage means dynamic_valid=True, dynamic_status=PARTIAL. It does not
    # mean dynamic_valid=False.
    dynamic_status: str = ""
    dynamic_valid: bool = False
    dynamic_complete: bool = False
    dynamic_coverage: Dict[str, Any] = Field(default_factory=dict)

    # Why the dynamic axis was excluded: NO_UI_RENDERED, EVASION_ONLY,
    # INSTRUMENTATION_FAILED, NO_BEHAVIOR_OBSERVED, DYNAMIC_UNAVAILABLE, or None
    # when the axis was scored. An excluded axis reads as a clean bill of health
    # unless the reason travels with it.
    dynamic_exclusion_reason: Optional[str] = None


# ─── Threat Scenario Table ────────────────────────────────────────────────────

class ThreatScenarioRow(BaseModel):
    """Granular mapping of a detected flag to a named threat scenario."""
    indicator: str            # e.g. "Accessibility Service"
    threat_scenario: str      # e.g. "OTP Harvesting via UI Scraping"
    overlay_risk: str         # High / Medium / Low / N/A
    credential_theft_risk: str
    c2_risk: str
    persistence_risk: str
    evidence: str             # the raw flag that fired this row
    confidence: int           # 0–100


# ─── Threat Correlation ───────────────────────────────────────────────────────

class IOCReputation(BaseModel):
    indicator: str
    type: str  # URL | Domain | IP | Hash
    reputation: str  # malicious | suspicious | clean | unknown
    source: str
    vt_malicious: Optional[int] = None
    vt_total: Optional[int] = None
    abuse_score: Optional[int] = None
    country: Optional[str] = None
    otx_pulses: Optional[int] = None


class ThreatCorrelationResult(BaseModel):
    available: bool = False
    sha256_detections: int = 0
    sha256_total: int = 0
    vt_detection_ratio: float = 0.0
    vt_malicious_vendors: List[str] = Field(default_factory=list)
    # False when VirusTotal has never seen the file; None when it did not say.
    vt_hash_in_database: Optional[bool] = None
    vt_family: Optional[str] = None
    otx_pulse_count: int = 0
    otx_pulses: List[Dict[str, Any]] = Field(default_factory=list)
    # There was no IP address to ask AbuseIPDB about.
    abuseipdb_checked_empty: bool = False
    ioc_reputation: List[IOCReputation] = Field(default_factory=list)
    known_family: Optional[str] = None
    campaign: Optional[str] = None
    threat_score: float = 0.0
    sources_queried: List[str] = Field(default_factory=list)
    # Configured sources that were asked and did not answer.
    sources_unavailable: List[str] = Field(default_factory=list)
    correlation_confidence: float = 0.0
    suspicious_domains: List[str] = Field(default_factory=list)
    malicious_ips: List[str] = Field(default_factory=list)
    threat_score_sources: List[str] = Field(default_factory=list)


# ─── Dynamic Analysis ────────────────────────────────────────────────────────

class DynamicAnalysisResult(BaseModel):
    available: bool = False
    activities_triggered: List[str] = Field(default_factory=list)
    network_logs: List[Any] = Field(default_factory=list)
    api_calls: List[Any] = Field(default_factory=list)
    files_accessed: List[str] = Field(default_factory=list)
    screenshots: List[Any] = Field(default_factory=list)
    logcat: str = ""
    multi_stage_summary: Dict[str, Any] = Field(default_factory=dict)
    coverage_metrics: Dict[str, int] = Field(default_factory=dict)
    attack_timeline: List[Dict[str, Any]] = Field(default_factory=list)
    clicked_nodes: List[str] = Field(default_factory=list)
    anti_analysis_events: List[Dict[str, Any]] = Field(default_factory=list)
    resilience_actions: List[Dict[str, Any]] = Field(default_factory=list)
    # Before/after result of the autonomous anti-evasion sequence, or None when
    # it did not run. Optional rather than an empty dict: "not attempted" and
    # "attempted, nothing moved" are different findings and the UI renders them
    # differently.
    anti_evasion: Optional[Dict[str, Any]] = None
    yara_matches: List[str] = Field(default_factory=list)
    bfci: float = 0.0
    bfci_components: Dict[str, float] = Field(default_factory=dict)
    bfci_evidence: List[str] = Field(default_factory=list)
    artifact_dir: Optional[str] = None
    evidence_record_count: int = 0
    crash_info: Optional[Dict[str, Any]] = None
    dynamic_status: str = "NOT_STARTED"
    screenshot_status: Optional[str] = None
    dynamic_coverage: Dict[str, Any] = Field(default_factory=dict)
    crashes: List[Any] = Field(default_factory=list)
    # ── Additive reliability fields. All optional, so existing clients and
    # stored payloads are unaffected. Before these existed the API response
    # dropped `error` and `runtime_attempted`, so the dashboard could show THAT
    # dynamic analysis failed but never WHY.
    runtime_attempted: bool = False
    error: Optional[str] = None
    #: Stage-level telemetry classification (attach / agent / hooks / events /
    #: processing) - see sudarshan_core.engines.telemetry_diagnostics.
    telemetry_diagnostics: Dict[str, Any] = Field(default_factory=dict)
    #: Per-axis BFCI contributions with the evidence keys behind each.
    bfci_explanation: Dict[str, Any] = Field(default_factory=dict)
    network_flows: List[Dict[str, Any]] = Field(default_factory=list)
    #: What network collection covered and did not (e.g. no TLS inspection).
    network_collection: Dict[str, Any] = Field(default_factory=dict)
    network_logs_total: Optional[int] = None


# ─── Fraud Workflow Reconstruction ───────────────────────────────────────────────────────────────────

class WorkflowStage(BaseModel):
    """A single causal stage in the reconstructed fraud workflow chain."""
    label: str
    technique_id: str            # MITRE ATT&CK for Mobile technique ID
    description: str
    start_ms: int = 0            # Frida timestamp (ms since epoch)
    end_ms: int = 0
    evidence_ids: List[str] = Field(default_factory=list)
    hook_names: List[str] = Field(default_factory=list)
    confidence: float = 0.0      # 0.0–1.0


class FraudWorkflow(BaseModel):
    """Reconstructed fraud workflow from WorkflowReconstructor causal chain engine."""
    stages: List[WorkflowStage] = Field(default_factory=list)
    fraud_sequence_detected: bool = False
    sequence_label: str = "NONE"   # e.g. FULL_ACCOUNT_TAKEOVER, OTP_THEFT_CHAIN
    chain_confidence: float = 0.0
    total_events_analyzed: int = 0
    stage_count: int = 0


# ─── Extended AI Response ─────────────────────────────────────────────────────

class IntelligenceReport(BaseModel):
    plain_english_narrative: str
    fraud_objective: Optional[str] = None
    affected_banking_apps: List[str] = Field(default_factory=list)
    mitre_techniques_used: List[str] = Field(default_factory=list)
    banking_impact_assessment: Optional[str] = None
    cert_in_recommendations: List[str] = Field(default_factory=list)
    recommended_actions: List[str] = Field(default_factory=list)
    customer_advisory_draft: str
    confidence: str = "Medium"
    analysis_note: Optional[str] = None


# ─── MobSF Manifest Finding ──────────────────────────────────────────────────

class ManifestFinding(BaseModel):
    severity: str
    title: str
    description: str
    component: str = ""


class CodeFinding(BaseModel):
    severity: str
    title: str
    description: str
    files: List[str] = Field(default_factory=list)
    # MobSF enrichment - compliance mappings and rule identity
    rule_id: str = ""
    masvs: str = ""     # e.g. "MSTG-NETWORK-3"
    cwe: str = ""       # e.g. "CWE-295"
    owasp: str = ""     # e.g. "M3: Insecure Communication"


# ─── Full Analysis Response ───────────────────────────────────────────────────

class AnalysisResponse(BaseModel):
    # Identity
    sha256: str
    package_name: str
    app_name: Optional[str] = None
    version_name: Optional[str] = None
    apk_size: Optional[str] = None
    analysis_mode: str = "androguard"  # "mobsf" | "androguard"
    created_at: Optional[str] = None

    # Async job tracking
    job_id: Optional[str] = None

    # Core Risk
    family_classification: str
    base_score: float
    ai_confidence_multiplier: float
    final_risk_score: float
    risk_band: str
    # The band, or INCOMPLETE_EXERCISE when the sandbox reached none of the
    # conditions the app waits for. FastAPI drops undeclared keys, so without
    # these the page after an upload showed less than the same case reopened.
    verdict: Optional[str] = None
    execution_assertions: Optional[Dict[str, Any]] = None
    incomplete_exercise: bool = False
    confidence: float = 70.0
    recommended_action: str = ""

    # FRS breakdown (now includes 5-axis STEI)
    frs_breakdown: Optional[FRSBreakdown] = None
    risk_explanation: Optional[RiskExplanation] = None

    # Granular threat-scenario correlation table
    threat_scenario_table: List[ThreatScenarioRow] = Field(default_factory=list)

    # Raw flags (for frontend derivation)
    all_permissions: List[str] = Field(default_factory=list)
    hardcoded_urls_ips: List[str] = Field(default_factory=list)
    targets_indian_banks: bool = False
    has_accessibility_abuse: bool = False
    has_sms_read_write: bool = False
    has_system_alert_window: bool = False
    # Obfuscation signals
    obfuscation_score: float = 0.0
    has_reflection: bool = False
    has_concealed_payload: bool = False
    concealment_evidence: List[str] = Field(default_factory=list)
    indian_bank_packages_found: List[str] = Field(default_factory=list)

    # Threat Intelligence
    threat_correlation: Optional[ThreatCorrelationResult] = None

    # Dynamic Analysis
    dynamic_analysis: Optional[DynamicAnalysisResult] = None
    dynamic_available: bool = False

    # MobSF enrichment (optional - None if Androguard mode)
    manifest_findings: List[ManifestFinding] = Field(default_factory=list)
    code_findings: List[CodeFinding] = Field(default_factory=list)
    dangerous_permissions: List[Any] = Field(default_factory=list)
    activities: List[str] = Field(default_factory=list)
    services: List[str] = Field(default_factory=list)
    receivers: List[str] = Field(default_factory=list)
    certificate: Dict[str, Any] = Field(default_factory=dict)
    domains: Dict[str, Any] = Field(default_factory=dict)
    hardcoded_secrets: List[str] = Field(default_factory=list)
    appsec_score: Optional[Any] = None
    mobsf_scan_hash: Optional[str] = None

    # MobSF enrichment - previously discarded fields
    providers: List[str] = Field(default_factory=list)
    exported_activities: List[str] = Field(default_factory=list)
    exported_services: List[str] = Field(default_factory=list)
    exported_receivers: List[str] = Field(default_factory=list)
    # Native binary security properties per SO file
    binary_analysis: List[Dict[str, Any]] = Field(default_factory=list)
    # Parsed Network Security Config (cleartext domains, pinning, trust anchors)
    network_security: Dict[str, Any] = Field(default_factory=dict)
    # Third-party SDK / tracker fingerprints (Firebase, Facebook, AppsFlyer, etc.)
    trackers: List[Dict[str, Any]] = Field(default_factory=list)
    # Email addresses / PII found in APK strings
    emails: List[str] = Field(default_factory=list)

    # Static Decompilation Enrichment (APKTool & JADX)
    apktool_enrichment: Optional[Dict[str, Any]] = None
    jadx_enrichment: Optional[Dict[str, Any]] = None

    # Intelligence Report (from RAG + Gemini 2.5 Flash)
    intelligence_report: Optional[IntelligenceReport] = None

    # Fraud Workflow Reconstruction (from WorkflowReconstructor)
    fraud_workflow: Optional[FraudWorkflow] = None

    # Visual impersonation (VIDE) - deterministic baseline compare output
    vide: Optional[Dict[str, Any]] = None

    # Legacy view compatibility (kept for existing frontend)
    executive_view: FraudCardExecutiveView
    technical_view: FraudCardTechnicalView


# ─── Operational Observability & Provenance Models ─────────────────────────────

class APKProvenance(BaseModel):
    """Forensic record tracking original vs repaired derivative artifacts."""
    is_repaired_derivative: bool = False
    original_sha256: str
    repaired_sha256: Optional[str] = None
    repair_tool: str = "apkInspector v1.2.8"
    repair_reason: Optional[str] = None
    modifications_performed: List[str] = Field(default_factory=list)
    signature_used: Optional[str] = None
    timestamp: str = ""


class StageMetrics(BaseModel):
    """Timing and status record for each of the 12 pipeline stages."""
    stage_name: str
    status: str = "SUCCESS"  # SUCCESS | FAILED | SKIPPED | NOT_SUPPORTED
    duration_ms: float = 0.0
    timestamp: str = ""
    root_cause: Optional[str] = None
    exception_details: Optional[str] = None
    suggested_remediation: Optional[str] = None


class HookCoverage(BaseModel):
    """Metrics on Frida hook registrations and triggers."""
    java_registered: int = 0
    java_active: int = 0
    java_failed: int = 0
    java_triggered: int = 0
    native_registered: int = 0
    native_active: int = 0
    native_failed: int = 0
    native_triggered: int = 0
    runtime_events_produced: int = 0
    network_events_produced: int = 0


class FridaPreflightStatus(BaseModel):
    """Prerequisite health diagnostics before sandbox execution."""
    adb_connected: bool = False
    device_online: bool = False
    frida_server_running: bool = False
    frida_version_match: bool = False
    frida_version: Optional[str] = None
    spawn_supported: bool = False
    attach_supported: bool = False
    selinux_mode: str = "Unknown"
    abi_architecture: str = "Unknown"
    ready: bool = False
    error: Optional[str] = None

