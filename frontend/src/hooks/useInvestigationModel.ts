import { useMemo } from 'react';
import type { FraudCardData } from '../types/case';
import type {
  InvestigationBundle,
  InvestigationCounts,
  InvestigationEvidence,
} from '../types/investigation';
import { caseTechniques } from '../components/investigation/MitreMatrix';
import { lookalike, readsTexts } from '../lib/caseFacts';
import { buildLedgerLines } from '../lib/scoreLedger';
import { buildForensicTimeline, appendVisualTimelineEvents } from '../lib/timelineMerge';
import type { ScreenshotManifestEntry } from '../lib/screenshotManifest';

type RawEvidenceRecord = Record<string, unknown>;

function extraPath(raw: RawEvidenceRecord): string {
  const path = (raw.extra as { path?: unknown } | undefined)?.path;
  return typeof path === 'string' ? path : '';
}

/** Plain titles for hooks the agent records without a description. */
const HOOK_TITLES: Record<string, string> = {
  'libc.open': 'App read a system file',
};

/** Capabilities most ordinary apps share, so they are not serious on their own. */
const COMMON_INDICATORS = /webview|reflection|network address|c2 infrastructure|native library/i;

function normalizeRuntimeRecord(raw: RawEvidenceRecord, index: number): InvestigationEvidence {
  const findingId = String(raw.finding_id || raw.id || `EVID-${String(index + 1).padStart(3, '0')}`);
  return {
    id: findingId,
    title:
      String(raw.description || '') ||
      [HOOK_TITLES[String(raw.api)] ?? String(raw.api || raw.category || 'Runtime behaviour'), extraPath(raw)]
        .filter(Boolean)
        .join(': '),
    severity: String(raw.severity || 'MEDIUM'),
    confidence: typeof raw.confidence === 'number' ? raw.confidence : undefined,
    category: 'runtime',
    sourceEngine: 'Frida',
    timestampMs: typeof raw.timestamp_ms === 'number' ? raw.timestamp_ms : undefined,
    description: String(raw.description || ''),
    mitreId: raw.mitre_technique_id ? String(raw.mitre_technique_id) : undefined,
    mitreName: raw.mitre_technique_name ? String(raw.mitre_technique_name) : undefined,
    screenshotRef: raw.screenshot_ref ? String(raw.screenshot_ref) : undefined,
    hookNames: raw.api ? [String(raw.api)] : undefined,
    runtimeSubcategory: raw.category ? String(raw.category) : undefined,
  };
}

function buildStaticEvidence(data: FraudCardData): InvestigationEvidence[] {
  const out: InvestigationEvidence[] = [];
  let n = 0;
  data.manifest_findings?.forEach((f, i) => {
    if (!f || typeof f !== 'object' || typeof f.title !== 'string') return;
    out.push({
      id: `STAT-MAN-${i}`,
      title: f.title,
      severity: f.severity || 'info',
      // Manifest findings carry no confidence of their own; the UI must not
      // invent one, so the field stays absent and the drawer omits the row.
      category: 'static',
      sourceEngine: data.analysis_mode?.includes('mobsf') ? 'MobSF' : 'Static scan',
      description: f.description,
      artifactRefs: f.component ? [f.component] : undefined,
    });
  });
  data.code_findings?.forEach((f, i) => {
    if (!f || typeof f !== 'object' || typeof f.title !== 'string') return;
    out.push({
      id: `STAT-CODE-${i}`,
      title: f.title,
      severity: f.severity || 'info',
      category: 'static',
      sourceEngine: 'Static Engine',
      description: f.description,
      artifactRefs: f.files,
    });
  });
  const copy = lookalike(data);
  if (copy) {
    out.push({
      id: 'VIDE-F001',
      title: `Copies the screens of ${copy.app}`,
      severity: 'HIGH',
      confidence: copy.percent,
      category: 'static',
      sourceEngine: 'Look-alike check',
      description: `${copy.percent}% match overall: wording ${copy.text}%, layout ${copy.layout}%, colours ${copy.colour}%.`,
    });
  }
  data.threat_scenario_table?.forEach((row, i) => {
    out.push({
      id: `SCEN-${i}`,
      title: row.threat_scenario,
      severity: COMMON_INDICATORS.test(row.indicator)
        ? 'MEDIUM'
        : row.credential_theft_risk === 'Critical'
          ? 'CRITICAL'
          : 'HIGH',
      confidence: row.confidence,
      category: 'scenario',
      sourceEngine: 'Threat Scenario Engine',
      description: row.evidence,
    });
    n += 1;
  });
  if (data.has_accessibility_abuse) {
    out.push({
      id: 'STAT-A11Y',
      title: 'Accessibility Abuse',
      severity: 'CRITICAL',
      category: 'static',
      sourceEngine: 'Manifest',
      description: 'BIND_ACCESSIBILITY_SERVICE declared',
    });
  }
  if (data.has_sms_read_write) {
    out.push({
      id: 'STAT-SMS',
      title: readsTexts(data) ? 'Asks to read text messages' : 'Asks to send text messages',
      severity: readsTexts(data) ? 'CRITICAL' : 'HIGH',
      category: 'static',
      sourceEngine: 'Manifest',
      description: 'Text message permission in the manifest',
    });
  }
  if (data.has_system_alert_window) {
    out.push({
      id: 'STAT-OVERLAY',
      title: 'Overlay Window',
      severity: 'HIGH',
      category: 'static',
      sourceEngine: 'Manifest',
      description: 'SYSTEM_ALERT_WINDOW capability',
    });
  }
  return out;
}

function computeCounts(
  data: FraudCardData,
  evidenceRecords: InvestigationEvidence[],
): InvestigationCounts {
  const staticFindings =
    (data.manifest_findings?.length || 0) +
    (data.code_findings?.length || 0) +
    (data.threat_scenario_table?.length || 0);
  const runtimeBehaviors = evidenceRecords.filter((e) => e.category === 'runtime').length;
  const mitreTechniques = caseTechniques(data, evidenceRecords).length;
  const iocMatches = data.threat_correlation?.ioc_reputation?.length || 0;
  const familyMatches = data.family_classification !== 'Unknown' ? 1 : 0;
  const screenshots = data.dynamic_analysis?.screenshots?.length || 0;
  return {
    staticFindings,
    runtimeBehaviors,
    mitreTechniques,
    iocMatches,
    familyMatches,
    screenshots,
    evidenceRecords: evidenceRecords.length,
  };
}

export function buildInvestigationBundle(
  data: FraudCardData | null,
  rawRuntimeEvidence: RawEvidenceRecord[] = [],
  screenshotEntries: ScreenshotManifestEntry[] = [],
): InvestigationBundle | null {
  if (!data) return null;

  const runtime = rawRuntimeEvidence.map(normalizeRuntimeRecord);
  const staticEv = buildStaticEvidence(data);
  const evidenceRecords = [...staticEv, ...runtime];

  const ledgerLines = buildLedgerLines(data);
  const timelineEvents = appendVisualTimelineEvents(
    buildForensicTimeline(data),
    screenshotEntries,
  );
  const counts = computeCounts(data, evidenceRecords);

  return {
    evidenceRecords,
    ledgerLines,
    timelineEvents,
    counts,
  };
}

export function useInvestigationModel(
  data: FraudCardData | null,
  rawRuntimeEvidence: RawEvidenceRecord[] = [],
  screenshotEntries: ScreenshotManifestEntry[] = [],
) {
  return useMemo(
    () => buildInvestigationBundle(data, rawRuntimeEvidence, screenshotEntries),
    [data, rawRuntimeEvidence, screenshotEntries],
  );
}

export function findEvidenceById(
  bundle: InvestigationBundle | null,
  id: string,
): InvestigationEvidence | undefined {
  if (!bundle) return undefined;
  return bundle.evidenceRecords.find((e) => e.id === id || e.id.toLowerCase() === id.toLowerCase());
}
