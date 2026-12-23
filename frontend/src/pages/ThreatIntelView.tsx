import { useMemo } from 'react';
import { AlertTriangle, RefreshCw } from 'lucide-react';
import type { FraudCardData } from '../types/case';
import { useAnalysis } from '../context/AnalysisContext';
import { useIntelPayload } from '../hooks/useIntelPayload';
import SocCard from '../components/ui/Card';
import CaseAssessment from '../components/threatIntel/CaseAssessment';
import ThreatDnaPanel from '../components/threatIntel/ThreatDnaPanel';
import IntelligenceSourcesPanel from '../components/threatIntel/IntelligenceSourcesPanel';
import ThreatCorrelationPanel from '../components/threatIntel/ThreatCorrelationPanel';
import ThreatEvidenceExplorer from '../components/threatIntel/ThreatEvidenceExplorer';
import ThreatIocRegistry from '../components/threatIntel/ThreatIocRegistry';
import CampaignAttributionPanel from '../components/threatIntel/CampaignAttributionPanel';
import ThreatSimilarityPanel from '../components/threatIntel/ThreatSimilarityPanel';
import HistoricalCasesPanel from '../components/threatIntel/HistoricalCasesPanel';
import ThreatIntelPageShell from '../components/threatIntel/ThreatIntelPageShell';
import PageHeader from '../components/ui/PageHeader';
import AnalysisTabs, { type AnalysisTab } from '../components/investigation/AnalysisTabs';
import { INTEL } from '../components/threatIntel/intelTokens';
import { TYPOGRAPHY } from '../theme/typography';
import {
  buildThreatDna,
  buildFamilySimilarity,
  collectEvidenceExplorerItems,
} from '../lib/threatIntelModel';

function ThreatIntelSkeleton() {
  return (
    <div className={`animate-pulse ${INTEL.gridGap} grid grid-cols-1`}>
      <div className="h-40 bg-slate-200 rounded-xl" />
      <div className="h-48 bg-slate-200 rounded-xl" />
      <div className="h-64 bg-slate-200 rounded-xl" />
    </div>
  );
}

/**
 * The reference half of the threat-intelligence page.
 *
 * Threat DNA, source coverage, the IOC registry and the evidence explorer are
 * all "show me the underlying records" panels. Stacked, they tripled the
 * page's height and buried the recommendation above them; tabbed, they cost
 * one screen and the analyst picks the record type they actually want.
 */
function SupportingIntelligence({
  dna,
  intel,
  data,
  bundle,
  explorer,
  similarity,
}: {
  dna: ReturnType<typeof buildThreatDna>;
  intel: NonNullable<ReturnType<typeof useIntelPayload>['api']>;
  data: FraudCardData;
  bundle: ReturnType<typeof useAnalysis>['investigationBundle'];
  explorer: ReturnType<typeof collectEvidenceExplorerItems>;
  similarity: ReturnType<typeof buildFamilySimilarity>;
}) {
  const tabs: AnalysisTab[] = [];

  if (dna.length > 0) {
    tabs.push({
      id: 'dna',
      label: 'Fraud behaviours',
      count: dna.filter((t) => t.observation !== 'not_observed').length,
      content: <ThreatDnaPanel traits={dna} />,
    });
  }

  tabs.push({
    id: 'correlation',
    label: 'How evidence links',
    content: <ThreatCorrelationPanel data={data} bundle={bundle} />,
  });

  tabs.push({
    id: 'sources',
    label: 'Sources',
    content: <IntelligenceSourcesPanel intel={intel} data={data} bundle={bundle} />,
  });

  if (intel.iocs.length > 0) {
    tabs.push({
      id: 'iocs',
      label: 'Indicators',
      count: intel.iocs.length,
      content: <ThreatIocRegistry iocs={intel.iocs} />,
    });
  }

  /*
   * Attribution: the question this page exists to answer.
   *
   * These four panels were built and then left unreachable - no route, no
   * import, nothing rendering them. They answer "have we seen this before",
   * which is precisely what an intelligence view is for, while the page was
   * instead spending its space re-stating the verdict the case bar already
   * carries.
   */
  tabs.push({
    id: 'attribution',
    label: 'Similar cases',
    content: (
      <div className="space-y-4">
        <CampaignAttributionPanel data={data} intel={intel} />
        {similarity.length > 0 && <ThreatSimilarityPanel items={similarity} />}
        <HistoricalCasesPanel data={data} />
      </div>
    ),
  });

  if (explorer.length > 0) {
    tabs.push({
      id: 'evidence',
      label: 'Evidence',
      count: explorer.length,
      content: <ThreatEvidenceExplorer groups={explorer} />,
    });
  }

  if (tabs.length === 0) return null;

  return (
    <section aria-label="Supporting intelligence">
      <h2 className={`${TYPOGRAPHY.h2} mb-3`}>Details</h2>
      <AnalysisTabs tabs={tabs} />
    </section>
  );
}

export default function ThreatIntelView({ data }: { data: FraudCardData | null }) {
  const { investigationBundle } = useAnalysis();
  const {
    api: intel,
    loading,
    error,
    reload: fetchIntelligence,
  } = useIntelPayload({
    enabled: Boolean(data),
    data,
    fetchPolicy: 'always',
  });

  const derived = useMemo(() => {
    if (!data || !intel) return null;
    return {
      dna: buildThreatDna(data, investigationBundle),
      similarity: buildFamilySimilarity(data, intel.malware_family || data.family_classification),
      explorer: collectEvidenceExplorerItems(investigationBundle, data, intel),
    };
  }, [data, intel, investigationBundle]);

  if (!data) return null;

  return (
    <ThreatIntelPageShell>
      <PageHeader
        title="Threat intelligence"
        description="What the evidence supports, which checks were behind it, and how this app compares with known threats."
        actions={
          <button
            type="button"
            onClick={fetchIntelligence}
            className="inline-flex items-center gap-2 h-10 px-4 rounded-xl border border-slate-200 bg-white text-sm font-semibold text-slate-700 hover:bg-slate-50 transition-colors"
          >
            <RefreshCw className={`h-4 w-4 ${loading ? 'animate-spin' : ''}`} />
            Refresh
          </button>
        }
      />

      {loading && !intel ? (
        <ThreatIntelSkeleton />
      ) : error ? (
        <SocCard className="p-10 text-center">
          <AlertTriangle className="h-10 w-10 text-amber-500 mx-auto mb-3" />
          <p className={`${TYPOGRAPHY.bodySmall} font-semibold text-slate-800`}>{error}</p>
          <button
            type="button"
            onClick={fetchIntelligence}
            className={`mt-4 ${TYPOGRAPHY.button} text-white bg-blue-700 hover:bg-blue-800`}
          >
            Retry
          </button>
        </SocCard>
      ) : intel && derived ? (
        <div className={INTEL.sectionGap}>
          <CaseAssessment data={data} intel={intel} />
          <SupportingIntelligence
            dna={derived.dna}
            intel={intel}
            data={data}
            bundle={investigationBundle}
            explorer={derived.explorer}
            similarity={derived.similarity}
          />
        </div>
      ) : null}
    </ThreatIntelPageShell>
  );
}
