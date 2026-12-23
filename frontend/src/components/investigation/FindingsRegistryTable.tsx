import { useMemo, useState } from 'react';
import type { InvestigationBundle, InvestigationEvidence } from '../../types/investigation';
import { useInvestigationUI } from '../../context/InvestigationUIContext';
import { buildFindingExplanation } from '../../lib/findingExplanation';
import { ChevronRight } from 'lucide-react';
import EvidenceToolbar, {
  type SeverityFilter,
  type SourceFilter,
} from './EvidenceToolbar';
import { SeverityIndicator, SourceIndicator } from './FindingIndicators';

/** Said of every record that has no explanation of its own, so it is not worth printing. */
const GENERIC_SUMMARY = 'Contributes to overall fraud risk assessment';
const RUNTIME_SUMMARY = 'Observed behaviour during sandbox execution';
const PAGE = 25;
const RANK = ['critical', 'high', 'medium', 'low'];

/** Worst first. Records of equal severity keep the order they were recorded in. */
function severityRank(row: InvestigationEvidence): number {
  const i = RANK.findIndex((r) => row.severity?.toLowerCase().startsWith(r));
  return i < 0 ? RANK.length : i;
}

function matchesSeverity(row: InvestigationEvidence, filter: SeverityFilter): boolean {
  if (filter === 'all') return true;
  return row.severity.toLowerCase() === filter.toLowerCase();
}

function matchesSource(row: InvestigationEvidence, filter: SourceFilter): boolean {
  if (filter === 'all') return true;
  if (filter === 'static') return row.category === 'static' || row.category === 'scenario' || row.sourceEngine.includes('static');
  if (filter === 'dynamic') return row.category === 'runtime' || row.sourceEngine.includes('dynamic') || row.sourceEngine.includes('frida');
  if (filter === 'intel') return row.category === 'intel' || row.sourceEngine.includes('intel');
  if (filter === 'vide') return (row.category as string) === 'visual' || /vide|look-alike/i.test(row.sourceEngine);
  return true;
}

function matchesSearch(row: InvestigationEvidence, q: string): boolean {
  if (!q.trim()) return true;
  const hay = `${row.id} ${row.title} ${row.description || ''} ${row.sourceEngine} ${row.mitreId || ''}`.toLowerCase();
  return hay.includes(q.trim().toLowerCase());
}

function Row({ row, onOpen }: { row: InvestigationEvidence; onOpen: () => void }) {
  const why = buildFindingExplanation(row).summary;
  return (
    <li>
      <button
        type="button"
        onClick={onOpen}
        className="group grid w-full grid-cols-[minmax(0,1fr)_auto] items-start gap-x-5 gap-y-1.5 px-4 py-3 text-left transition-colors hover:bg-slate-50 sm:px-5 md:grid-cols-[7rem_minmax(0,1fr)_8rem_1rem]"
      >
        <span className="pt-0.5 max-md:order-2">
          <SeverityIndicator severity={row.severity} />
        </span>
        <span className="min-w-0 max-md:order-1 max-md:col-span-2">
          <span className="line-clamp-2 break-words font-medium text-slate-900 group-hover:text-blue-700">{row.title}</span>
          {why && why !== GENERIC_SUMMARY && why !== RUNTIME_SUMMARY && <span className="mt-0.5 line-clamp-2 block text-sm text-slate-600">{why}</span>}
          <span className="mt-0.5 block font-mono text-xs text-slate-500">
            {row.id}
            {row.mitreId && `, ${row.mitreId}`}
          </span>
        </span>
        <span className="pt-0.5 max-md:order-3 max-md:text-right">
          <SourceIndicator evidence={row} />
        </span>
        <ChevronRight className="mt-1 hidden h-4 w-4 text-slate-400 group-hover:text-blue-700 md:block" aria-hidden />
      </button>
    </li>
  );
}

export default function FindingsRegistryTable({
  bundle,
}: {
  bundle: InvestigationBundle;
  embedded?: boolean;
}) {
  const { openEvidence } = useInvestigationUI();
  const [search, setSearch] = useState('');
  const [sevFilter, setSevFilter] = useState<SeverityFilter>('all');
  const [srcFilter, setSrcFilter] = useState<SourceFilter>('all');
  const [limit, setLimit] = useState(PAGE);

  const rows = useMemo(
    () =>
      bundle.evidenceRecords
        .filter((r) => matchesSeverity(r, sevFilter) && matchesSource(r, srcFilter) && matchesSearch(r, search))
        .sort((a, b) => severityRank(a) - severityRank(b)),
    [bundle.evidenceRecords, sevFilter, srcFilter, search],
  );
  const shown = rows.slice(0, limit);

  return (
    <div className="rounded-xl border border-slate-200 bg-white">
      <EvidenceToolbar
        search={search}
        onSearchChange={setSearch}
        severityFilter={sevFilter}
        onSeverityChange={setSevFilter}
        sourceFilter={srcFilter}
        onSourceChange={setSrcFilter}
      />
      {rows.length === 0 ? (
        <p className="px-5 py-12 text-center text-slate-600">No records match. Clear the search or filters to see all of them.</p>
      ) : (
        <ul className="divide-y divide-slate-200">
          {shown.map((row) => (
            <Row key={row.id} row={row} onOpen={() => openEvidence(row.id)} />
          ))}
        </ul>
      )}
      {rows.length > 0 && (
        <div className="flex items-center justify-between gap-4 border-t border-slate-200 px-4 py-3 text-sm text-slate-600 sm:px-5">
          <span aria-live="polite">Showing {shown.length} of {rows.length}</span>
          {rows.length > shown.length && (
            <button
              type="button"
              onClick={() => setLimit((n) => n + PAGE)}
              className="h-9 rounded border border-slate-300 px-4 font-semibold text-slate-800 hover:border-slate-400"
            >
              Show more
            </button>
          )}
        </div>
      )}
    </div>
  );
}
