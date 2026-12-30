import type { FraudCardData } from '../../types/case';
import { useInvestigationUI } from '../../context/InvestigationUIContext';
import type { LedgerScope } from '../../types/investigation';
import { scoreNote } from '../../lib/caseFacts';
import { isInconclusive } from '../../lib/decision';
import { getAxesUsed } from '../../lib/scoreLedger';
import { formatScore } from '../../lib/verdictCopy';
import Panel from '../ui/Panel';

/** The sum behind the score, as a sum: each part, any fixed rule, and the total. */
export default function ScoreBuild({ data }: { data: FraudCardData }) {
  const { openLedger } = useInvestigationUI();
  const b = data.frs_breakdown;
  if (!b) return null;
  const weights = getAxesUsed(data);
  const parts: { scope: LedgerScope; key: string; label: string; value: number }[] = [
    { scope: 'stei', key: 'stei', label: 'What is in the file', value: b.stei ?? 0 },
    { scope: 'dynamic', key: 'dynamic', label: 'What it did when run', value: b.dynamic ?? 0 },
    { scope: 'correlation', key: 'correlation', label: 'Threat databases', value: b.correlation ?? 0 },
    { scope: 'banking', key: 'banking_impact', label: 'Impact on banks', value: b.banking_impact ?? 0 },
  ];
  const note = scoreNote(data);
  const raised = note ? data.final_risk_score - data.base_score : 0;
  return (
    <Panel
      title="How the score was built"
      aside={
        <button type="button" onClick={() => openLedger('full')} className="text-sm font-medium text-blue-700 hover:underline">
          Full working
        </button>
      }
    >
      <ul className="text-sm">
        {parts.map((p) => {
          const weight = weights[p.key] ?? 0;
          return (
          <li key={p.key} className="border-b border-slate-200">
            <button
              type="button"
              onClick={() => openLedger(p.scope)}
              className="flex w-full items-center justify-between gap-4 py-2.5 text-left text-slate-700 hover:text-blue-700"
            >
              <span>
                {p.label}
                <span className="block text-xs text-slate-500">
                  {weight > 0
                    ? `${p.value.toFixed(1)} of 100, counts for ${Math.round(weight * 100)}%`
                    : 'Not checked, so not counted'}
                </span>
              </span>
              <span className="font-medium tabular-nums text-slate-900">{weight > 0 ? (p.value * weight).toFixed(1) : ''}</span>
            </button>
          </li>
          );
        })}
        {raised > 0 && (
          <li className="flex items-center justify-between gap-4 border-b border-slate-200 py-2.5 text-slate-700">
            Raised by a fixed rule
            <span className="font-medium tabular-nums text-slate-900">+{raised.toFixed(1)}</span>
          </li>
        )}
        <li className="flex items-center justify-between gap-4 pt-3 text-base font-semibold text-slate-900">
          {isInconclusive(data) ? 'Total, not reliable enough to be a score' : 'Final score'}
          <span className="tabular-nums">{formatScore(data.final_risk_score)}</span>
        </li>
      </ul>
      {note && <p className="mt-3 text-sm text-slate-600">{note}</p>}
    </Panel>
  );
}
