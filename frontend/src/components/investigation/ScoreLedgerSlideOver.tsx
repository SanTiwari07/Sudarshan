import type { FraudCardData } from '../../types/case';
import type { InvestigationBundle, LedgerScope } from '../../types/investigation';
import { useInvestigationUI } from '../../context/InvestigationUIContext';
import { scoreNote } from '../../lib/caseFacts';
import { isInconclusive } from '../../lib/decision';
import { getAxesUsed, getSteiWeights } from '../../lib/scoreLedger';
import { formatScore } from '../../lib/verdictCopy';
import { exportLedgerCSV } from '../../utils/derive';
import DrawerShell from '../ui/DrawerShell';

type PartKey = 'stei' | 'dynamic' | 'correlation' | 'banking_impact';

const PARTS: { key: PartKey; scope: LedgerScope; label: string; skipped: string }[] = [
  { key: 'stei', scope: 'stei', label: 'What is in the file', skipped: 'The file could not be read, so this part was left out.' },
  {
    key: 'dynamic',
    scope: 'dynamic',
    label: 'What it did when run',
    skipped: 'The app was not run far enough to judge, so this part was left out. That is not a sign the app is safe.',
  },
  {
    key: 'correlation',
    scope: 'correlation',
    label: 'Threat databases',
    skipped: 'Threat databases gave too little to judge by, so this part was left out. That is not a sign the app is safe.',
  },
  { key: 'banking_impact', scope: 'banking', label: 'Impact on banks', skipped: 'This part was left out.' },
];

const FILE_CHECKS: { key: 'ct' | 'bt' | 'pr' | 'ob' | 'ir'; label: string }[] = [
  { key: 'ct', label: 'Can steal login details' },
  { key: 'bt', label: 'Aimed at bank customers' },
  { key: 'pr', label: 'Risky permissions' },
  { key: 'ob', label: 'Hard-to-read code' },
  { key: 'ir', label: 'Suspicious servers' },
];

/**
 * The engine's own arithmetic, and nothing else.
 *
 * This used to share the final score out between likely-sounding causes, which
 * produced point values the engine never calculated. Every figure below is now
 * a field from the case, or a product of two of them.
 */
export default function ScoreLedgerSlideOver({ data, bundle }: { data: FraudCardData; bundle: InvestigationBundle }) {
  const { ledgerOpen, ledgerScope, openLedger, closeLedger, canGoBack } = useInvestigationUI();
  const b = data.frs_breakdown;
  if (!ledgerOpen) return null;

  const weights = getAxesUsed(data);
  const fileWeights = getSteiWeights(data);
  const recorded = data.risk_explanation?.component_evidence ?? {};
  const scoped = PARTS.filter((p) => p.scope === ledgerScope);
  const parts = scoped.length ? scoped : PARTS;
  const whole = parts.length === PARTS.length;
  const note = scoreNote(data);
  const raised = note ? data.final_risk_score - data.base_score : 0;

  return (
    <DrawerShell
      open
      onClose={closeLedger}
      onBack={canGoBack ? closeLedger : undefined}
      title={whole ? 'How the score was built' : parts[0].label}
      labelledById="score-ledger-title"
      subtitle="These numbers come from the scoring engine. The AI cannot change them."
      footer={
        <button
          type="button"
          onClick={() => exportLedgerCSV(data, bundle.ledgerLines)}
          className="text-sm font-medium text-blue-700 hover:underline"
        >
          Download as a spreadsheet
        </button>
      }
    >
      {!b ? (
        <p className="text-sm text-slate-700">The engine did not save its working for this case.</p>
      ) : (
        <div className="space-y-8 text-sm">
          {parts.map((part) => {
            const weight = weights[part.key] ?? 0;
            const counted = weight > 0 && !b.axes_excluded?.includes(part.key);
            const value = b[part.key] ?? 0;
            const lines = recorded[part.key === 'banking_impact' ? 'banking' : part.key] ?? [];
            return (
              <section key={part.key}>
                <header className="flex items-baseline justify-between gap-4 border-b border-slate-300 pb-2">
                  <h3 className="text-base font-semibold text-slate-900">{part.label}</h3>
                  <span className="font-semibold tabular-nums text-slate-900">
                    {counted ? (value * weight).toFixed(1) : 'Not counted'}
                  </span>
                </header>
                <p className="mt-2 text-slate-600">
                  {counted
                    ? `Scored ${value.toFixed(1)} of 100 and counts for ${Math.round(weight * 100)}% of the total.`
                    : part.skipped}
                </p>
                {part.key === 'stei' && counted && (
                  <table className="mt-3 w-full tabular-nums">
                    <thead className="text-left text-xs text-slate-500">
                      <tr>
                        <th className="py-1.5 font-medium">Check</th>
                        <th className="py-1.5 text-right font-medium">Score</th>
                        <th className="py-1.5 text-right font-medium">Weight</th>
                        <th className="py-1.5 text-right font-medium">Adds</th>
                      </tr>
                    </thead>
                    <tbody>
                      {FILE_CHECKS.map((c) => {
                        const blind = b.stei_axes_excluded?.includes(c.key);
                        const score = b.stei_axes?.[c.key] ?? 0;
                        const w = fileWeights[c.key] ?? 0;
                        return (
                          <tr key={c.key} className="border-t border-slate-200">
                            <td className="py-1.5 text-slate-700">{c.label}</td>
                            <td className="py-1.5 text-right">{blind ? 'Hidden' : score.toFixed(1)}</td>
                            <td className="py-1.5 text-right">{blind ? '' : `${Math.round(w * 100)}%`}</td>
                            <td className="py-1.5 text-right text-slate-900">{blind ? '' : (score * w).toFixed(1)}</td>
                          </tr>
                        );
                      })}
                    </tbody>
                  </table>
                )}
                {counted && lines.length > 0 && (
                  <>
                    <h4 className="mt-4 font-medium text-slate-900">What the engine recorded</h4>
                    <ul className="mt-1 list-disc space-y-1 pl-5 text-slate-700">
                      {lines.map((line) => (
                        <li key={line} className="break-words">{line.replace(/^\[[A-Z]\]\s*/, '')}</li>
                      ))}
                    </ul>
                  </>
                )}
              </section>
            );
          })}

          {whole ? (
            <section className="border-t-2 border-slate-900 pt-3">
              <dl className="space-y-2">
                <div className="flex justify-between gap-4 text-slate-700">
                  <dt>Parts added together</dt>
                  <dd className="tabular-nums">{data.base_score.toFixed(1)}</dd>
                </div>
                {raised > 0 && (
                  <div className="flex justify-between gap-4 text-slate-700">
                    <dt>Raised by a fixed rule</dt>
                    <dd className="tabular-nums">+{raised.toFixed(1)}</dd>
                  </div>
                )}
                <div className="flex justify-between gap-4 text-lg font-semibold text-slate-900">
                  <dt>{isInconclusive(data) ? 'Total, not reliable enough to be a score' : 'Final score'}</dt>
                  <dd className="tabular-nums">{formatScore(data.final_risk_score)}</dd>
                </div>
              </dl>
              {note && <p className="mt-3 text-slate-600">{note}</p>}
            </section>
          ) : (
            <button type="button" onClick={() => openLedger('full')} className="font-medium text-blue-700 hover:underline">
              See the whole sum
            </button>
          )}
        </div>
      )}
    </DrawerShell>
  );
}
