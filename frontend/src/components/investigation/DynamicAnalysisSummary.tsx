import type { FraudCardData } from '../../types/case';
import { computeWeightedContribution, getAxesUsed } from '../../lib/scoreLedger';
import {
  resolveRuntimeDynamicStatus,
  runtimeStatusExplanation,
  runtimeStatusHeadline,
} from '../../lib/investigationRuntime';
import { useInvestigationUI } from '../../context/InvestigationUIContext';
import HelpTerm from './HelpTerm';

export default function DynamicAnalysisSummary({ data }: { data: FraudCardData }) {
  const { openLedger } = useInvestigationUI();
  const status = resolveRuntimeDynamicStatus(data);
  const frs = data.frs_breakdown;
  const dyn =
    (data.dynamic_result && typeof data.dynamic_result === 'object' && !Array.isArray(data.dynamic_result)
      ? data.dynamic_result
      : data.dynamic_analysis) || {};

  const bfci =
    typeof (dyn as { bfci?: number }).bfci === 'number'
      ? (dyn as { bfci: number }).bfci
      : frs?.dynamic ?? null;

  const axesUsed = getAxesUsed(data);
  const included = Boolean(frs?.dynamic_conclusive && !frs.axes_excluded?.includes('dynamic'));
  const contribution = included && bfci != null ? computeWeightedContribution('dynamic', bfci, axesUsed) : null;

  const exclusionReason =
    !included && frs?.dynamic_ran
      ? 'The run did not show enough to judge, so it was left out instead of being counted as zero.'
      : null;

  return (
    <div className="space-y-4 text-sm">
      <p className="max-w-[70ch] text-slate-700">
        {status === 'INCONCLUSIVE' ? 'Runtime behaviour could not be confirmed.' : runtimeStatusExplanation(status)}
      </p>

      <dl className="flex flex-wrap gap-x-12 gap-y-3">
        <div>
          <dt className="text-slate-500">Result</dt>
          <dd className="mt-0.5 font-medium text-slate-900">{runtimeStatusHeadline(status)}</dd>
        </div>
        {bfci != null && frs?.dynamic_ran && (
          <div>
            <dt className="text-slate-500">
              <HelpTerm term="BFCI">Behaviour score</HelpTerm>
            </dt>
            <dd className="mt-0.5 font-medium tabular-nums text-slate-900">{bfci.toFixed(1)} of 100</dd>
          </div>
        )}
        <div>
          <dt className="text-slate-500">Added to the final score</dt>
          <dd className="mt-0.5 font-medium tabular-nums text-slate-900">
            {included && contribution != null ? `${contribution.toFixed(1)} points` : 'Not counted'}
          </dd>
        </div>
      </dl>
      {exclusionReason && <p className="max-w-[70ch] text-slate-600">{exclusionReason}</p>}

      <button type="button" onClick={() => openLedger('dynamic')} className="font-medium text-blue-700 hover:underline">
        How this part was scored
      </button>

      {status === 'RUNNING' && <p className="text-slate-600">The sandbox is still running. Refresh to see new evidence.</p>}
    </div>
  );
}
