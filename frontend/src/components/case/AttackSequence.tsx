import type { FraudCardData } from '../../types/case';
import { useInvestigationUI } from '../../context/InvestigationUIContext';
import Panel from '../ui/Panel';

/** The order of events, shown only when the engine linked them into one attack. */
export default function AttackSequence({ data }: { data: FraudCardData }) {
  const { openWorkflowStage } = useInvestigationUI();
  const flow = data.fraud_workflow;
  if (!flow?.fraud_sequence_detected || !flow.stages.length) return null;
  const start = flow.stages[0].start_ms;
  return (
    <Panel title="Attack sequence" note="These actions happened in this order while the app ran.">
      <ol className="divide-y divide-slate-200 border-y border-slate-200">
        {flow.stages.map((stage, i) => (
          <li key={`${stage.label}-${i}`}>
            <button type="button" onClick={() => openWorkflowStage(i)} className="group flex w-full gap-4 py-3 text-left">
              <span className="w-14 shrink-0 pt-0.5 text-sm tabular-nums text-slate-500">
                {i === 0 ? 'Start' : `+${((stage.start_ms - start) / 1000).toFixed(1)} s`}
              </span>
              <span className="min-w-0">
                <span className="block font-semibold text-slate-900 group-hover:text-blue-700">{stage.label}</span>
                <span className="mt-0.5 block text-sm text-slate-600">{stage.description}</span>
              </span>
            </button>
          </li>
        ))}
      </ol>
    </Panel>
  );
}
