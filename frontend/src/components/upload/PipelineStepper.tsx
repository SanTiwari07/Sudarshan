import { Check, X } from 'lucide-react';
import type { StageStatus } from './pipelineStages';

/** The six stages of an analysis, in order. The same row reports progress while a case runs. */
export type PipelineStage = { title: string; description: string };

export default function PipelineStepper({
  stages,
  statusOf,
}: {
  stages: readonly PipelineStage[];
  /** Per-stage status. `undefined` renders the at-rest state. */
  statusOf: (index: number) => StageStatus | undefined;
}) {
  return (
    <ol className="grid grid-cols-2 gap-x-5 gap-y-5 sm:grid-cols-3 xl:grid-cols-6">
      {stages.map((stage, index) => {
        const status = statusOf(index);
        const rule =
          status === 'complete' || status === 'active' ? 'border-blue-600' : status === 'error' ? 'border-red-600' : 'border-slate-300';
        return (
          <li key={stage.title} aria-current={status === 'active' ? 'step' : undefined} className={`border-t-2 pt-2.5 ${rule}`}>
            <p className="flex items-center gap-1.5 text-sm font-semibold text-slate-900">
              {status === 'complete' ? (
                <Check className="h-4 w-4 text-blue-600" aria-label="Done" />
              ) : status === 'error' ? (
                <X className="h-4 w-4 text-red-600" aria-label="Failed" />
              ) : (
                <span className="tabular-nums text-slate-500">{index + 1}</span>
              )}
              {stage.title}
            </p>
            <p className="mt-0.5 text-xs text-slate-600">{status === 'active' ? 'Running now' : stage.description}</p>
          </li>
        );
      })}
    </ol>
  );
}
