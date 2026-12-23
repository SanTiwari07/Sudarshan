import { Check, CircleDashed, Minus } from 'lucide-react';
import type { FraudCardData } from '../../types/case';
import type { IntelApiPayload } from '../../lib/threatIntelModel';
import { analysisSources, caseHeadline, caseReasons, nextSteps, notFound } from '../../lib/caseFacts';
import { isInconclusive } from '../../lib/decision';
import Panel from '../ui/Panel';

const STATE = {
  used: { icon: Check, tone: 'text-emerald-700' },
  partial: { icon: CircleDashed, tone: 'text-amber-700' },
  'not used': { icon: Minus, tone: 'text-slate-500' },
} as const;

/** What the evidence supports, what to do about it, and which checks were behind it. */
export default function CaseAssessment({ data, intel }: { data: FraudCardData; intel: IntelApiPayload }) {
  const inconclusive = isInconclusive(data);
  const reasons = caseReasons(data);
  const absent = notFound(data);
  const sources = analysisSources(data, intel.sources_status);

  return (
    <div className="grid grid-cols-1 items-start gap-5 lg:grid-cols-12">
      <Panel title="Assessment" className="lg:col-span-7">
        <p className="max-w-[60ch] text-lg leading-relaxed text-slate-900">{caseHeadline(data, inconclusive)}</p>
        {reasons.length > 0 && (
          <ul className="mt-5 divide-y divide-slate-200 border-y border-slate-200">
            {reasons.map((r) => (
              <li key={r.id} className="py-3">
                <p className="font-semibold text-slate-900">{r.title}</p>
                {r.detail && <p className="mt-0.5 text-sm text-slate-600">{r.detail}</p>}
              </li>
            ))}
          </ul>
        )}
        {absent.length > 0 && (
          <p className="mt-4 text-sm text-slate-600">Checked and not found: {absent.join(', ')}.</p>
        )}
        <h3 className="mt-6 font-semibold text-slate-900">What to do next</h3>
        <ol className="mt-2 list-decimal space-y-1.5 pl-5 text-slate-700 marker:text-slate-500">
          {nextSteps(data, inconclusive).map((step) => (
            <li key={step} className="pl-1">{step}</li>
          ))}
        </ol>
      </Panel>

      <Panel title="Which checks ran" className="lg:col-span-5">
        <ul className="divide-y divide-slate-200">
          {sources.map((s) => {
            const { icon: Icon, tone } = STATE[s.state];
            return (
              <li key={s.label} className="flex gap-3 py-3 first:pt-0 last:pb-0">
                <Icon className={`mt-1 h-4 w-4 shrink-0 ${tone}`} aria-hidden />
                <div className="min-w-0">
                  <p className="font-semibold text-slate-900">
                    {s.label} <span className={`ml-1 text-sm font-medium ${tone}`}>{s.state}</span>
                  </p>
                  <p className="text-sm text-slate-600">{s.detail}</p>
                </div>
              </li>
            );
          })}
        </ul>
      </Panel>
    </div>
  );
}
