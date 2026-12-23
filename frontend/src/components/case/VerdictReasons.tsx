import { ArrowRight } from 'lucide-react';
import { Link } from 'react-router-dom';
import type { FraudCardData } from '../../types/case';
import { caseReasons, notFound } from '../../lib/caseFacts';
import Panel from '../ui/Panel';

/** Each reason behind the verdict, linked to the evidence it came from. */
export default function VerdictReasons({ data }: { data: FraudCardData }) {
  const reasons = caseReasons(data);
  const absent = notFound(data);
  return (
    <Panel title="Why this verdict">
      {reasons.length > 0 ? (
        <ul className="divide-y divide-slate-200 border-y border-slate-200">
          {reasons.map((r) => (
            <li key={r.id}>
              <Link
                to={`/case/${data.sha256}/evidence?section=${r.section}`}
                className="group flex items-start justify-between gap-4 py-3.5"
              >
                <span className="min-w-0">
                  <span className="block font-semibold text-slate-900 group-hover:text-blue-700">{r.title}</span>
                  {r.detail && <span className="mt-0.5 block text-sm text-slate-600">{r.detail}</span>}
                </span>
                <span className="mt-0.5 flex shrink-0 items-center gap-1.5 whitespace-nowrap text-xs text-slate-600">
                  {r.basis}
                  <ArrowRight className="h-3.5 w-3.5 transition-transform group-hover:translate-x-0.5" aria-hidden />
                </span>
              </Link>
            </li>
          ))}
        </ul>
      ) : (
        <p className="text-slate-700">No warning signs were recorded for this app.</p>
      )}
      {absent.length > 0 && (
        <p className="mt-4 text-sm text-slate-600">
          <span className="font-semibold text-slate-800">Checked and not found:</span> {absent.join(', ')}.
        </p>
      )}
    </Panel>
  );
}
