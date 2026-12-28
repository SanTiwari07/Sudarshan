import { Link } from 'react-router-dom';
import type { FraudCardData } from '../../types/case';
import { lookalike } from '../../lib/caseFacts';
import Panel from '../ui/Panel';

/** How closely the app copies a real bank app, on the three things that were measured. */
export default function LookalikePanel({ data }: { data: FraudCardData }) {
  const copy = lookalike(data);
  if (!copy) return null;
  const measures = [
    { label: 'Wording', value: copy.text },
    { label: 'Screen layout', value: copy.layout },
    { label: 'Colours', value: copy.colour },
  ];
  const shown = copy.matchedText.slice(0, 12);
  return (
    <Panel
      title={`Compared with the real ${copy.app}`}
      aside={
        <Link to={`/case/${data.sha256}/evidence?section=visual#impersonation`} className="text-sm font-medium text-blue-700 hover:underline">
          Open comparison
        </Link>
      }
    >
      <dl className="space-y-3">
        {measures.map((m) => (
          <div key={m.label} className="grid grid-cols-[7.5rem_1fr_3rem] items-center gap-3">
            <dt className="text-sm text-slate-700">{m.label}</dt>
            <dd className="col-start-3 row-start-1 text-right text-sm font-semibold tabular-nums text-slate-900">{m.value}%</dd>
            <span className="col-start-2 row-start-1 h-2 bg-slate-100" aria-hidden>
              <span className="block h-full rounded-r-sm bg-blue-600" style={{ width: `${m.value}%` }} />
            </span>
          </div>
        ))}
      </dl>
      {shown.length > 0 && (
        <div className="mt-5">
          <p className="text-sm font-semibold text-slate-900">Text found in both apps</p>
          <p className="mt-1.5 text-sm leading-relaxed text-slate-600">
            {shown.map((t) => `“${t}”`).join(', ')}
            {copy.matchedText.length > shown.length && ` and ${copy.matchedText.length - shown.length} more`}
          </p>
        </div>
      )}
    </Panel>
  );
}
