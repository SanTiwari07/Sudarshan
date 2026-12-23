import { formatScore } from '../../lib/verdictCopy';

/** The engine's four bands. Same limits as `risk_engine.py`. */
const BANDS = [
  { name: 'Safe', from: 0, to: 30, range: '0–30', on: 'bg-emerald-600', off: 'bg-emerald-100' },
  { name: 'Suspicious', from: 30, to: 60, range: '31–60', on: 'bg-violet-600', off: 'bg-violet-100' },
  { name: 'High risk', from: 60, to: 89, range: '61–89', on: 'bg-orange-500', off: 'bg-orange-100' },
  { name: 'Critical', from: 89, to: 100, range: '90+', on: 'bg-red-600', off: 'bg-red-100' },
] as const;

/** Where the score sits between 0 and 100, with every band named. */
export default function RiskScale({ score }: { score: number }) {
  const at = Math.max(0, Math.min(100, score));
  const active = BANDS.find((b) => at <= b.to) ?? BANDS[3];
  return (
    <div role="img" aria-label={`Risk score ${formatScore(score)} out of 100, in the ${active.name} band`}>
      <div className="relative pt-3">
        <span
          className="absolute top-0 h-0 w-0 -translate-x-1/2 border-x-[6px] border-t-[8px] border-x-transparent border-t-slate-900"
          style={{ left: `${at}%` }}
        />
        <div className="flex gap-0.5">
          {BANDS.map((b) => (
            <span key={b.name} className={`h-2.5 ${b === active ? b.on : b.off}`} style={{ width: `${b.to - b.from}%` }} />
          ))}
        </div>
      </div>
      <div className="mt-1.5 flex gap-0.5 text-xs">
        {BANDS.map((b) => (
          <span
            key={b.name}
            style={{ width: `${b.to - b.from}%` }}
            className={`whitespace-nowrap ${b === active ? 'font-semibold text-slate-900' : 'text-slate-500'}`}
          >
            <span className={b === active ? '' : 'max-sm:sr-only'}>{b.name}</span>
            <span className="ml-1.5 tabular-nums max-sm:hidden">{b.range}</span>
          </span>
        ))}
      </div>
    </div>
  );
}
