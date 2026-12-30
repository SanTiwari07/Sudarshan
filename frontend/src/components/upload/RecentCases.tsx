import { useEffect, useState } from 'react';
import { useNavigate } from 'react-router-dom';
import { ArrowRight } from 'lucide-react';
import { API_BASE } from '../../config';
import { getToken } from '../../pages/Login';
import { useAnalysis } from '../../context/AnalysisContext';
import { formatScore } from '../../lib/verdictCopy';
import { caseSeverity } from '../../theme/severity';

type RecentCase = {
  sha256: string;
  package_name: string | null;
  app_name: string | null;
  final_risk_score: number | null;
  risk_band: string | null;
  inconclusive: boolean;
  created_at: string;
};

function timeAgo(iso: string) {
  const s = Math.max(0, (Date.now() - new Date(iso).getTime()) / 1000);
  if (s < 60) return 'just now';
  if (s < 3600) return `${Math.floor(s / 60)} min ago`;
  if (s < 86400) return `${Math.floor(s / 3600)} h ago`;
  return `${Math.floor(s / 86400)} d ago`;
}

/** The last few cases, so the landing page doubles as a way back into work. */
export default function RecentCases() {
  const navigate = useNavigate();
  const { loadCaseByHash } = useAnalysis();
  const [cases, setCases] = useState<RecentCase[] | null>(null);

  useEffect(() => {
    let cancelled = false;
    const token = getToken();
    if (!token) return;
    fetch(`${API_BASE}/cases?limit=6&offset=0`, { headers: { Authorization: `Bearer ${token}` } })
      .then((r) => (r.ok ? r.json() : Promise.reject(r.status)))
      .then((d) => { if (!cancelled) setCases(d.cases ?? []); })
      .catch(() => { if (!cancelled) setCases([]); });
    return () => { cancelled = true; };
  }, []);

  if (cases !== null && cases.length === 0) return null;

  return (
    <section aria-labelledby="recent-cases-heading">
      <div className="mb-3 flex items-center justify-between">
        <h2 id="recent-cases-heading" className="text-xl font-semibold text-slate-900">
          Recent cases
        </h2>
        <button
          type="button"
          onClick={() => navigate('/history')}
          className="inline-flex items-center gap-1.5 text-sm font-semibold text-blue-700 hover:underline"
        >
          All cases
          <ArrowRight className="h-4 w-4" aria-hidden />
        </button>
      </div>
      <ul className="divide-y divide-slate-200 rounded-xl border border-slate-200 bg-white">
        {(cases ?? Array.from({ length: 3 }, () => null)).map((c, i) => {
          if (!c) return <li key={i} className="h-16 animate-pulse bg-slate-50" />;
          const token = caseSeverity(c.risk_band, c.inconclusive);
          const Icon = token.icon;
          return (
            <li key={c.sha256}>
              <button
                type="button"
                onClick={async () => {
                  await loadCaseByHash(c.sha256);
                  navigate(`/history/${c.sha256}`);
                }}
                className="grid w-full grid-cols-[minmax(0,1fr)_auto] items-center gap-x-6 gap-y-1 px-5 py-3 text-left transition-colors hover:bg-slate-50 sm:grid-cols-[minmax(0,1fr)_7rem_9rem_3.5rem] sm:px-7"
              >
                <span className="min-w-0">
                  <span className="block truncate font-semibold text-slate-900">{c.app_name || c.package_name || 'Unnamed app'}</span>
                  <span className="block truncate font-mono text-xs text-slate-600">{c.package_name}</span>
                </span>
                <span className="hidden text-sm text-slate-600 sm:block">{timeAgo(c.created_at)}</span>
                <span className={`inline-flex items-center gap-1.5 text-sm font-semibold max-sm:order-last max-sm:col-span-2 ${token.fg}`}>
                  <Icon className="h-4 w-4 shrink-0" aria-hidden />
                  {token.label}
                </span>
                {c.inconclusive ? (
                  <span className="whitespace-nowrap text-right text-sm text-slate-600">No score</span>
                ) : (
                  <span className="text-right text-xl font-semibold tabular-nums text-slate-900">{formatScore(c.final_risk_score)}</span>
                )}
              </button>
            </li>
          );
        })}
      </ul>
    </section>
  );
}
