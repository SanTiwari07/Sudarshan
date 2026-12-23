import type { FraudCardData } from '../../types/case';
import { aiSummary, caseHeadline, lookalike } from '../../lib/caseFacts';
import { isInconclusive } from '../../lib/decision';
import { formatScore } from '../../lib/verdictCopy';
import { caseSeverity } from '../../theme/severity';
import DownloadReportButton from '../investigation/DownloadReportButton';
import RiskScale from './RiskScale';

/** What the app is, what the verdict is, and what that means. */
export default function VerdictHeader({ data }: { data: FraudCardData }) {
  const inconclusive = isInconclusive(data);
  const token = caseSeverity(data.risk_band, inconclusive);
  const VerdictIcon = token.icon;
  const named = data.app_name && data.app_name !== data.package_name;
  const copy = lookalike(data);
  const ai = aiSummary(data);

  return (
    <section className="rounded-xl border border-slate-200 bg-white">
      <div className="grid gap-x-10 gap-y-5 p-5 sm:p-7 md:grid-cols-[minmax(0,1fr)_auto]">
        <div className="min-w-0">
          <h1 className="break-words text-3xl font-semibold tracking-[-0.02em] text-slate-900">
            {named ? data.app_name : data.package_name}
          </h1>
          {named && <p className="mt-1 break-all font-mono text-sm text-slate-600">{data.package_name}</p>}
        </div>
        <div className="min-w-0 max-md:order-last">
          <p className="max-w-[56ch] text-xl leading-relaxed text-slate-900">{caseHeadline(data, inconclusive)}</p>
          {ai && (
            <p className="mt-3 max-w-[70ch] text-sm text-slate-600">
              <span className="font-semibold text-slate-800">AI summary, not part of the score:</span> {ai}
            </p>
          )}
          {data.sha256 && (
            <DownloadReportButton
              sha256={data.sha256}
              label="Download PDF report"
              className="mt-6 inline-flex h-11 items-center justify-center gap-2 rounded bg-blue-700 px-5 text-sm font-semibold text-white transition-colors hover:bg-blue-800 disabled:opacity-60"
            />
          )}
        </div>
        <div className="flex flex-col items-start gap-2 md:col-start-2 md:row-span-2 md:row-start-1 md:items-end">
          <p className="flex items-baseline gap-1.5 whitespace-nowrap">
            <span className="text-6xl font-semibold tracking-[-0.03em] tabular-nums text-slate-900">
              {inconclusive ? 'No score' : formatScore(data.final_risk_score)}
            </span>
            {!inconclusive && <span className="text-sm text-slate-500">out of 100</span>}
          </p>
          <p className={`inline-flex items-center gap-2 rounded px-3 py-1.5 font-semibold ${token.bg} ${token.fg}`}>
            <VerdictIcon className="h-5 w-5" aria-hidden />
            {copy && token.level === 'HIGH' ? 'High risk: bank look-alike' : token.label}
          </p>
        </div>
      </div>
      {!inconclusive && (
        <div className="border-t border-slate-200 px-5 pb-4 pt-3 sm:px-7">
          <RiskScale score={Number(data.final_risk_score) || 0} />
        </div>
      )}
    </section>
  );
}
