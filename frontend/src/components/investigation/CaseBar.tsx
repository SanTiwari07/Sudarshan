import type { ReactNode } from 'react';
import { Link, useLocation } from 'react-router-dom';
import type { FraudCardData } from '../../types/case';
import { isInconclusive } from '../../lib/decision';
import { formatScore } from '../../lib/verdictCopy';
import { caseSeverity } from '../../theme/severity';
import { CASE_SECTIONS, SECTION_LABELS, activeCaseSection, caseSectionPath } from '../../lib/caseRoutes';

function CaseTabs({ sha256 }: { sha256: string }) {
  const active = activeCaseSection(useLocation().pathname) ?? 'summary';
  return (
    <nav aria-label="Case sections" className="-mb-px flex min-w-0 gap-5 overflow-x-auto scrollbar-hidden sm:gap-7">
      {CASE_SECTIONS.map((section) => {
        const selected = section === active;
        return (
          <Link
            key={section}
            data-id={section}
            aria-current={selected ? 'page' : undefined}
            to={caseSectionPath(sha256, section)}
            title={SECTION_LABELS[section].hint}
            className={`flex h-12 items-center whitespace-nowrap border-b-[3px] text-sm font-semibold transition-colors ${
              selected
                ? 'border-saffron text-slate-900'
                : 'border-transparent text-slate-600 hover:border-slate-300 hover:text-slate-900'
            }`}
          >
            {SECTION_LABELS[section].label}
          </Link>
        );
      })}
    </nav>
  );
}

/** Which case this is, how it scored, and the way between its four pages. */
export function CaseBar({ data, aside }: { data: FraudCardData; aside?: ReactNode }) {
  const inconclusive = isInconclusive(data);
  const token = caseSeverity(data.risk_band, inconclusive);
  const onSummary = (activeCaseSection(useLocation().pathname) ?? 'summary') === 'summary';
  return (
    <div className="sticky -top-5 z-30 -mx-4 -mt-5 mb-6 flex items-center justify-between gap-4 border-b border-slate-200 bg-white px-4 sm:-top-6 sm:-mx-6 sm:-mt-6 sm:px-6 lg:-top-8 lg:-mx-8 lg:-mt-8 lg:px-8">
      <CaseTabs sha256={data.sha256} />
      <div className="flex shrink-0 items-center gap-4">
        {/* The case page says this in full a few pixels lower. */}
        {!onSummary && (
          <span className="hidden items-center gap-2 text-sm lg:flex">
            <span className="max-w-[16rem] truncate font-medium text-slate-900">{data.app_name || data.package_name}</span>
            <span className={`rounded-sm px-2 py-0.5 font-semibold ${token.bg} ${token.fg}`}>
              {token.label}
              {!inconclusive && <span className="ml-1.5 tabular-nums">{formatScore(data.final_risk_score)}</span>}
            </span>
          </span>
        )}
        {aside}
      </div>
    </div>
  );
}

export default CaseBar;
