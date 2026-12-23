import { Search } from 'lucide-react';

export type SeverityFilter = 'all' | 'critical' | 'high' | 'medium' | 'low';
export type SourceFilter = 'all' | 'static' | 'dynamic' | 'intel' | 'vide';

const SEVERITY_OPTIONS: { id: SeverityFilter; label: string }[] = [
  { id: 'all', label: 'Any severity' },
  { id: 'critical', label: 'Critical' },
  { id: 'high', label: 'High' },
  { id: 'medium', label: 'Medium' },
  { id: 'low', label: 'Low' },
];

const SOURCE_OPTIONS: { id: SourceFilter; label: string }[] = [
  { id: 'all', label: 'Any source' },
  { id: 'static', label: 'In the file' },
  { id: 'dynamic', label: 'While running' },
  { id: 'intel', label: 'Threat database' },
  { id: 'vide', label: 'Look-alike check' },
];

const CONTROL = 'h-10 rounded border border-slate-300 bg-white text-sm text-slate-900';

export default function EvidenceToolbar({
  search,
  onSearchChange,
  severityFilter,
  onSeverityChange,
  sourceFilter,
  onSourceChange,
}: {
  search: string;
  onSearchChange: (v: string) => void;
  severityFilter: SeverityFilter;
  onSeverityChange: (v: SeverityFilter) => void;
  sourceFilter: SourceFilter;
  onSourceChange: (v: SourceFilter) => void;
}) {
  return (
    <div className="flex flex-col gap-3 border-b border-slate-200 p-4 sm:flex-row sm:px-5">
      <div className="relative min-w-0 flex-1">
        <Search className="absolute left-3 top-1/2 h-4 w-4 -translate-y-1/2 text-slate-500" aria-hidden />
        <input
          type="search"
          value={search}
          onChange={(e) => onSearchChange(e.target.value)}
          placeholder="Search records"
          className={`${CONTROL} w-full pl-9 pr-3 placeholder:text-slate-500`}
          aria-label="Search evidence records"
        />
      </div>
      <select
        aria-label="Filter by severity"
        value={severityFilter}
        onChange={(e) => onSeverityChange(e.target.value as SeverityFilter)}
        className={`${CONTROL} px-3`}
      >
        {SEVERITY_OPTIONS.map((o) => (
          <option key={o.id} value={o.id}>{o.label}</option>
        ))}
      </select>
      <select
        aria-label="Filter by source"
        value={sourceFilter}
        onChange={(e) => onSourceChange(e.target.value as SourceFilter)}
        className={`${CONTROL} px-3`}
      >
        {SOURCE_OPTIONS.map((o) => (
          <option key={o.id} value={o.id}>{o.label}</option>
        ))}
      </select>
    </div>
  );
}
