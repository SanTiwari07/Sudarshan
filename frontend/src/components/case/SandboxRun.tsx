import { useEffect, useState } from 'react';
import { Link } from 'react-router-dom';
import type { FraudCardData } from '../../types/case';
import { useRuntimeScreenshots } from '../../hooks/useRuntimeScreenshots';
import { entryFilename, screenshotDescription, type ScreenshotManifestEntry } from '../../lib/screenshotManifest';
import { sandboxGaps } from '../../lib/caseFacts';
import { fetchScreenshotBlob } from '../../lib/screenshots';
import { ABSENCE_IS_NOT_BENIGN, describeTelemetry } from '../../lib/telemetryStatus';
import Panel from '../ui/Panel';

function Shot({ sha256, entry }: { sha256: string; entry: ScreenshotManifestEntry }) {
  const [src, setSrc] = useState<string | null>(null);
  const file = entryFilename(entry);
  useEffect(() => {
    let url: string | null = null;
    let live = true;
    void fetchScreenshotBlob(sha256, file).then((u) => {
      if (live) setSrc((url = u));
      else if (u) URL.revokeObjectURL(u);
    });
    return () => {
      live = false;
      if (url) URL.revokeObjectURL(url);
    };
  }, [sha256, file]);
  const caption = screenshotDescription(entry);
  return (
    <li className="w-36 shrink-0 sm:w-40">
      <Link to={`/case/${sha256}/evidence?section=visual`} className="block">
        <span className="block aspect-[9/19] overflow-hidden rounded border border-slate-300 bg-slate-100">
          {src && <img src={src} alt={caption} className="h-full w-full object-cover object-top" />}
        </span>
        <span className="mt-1.5 line-clamp-2 block text-xs text-slate-600">{caption}</span>
      </Link>
    </li>
  );
}

/** What happened when the app was run, including when nothing useful did. */
export default function SandboxRun({ data }: { data: FraudCardData }) {
  const { entries } = useRuntimeScreenshots(data.sha256, { sortOrder: 'timeline' });
  const dynamic = data.dynamic_analysis;
  const frs = data.frs_breakdown;
  const seen = data.execution_assertions;
  const telemetry = describeTelemetry(dynamic);
  const ran = Boolean(dynamic) && (frs?.dynamic_ran ?? seen?.dynamic_ran ?? dynamic?.available);

  if (!ran) {
    const why = telemetry.error || frs?.dynamic_exclusion_reason;
    return (
      <Panel title="Sandbox run">
        <p className="text-slate-700">The app was not run, so this verdict rests on the file alone.</p>
        {why && <p className="mt-2 text-sm text-slate-600">{why}</p>}
      </Panel>
    );
  }

  const conclusive = frs?.dynamic_conclusive ?? !seen?.incomplete_exercise;
  const events = telemetry.eventsReceived ?? seen?.threat_events_observed ?? 0;
  const status = !conclusive
    ? `${frs?.dynamic_exclusion_reason || 'The app did not get far enough to count towards the score.'} ${ABSENCE_IS_NOT_BENIGN}`
    : `The app was installed on a throwaway Android phone and used the way a customer would use it. ${sandboxGaps(data) ?? ''}`;
  const facts: [string, string | number][] = [
    ['Screens captured', entries.length || dynamic?.screenshots?.length || 0],
    ['Actions recorded', events],
    ['Network requests', dynamic?.network_logs_total ?? dynamic?.network_logs?.length ?? 0],
    ['Functions watched', telemetry.hooksInstalled ?? 'Not recorded'],
  ];

  return (
    <Panel
      title="Sandbox run"
      note={status}
      aside={
        <Link to={`/case/${data.sha256}/evidence?section=dynamic`} className="text-sm font-medium text-blue-700 hover:underline">
          All actions
        </Link>
      }
    >
      <dl className="grid grid-cols-2 gap-x-6 gap-y-4 sm:grid-cols-4">
        {facts.map(([label, value]) => (
          <div key={label}>
            <dt className="text-sm text-slate-600">{label}</dt>
            <dd className="mt-0.5 text-2xl font-semibold tabular-nums text-slate-900">{value}</dd>
          </div>
        ))}
      </dl>
      {entries.length > 0 && (
        <ul className="mt-6 flex gap-4 overflow-x-auto pb-1" aria-label="Screens captured in the sandbox">
          {entries.slice(0, 8).map((e) => (
            <Shot key={e.screenshot_id || entryFilename(e)} sha256={data.sha256} entry={e} />
          ))}
        </ul>
      )}
      {telemetry.encryptedTrafficInspected === false && (
        <p className="mt-4 text-sm text-slate-600">Encrypted traffic was recorded but not decrypted.</p>
      )}
    </Panel>
  );
}
