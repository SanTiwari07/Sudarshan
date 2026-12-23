import { useEffect, useMemo, useState } from 'react';
import type { FraudCardData } from '../../types/case';
import type { InvestigationBundle } from '../../types/investigation';
import { useAnalysis } from '../../context/AnalysisContext';
import ScreenshotLightbox from './ScreenshotLightbox';
import ScreenshotDiagnosticsCard from './ScreenshotDiagnosticsCard';
import { fetchScreenshotBlob } from '../../lib/screenshots';
import {
  entryFilename,
  formatScreenshotTime,
  screenshotDescription,
  type ScreenshotManifestEntry,
} from '../../lib/screenshotManifest';
import { useRuntimeScreenshots } from '../../hooks/useRuntimeScreenshots';
import { visualFromEntry } from '../../lib/visualEvidence';
import {
  classifyScreenshotUxState,
  SCREENSHOT_STATE_COPY,
  type ScreenshotUxState,
} from '../../lib/investigationRuntime';
import { Loader2 } from 'lucide-react';

function ScreenshotTile({
  sha256,
  entry,
  title,
  mitre,
  evidenceId,
  onZoom,
}: {
  sha256: string;
  entry: ScreenshotManifestEntry;
  title: string;
  mitre?: string;
  evidenceId?: string;
  onZoom: () => void;
}) {
  const [src, setSrc] = useState<string | null>(null);
  const [loading, setLoading] = useState(true);
  const [failed, setFailed] = useState(false);

  useEffect(() => {
    let cancelled = false;
    let objectUrl: string | null = null;
    const file = entryFilename(entry);
    setLoading(true);
    setFailed(false);
    setSrc(null);

    if (!file) {
      setFailed(true);
      setLoading(false);
      return;
    }

    fetchScreenshotBlob(sha256, file).then((url) => {
      if (cancelled) {
        if (url) URL.revokeObjectURL(url);
        return;
      }
      if (url) {
        objectUrl = url;
        setSrc(url);
      } else {
        setFailed(true);
      }
      setLoading(false);
    });

    return () => {
      cancelled = true;
      if (objectUrl) URL.revokeObjectURL(objectUrl);
    };
  }, [sha256, entry]);

  const time = formatScreenshotTime(entry.timestamp_ms);
  const description = screenshotDescription(entry);

  if (failed) {
    return (
      <div className="rounded-xl border border-dashed border-amber-200 bg-amber-50/50 p-3 text-center text-[13px] text-amber-900">
        Could not load {screenshotDescription(entry)}
      </div>
    );
  }

  return (
    <button
      type="button"
      onClick={onZoom}
      disabled={!src && loading}
      className="group min-w-0 text-left focus-visible:outline-none disabled:opacity-70"
    >
      <div className="aspect-[9/20] w-full overflow-hidden rounded-lg border border-slate-300 bg-slate-50 relative group-hover:border-blue-600 group-focus-visible:ring-2 group-focus-visible:ring-blue-600">
        {loading && (
          <div className="absolute inset-0 animate-pulse bg-gradient-to-br from-slate-50 to-slate-100 flex items-center justify-center text-sm text-slate-500">
            Loading
          </div>
        )}
        {src && (
          <img
            src={src}
            alt={title}
            loading="lazy"
            className="h-full w-full object-cover object-top"
          />
        )}
      </div>
      <div className="mt-2 text-sm text-slate-800 line-clamp-2">{description}</div>
      <div className="text-xs tabular-nums text-slate-500">
        {[time, evidenceId, mitre].filter(Boolean).join(', ')}
      </div>
    </button>
  );
}

function CaptureProgress({ captured, expected }: { captured: number; expected: number }) {
  const pct = expected > 0 ? Math.min(100, (captured / expected) * 100) : 0;
  return (
    <div className="rounded-lg border border-blue-100 bg-blue-50/60 px-4 py-3 space-y-2">
      <div className="flex items-center gap-2 text-sm font-medium text-blue-900">
        <Loader2 className="h-4 w-4 animate-spin text-blue-600" />
        Capturing runtime screenshots…
      </div>
      <p className="text-xs text-blue-800">
        {captured}/{expected || '-'} screenshots collected
      </p>
      <div className="h-1.5 bg-blue-100 rounded-full overflow-hidden">
        <div className="h-full bg-blue-600 transition-all duration-500" style={{ width: `${pct}%` }} />
      </div>
    </div>
  );
}

function SkeletonRow({ count = 4 }: { count?: number }) {
  return (
    <div className="grid grid-cols-2 sm:grid-cols-4 gap-3">
      {Array.from({ length: count }).map((_, i) => (
        <div key={i} className="rounded-lg border border-slate-200 overflow-hidden animate-pulse">
          <div className="aspect-[9/16] max-h-[160px] bg-slate-100" />
          <div className="h-10 bg-slate-50" />
        </div>
      ))}
    </div>
  );
}

function EmptyScreenshotState({
  state,
  data,
  runtime,
  captured,
}: {
  state: ScreenshotUxState;
  data: FraudCardData;
  runtime: import('../../lib/screenshotManifest').RuntimeScreenshotMeta | null;
  captured: number;
}) {
  if (state === 'LOADING' || state === 'AVAILABLE') return null;
  const copy = SCREENSHOT_STATE_COPY[state];
  const showDiagnostics = state === 'CAPTURE_FAILED' || state === 'ARTIFACT_MISSING';

  return (
    <div className="space-y-3">
      <div className="rounded-md border border-slate-200 bg-slate-50/40 p-3.5">
        <p className="text-xs font-semibold text-slate-900">{copy.title}</p>
        <p className="text-xs text-slate-600 mt-1.5 leading-relaxed">{copy.body}</p>
      </div>
      {showDiagnostics && (
        <ScreenshotDiagnosticsCard data={data} runtime={runtime} captured={captured} uxState={state} />
      )}
      {state === 'RUNTIME_INCONCLUSIVE' || state === 'NO_UI_REACHED' ? (
        <ScreenshotDiagnosticsCard data={data} runtime={runtime} captured={captured} uxState={state} compact />
      ) : null}
    </div>
  );
}

export default function ScreenshotGallery({
  data,
  bundle,
}: {
  data: FraudCardData;
  bundle: InvestigationBundle | null;
}) {
  const { loading: caseLoading } = useAnalysis();
  const { entries, runtime, loading, error, capturing, expected, capturedCount } = useRuntimeScreenshots(
    data.sha256,
    {
      poll: caseLoading,
      sortOrder: 'newest',
    },
  );
  const [lightboxIndex, setLightboxIndex] = useState<number | null>(null);
  const [qualityFilter, setQualityFilter] = useState<string>('all');
  const [correlationFilter, setCorrelationFilter] = useState<string>('all');

  const visibleEntries = useMemo(() => {
    return entries.filter((e) => {
      const ve = visualFromEntry(e);
      if (qualityFilter !== 'all' && ve?.quality !== qualityFilter) return false;
      if (correlationFilter !== 'all' && ve?.correlation_status !== correlationFilter) return false;
      return true;
    });
  }, [entries, qualityFilter, correlationFilter]);

  const uxState = classifyScreenshotUxState({
    loading,
    apiError: error,
    entryCount: entries.length,
    runtime,
    data,
  });

  const evidenceByShot = new Map<string, { id: string; mitre?: string; title?: string }>();
  bundle?.evidenceRecords.forEach((e) => {
    if (!e.screenshotRef) return;
    evidenceByShot.set(e.screenshotRef, {
      id: e.id,
      mitre: e.mitreId,
      title: e.title,
    });
  });

  const activeEntry = lightboxIndex != null ? visibleEntries[lightboxIndex] : null;
  const showCaptureProgress =
    capturing && visibleEntries.length === 0 && (expected > 0 || caseLoading);

  return (
    <div id="runtime-screenshots">
      <div className="space-y-4">
        {entries.some((e) => visualFromEntry(e)) && (
          <div className="flex flex-wrap gap-2 text-sm">
            <select
              className="rounded border border-slate-300 bg-white px-2 py-1.5"
              value={qualityFilter}
              onChange={(e) => setQualityFilter(e.target.value)}
              aria-label="Filter by quality"
            >
              <option value="all">Any quality</option>
              <option value="A">A</option>
              <option value="B">B</option>
              <option value="C">C</option>
              <option value="D">D</option>
            </select>
            <select
              className="rounded border border-slate-300 bg-white px-2 py-1.5"
              value={correlationFilter}
              onChange={(e) => setCorrelationFilter(e.target.value)}
              aria-label="Filter by correlation"
            >
              <option value="all">Any link to evidence</option>
              <option value="causal">Caused by it</option>
              <option value="linked">Linked</option>
              <option value="temporal">Same moment</option>
              <option value="unresolved">No link found</option>
            </select>
          </div>
        )}
        {uxState === 'LOADING' && visibleEntries.length === 0 && <SkeletonRow />}

        {showCaptureProgress && <CaptureProgress captured={capturedCount} expected={expected} />}

        {uxState !== 'AVAILABLE' && uxState !== 'LOADING' && !showCaptureProgress && (
          <EmptyScreenshotState state={uxState} data={data} runtime={runtime} captured={capturedCount} />
        )}

        {visibleEntries.length > 0 && (
          <>
            <div className="grid grid-cols-2 sm:grid-cols-3 lg:grid-cols-4 xl:grid-cols-5 gap-x-5 gap-y-6">
              {visibleEntries.map((entry, index) => {
                const file = entryFilename(entry);
                const meta = evidenceByShot.get(file) || evidenceByShot.get(entry.screenshot_id || '');
                const title = meta?.title || screenshotDescription(entry);
                return (
                  <ScreenshotTile
                    key={entry.id || entry.screenshot_id || file || index}
                    sha256={data.sha256}
                    entry={entry}
                    title={title}
                    mitre={meta?.mitre}
                    evidenceId={meta?.id}
                    onZoom={() => setLightboxIndex(index)}
                  />
                );
              })}
            </div>
          </>
        )}

        {visibleEntries.length > 0 && capturing && (
          <p className="text-[13px] text-slate-500 flex items-center gap-1">
            <Loader2 className="h-3 w-3 animate-spin" />
            Listening for new captures… ({capturedCount}/{expected || '?'})
          </p>
        )}
      </div>
      {activeEntry && lightboxIndex != null && (
        <ScreenshotLightbox
          sha256={data.sha256}
          entries={visibleEntries}
          index={lightboxIndex}
          onClose={() => setLightboxIndex(null)}
          onIndexChange={setLightboxIndex}
        />
      )}
    </div>
  );
}
