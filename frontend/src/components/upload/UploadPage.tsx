import { useState } from 'react';
import { AlertTriangle } from 'lucide-react';
import RecentCases from './RecentCases';
import UrlDiscoveryArea from '../discovery/UrlDiscoveryArea';
import UploadDropZone from './UploadDropZone';
import PipelineStepper, { type PipelineStage } from './PipelineStepper';
import CompletionScreen from './progress/CompletionScreen';
import { useAnalysisSession } from './useAnalysisSession';
import type { FraudCardData } from '../../types/case';
import { getToken } from '../../pages/Login';
import { API_BASE } from '../../config';
import type { StageStatus } from './pipelineStages';

type UploadPageProps = {
  onAnalysisComplete: (data: FraudCardData) => void;
};

const PIPELINE_OVERVIEW: readonly PipelineStage[] = [
  { title: 'Read the file', description: 'Permissions, code and text' },
  { title: 'Run it safely', description: 'On a throwaway Android phone' },
  { title: 'Check databases', description: 'Known files, sites and families' },
  { title: 'Score it', description: '0 to 100, by fixed rules' },
  { title: 'Explain it', description: 'Reasons and next steps' },
  { title: 'Save the case', description: 'With a PDF report' },
] as const;

export default function UploadPage({ onAnalysisComplete }: UploadPageProps) {
  const [mode, setMode] = useState<'apk' | 'url'>('apk');
  const [skipDynamic, setSkipDynamic] = useState(false);
  const session = useAnalysisSession(onAnalysisComplete);
  const { phase, file, setFile, error, smoothProgress, result, pipelineUi, isBusy, startAnalysis, reset } =
    session;

  if (phase === 'complete' && result) {
    return <CompletionScreen fileName={file?.name ?? result.app_name ?? 'APK'} />;
  }

  const getCardStatus = (cardIndex: number): StageStatus | undefined => {
    if (phase === 'idle' || phase === 'uploading') return undefined;
    if (phase === 'error') return 'error';
    if (phase === 'complete') return 'complete';
    
    const stageOrder = [
      ['QUEUED', 'VALIDATING', 'STATIC_ANALYSIS'],
      ['ANALYSIS_ENGINE', 'DYNAMIC_PREPARATION', 'DYNAMIC_ANALYSIS', 'EVIDENCE_PROCESSING'],
      ['THREAT_CORRELATION'],
      ['RISK_ASSESSMENT'],
      ['INTELLIGENCE_GENERATION'],
      ['REPORT_GENERATION', 'PERSISTING', 'COMPLETED']
    ];

    const rawStage = pipelineUi?.rawStage || 'QUEUED';
    let activeIndex = 0;
    for (let i = 0; i < stageOrder.length; i++) {
      if (stageOrder[i].includes(rawStage)) {
        activeIndex = i;
        break;
      }
    }
    
    if (cardIndex < activeIndex) return 'complete';
    if (cardIndex === activeIndex) return 'active';
    return 'pending';
  };

  const working = phase === 'uploading' || phase === 'analyzing';

  return (
    <div className="mx-auto w-full min-w-0 max-w-[1320px] space-y-8 pb-10">
      <header>
        <h1 className="text-3xl font-semibold tracking-[-0.02em] text-slate-900">Check an Android app</h1>
        <p className="mt-2 max-w-[62ch] text-slate-600">
          Upload an APK file. Sudarshan reads it, runs it on a throwaway phone, and tells you whether it looks like
          banking fraud and why.
        </p>
      </header>

      <section className="rounded-xl border border-slate-200 bg-white" aria-label="Start an analysis">
        {phase === 'idle' && (
          <div role="group" aria-label="Analysis source" className="flex gap-6 border-b border-slate-200 px-5 sm:px-7">
            {(['apk', 'url'] as const).map((m) => (
              <button
                key={m}
                type="button"
                onClick={() => setMode(m)}
                aria-pressed={mode === m}
                className={`-mb-px h-12 border-b-[3px] text-sm font-semibold transition-colors ${
                  mode === m ? 'border-saffron text-slate-900' : 'border-transparent text-slate-600 hover:text-slate-900'
                }`}
              >
                {m === 'apk' ? 'Upload a file' : 'Check a website'}
              </button>
            ))}
          </div>
        )}

        <div className="p-5 sm:p-7">
          {working ? (
            <div className="mx-auto max-w-xl py-8 sm:py-12">
              <h2 className="text-xl font-semibold text-slate-900">
                {phase === 'uploading' ? 'Uploading the file' : pipelineUi?.title || 'Analysing the app'}
              </h2>
              <p className="mt-1 break-all text-slate-600">
                {phase === 'uploading' ? file?.name : pipelineUi?.description || file?.name}
              </p>
              <div className="mt-5 flex items-center gap-4">
                <div className="h-2 flex-1 bg-slate-200" role="progressbar" aria-label="Progress" aria-valuenow={Math.round(smoothProgress)} aria-valuemin={0} aria-valuemax={100}>
                  <div className="h-full bg-blue-600 transition-[width] duration-300 ease-out" style={{ width: `${smoothProgress}%` }} />
                </div>
                <span className="w-12 text-right text-sm font-semibold tabular-nums text-slate-900">{Math.round(smoothProgress)}%</span>
              </div>
              <p className="mt-4 text-sm text-slate-600">
                Keep this tab open. A run on the test phone usually takes a few minutes.
              </p>
            </div>
          ) : mode === 'url' && phase === 'idle' ? (
            <UrlDiscoveryArea
              disabled={isBusy}
                onAnalyzeCandidate={async (candidateId, sessionId, filename) => {
                  try {
                    const token = import.meta.env.VITE_DEV_TOKEN || getToken();
                    const res = await fetch(`${API_BASE}/discovery/${sessionId}/analyze`, {
                      method: 'POST',
                      headers: {
                        'Content-Type': 'application/json',
                        ...(token ? { Authorization: `Bearer ${token}` } : {})
                      },
                      body: JSON.stringify({ candidate_id: candidateId })
                    });
                    if (!res.ok) {
                      const data = await res.json();
                      throw new Error(data.detail || 'Failed to queue analysis');
                    }
                    const data = await res.json();
                    session.startAnalysisFromJob(data.job_id, filename);
                  } catch (e: any) {
                    alert(e.message);
                  }
                }}
            />
          ) : (
            <>
              <UploadDropZone file={file} onFile={setFile} disabled={isBusy} />
              {phase === 'error' && error && (
                <div role="alert" className="mt-4 flex items-start justify-between gap-4 rounded border border-red-200 bg-red-50 p-4 text-red-800">
                  <div className="flex gap-3">
                    <AlertTriangle className="mt-0.5 h-5 w-5 shrink-0" aria-hidden />
                    <div>
                      <p className="font-semibold">The analysis failed</p>
                      <p className="mt-0.5 text-sm">{error}</p>
                    </div>
                  </div>
                  <button type="button" onClick={reset} className="h-9 shrink-0 rounded border border-red-300 bg-white px-3 text-sm font-semibold">
                    Try again
                  </button>
                </div>
              )}
              {phase === 'idle' && (
                <div className="mt-5 flex flex-col gap-4 sm:flex-row sm:items-center sm:justify-between">
                  <label className="flex cursor-pointer items-start gap-3">
                    <input
                      type="checkbox"
                      className="mt-1 h-4 w-4 shrink-0 accent-blue-700"
                      checked={skipDynamic}
                      onChange={(e) => setSkipDynamic(e.target.checked)}
                    />
                    <span>
                      <span className="block font-medium text-slate-900">Quick check only</span>
                      <span className="block text-sm text-slate-600">Reads the file without running it. Faster, but it can miss things.</span>
                    </span>
                  </label>
                  <button
                    type="button"
                    disabled={!file || isBusy}
                    onClick={() => void startAnalysis(skipDynamic)}
                    className="h-12 shrink-0 rounded bg-blue-700 px-8 font-semibold text-white transition-colors hover:bg-blue-800 disabled:cursor-not-allowed disabled:bg-slate-200 disabled:text-slate-600"
                  >
                    {skipDynamic ? 'Start quick check' : 'Start analysis'}
                  </button>
                </div>
              )}
            </>
          )}
        </div>

        <div className="border-t border-slate-200 px-5 py-5 sm:px-7">
          <h2 className="sr-only">{isBusy ? 'Analysis progress' : 'What happens after you upload'}</h2>
          <PipelineStepper stages={PIPELINE_OVERVIEW} statusOf={getCardStatus} />
        </div>
      </section>

      <RecentCases />
    </div>
  );
}
