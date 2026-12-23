import { useCallback, useRef, useState } from 'react';
import { UploadCloud, FileArchive, AlertCircle, X } from 'lucide-react';

const MAX_BYTES = 200 * 1024 * 1024;

type UploadDropZoneProps = {
  file: File | null;
  onFile: (file: File | null) => void;
  disabled: boolean;
  disabledMessage?: string;
};

function formatSize(bytes: number) {
  return bytes >= 1024 * 1024
    ? `${(bytes / (1024 * 1024)).toFixed(2)} MB`
    : `${Math.max(1, Math.round(bytes / 1024))} KB`;
}

export default function UploadDropZone({
  file,
  onFile,
  disabled,
  disabledMessage,
}: UploadDropZoneProps) {
  const [dragOver, setDragOver] = useState(false);
  const [localError, setLocalError] = useState<string | null>(null);
  const inputRef = useRef<HTMLInputElement>(null);

  const validate = useCallback((f: File) => {
    if (!f.name.toLowerCase().endsWith('.apk')) {
      return 'Only .apk packages are supported.';
    }
    if (f.size > MAX_BYTES) {
      return 'Maximum file size is 200 MB.';
    }
    return null;
  }, []);

  const acceptFile = useCallback(
    (f: File | null) => {
      if (!f) {
        onFile(null);
        return;
      }
      const err = validate(f);
      if (err) {
        setLocalError(err);
        return;
      }
      setLocalError(null);
      onFile(f);
    },
    [onFile, validate],
  );

  const onDrop = useCallback(
    (e: React.DragEvent) => {
      e.preventDefault();
      setDragOver(false);
      if (disabled) return;
      const f = e.dataTransfer.files?.[0];
      if (f) acceptFile(f);
    },
    [acceptFile, disabled],
  );

  return (
    <div className="space-y-3">
      <div
        role="button"
        tabIndex={disabled ? -1 : 0}
        aria-label="Drop APK file here or browse"
        aria-disabled={disabled}
        onClick={() => !disabled && inputRef.current?.click()}
        onKeyDown={(e) => {
          if (disabled) return;
          if (e.key === 'Enter' || e.key === ' ') {
            e.preventDefault();
            inputRef.current?.click();
          }
        }}
        onDragOver={(e) => {
          e.preventDefault();
          if (!disabled) setDragOver(true);
        }}
        onDragLeave={() => setDragOver(false)}
        onDrop={onDrop}
        className={`group relative rounded-lg border-2 border-dashed text-center transition-colors px-4 py-8 min-h-[220px] sm:min-h-[260px] flex flex-col justify-center items-center focus:outline-none focus-visible:ring-2 focus-visible:ring-blue-500 focus-visible:ring-offset-2 ${
          disabled
            ? 'opacity-60 cursor-not-allowed border-slate-200 bg-slate-50'
            : dragOver
              ? 'cursor-copy border-blue-500 bg-blue-50'
              : 'cursor-pointer border-slate-300 bg-slate-50/60 hover:border-blue-400 hover:bg-blue-50/40'
        }`}
      >
        <input
          ref={inputRef}
          type="file"
          accept=".apk,application/vnd.android.package-archive"
          className="sr-only"
          id="apk-upload-input"
          disabled={disabled}
          onChange={(e) => acceptFile(e.target.files?.[0] || null)}
        />
        <UploadCloud className="mb-3 h-10 w-10 stroke-[1.5] text-blue-600" aria-hidden />
        <p className="text-xl font-semibold text-slate-900">
          {dragOver ? 'Drop to upload' : 'Drop an APK here'}
        </p>
        <p className="mt-1 text-slate-600">
          or <span className="font-semibold text-blue-700 underline underline-offset-2">choose a file</span>, up to 200 MB
        </p>
      </div>

      {file && (
        <div className="flex items-center gap-3 rounded-xl border border-slate-200 bg-white p-3 pr-2">
          <span className="flex h-10 w-10 shrink-0 items-center justify-center rounded bg-blue-50 text-blue-700">
            <FileArchive className="h-5 w-5" aria-hidden />
          </span>
          <div className="min-w-0 flex-1">
            <p className="text-sm font-semibold text-slate-900 truncate" title={file.name}>
              {file.name}
            </p>
            <p className="text-sm text-slate-600">{formatSize(file.size)}, ready to analyse</p>
          </div>
          {!disabled && (
            <button
              type="button"
              onClick={() => acceptFile(null)}
              aria-label="Remove file"
              className="h-8 w-8 shrink-0 flex items-center justify-center rounded-lg text-slate-400 hover:text-slate-700 hover:bg-slate-100 transition-colors"
            >
              <X className="h-4 w-4" aria-hidden />
            </button>
          )}
        </div>
      )}

      {disabled && disabledMessage && (
        <p className="text-center text-xs text-amber-900/90 bg-amber-50 border border-amber-200/80 rounded-lg py-2 px-3">
          {disabledMessage}
        </p>
      )}

      {localError && (
        <div className="flex items-start gap-2 text-sm text-red-700 bg-red-50 border border-red-200 rounded-xl p-3">
          <AlertCircle className="h-4 w-4 shrink-0 mt-0.5" aria-hidden />
          {localError}
        </div>
      )}
    </div>
  );
}
