import type { ReactNode } from 'react';

/** One white surface with a plain heading. Panels are never nested. */
export default function Panel({
  title,
  note,
  aside,
  children,
  id,
  className = '',
}: {
  title: string;
  note?: ReactNode;
  aside?: ReactNode;
  children: ReactNode;
  id?: string;
  className?: string;
}) {
  return (
    <section id={id} className={`min-w-0 rounded-xl border border-slate-200 bg-white ${className}`}>
      <header className="flex flex-wrap items-start justify-between gap-x-4 gap-y-1 px-5 pb-3 pt-4 sm:px-6">
        <div className="min-w-0">
          <h2 className="text-lg font-semibold text-slate-900">{title}</h2>
          {note && <p className="mt-0.5 max-w-[65ch] text-sm text-slate-600">{note}</p>}
        </div>
        {aside}
      </header>
      <div className="px-5 pb-5 sm:px-6 sm:pb-6">{children}</div>
    </section>
  );
}
