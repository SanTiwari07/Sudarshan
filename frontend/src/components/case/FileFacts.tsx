import type { FraudCardData } from '../../types/case';
import { knownFamily } from '../../lib/caseFacts';
import CopyButton from '../ui/CopyButton';
import Panel from '../ui/Panel';

export default function FileFacts({ data }: { data: FraudCardData }) {
  const analysed = data.created_at ? new Date(data.created_at) : null;
  const rows: [string, string | undefined][] = [
    ['Version', data.version_name],
    ['File size', data.apk_size],
    ['Permissions', `${data.all_permissions?.length ?? 0} requested`],
    ['Malware family', knownFamily(data) ?? 'None matched'],
    [
      'Analysed',
      analysed && !Number.isNaN(analysed.getTime())
        ? analysed.toLocaleString(undefined, { day: 'numeric', month: 'short', year: 'numeric', hour: '2-digit', minute: '2-digit' })
        : undefined,
    ],
  ];
  return (
    <Panel title="About this file">
      <dl className="divide-y divide-slate-200 text-sm">
        {rows
          .filter((r): r is [string, string] => Boolean(r[1]))
          .map(([label, value]) => (
            <div key={label} className="flex justify-between gap-4 py-2.5 first:pt-0">
              <dt className="text-slate-600">{label}</dt>
              <dd className="text-right font-medium text-slate-900">{value}</dd>
            </div>
          ))}
        <div className="pt-2.5">
          <dt className="flex items-center justify-between text-slate-600">
            Fingerprint (SHA-256)
            <CopyButton value={data.sha256} />
          </dt>
          <dd className="mt-1 break-all font-mono text-xs leading-relaxed text-slate-800">{data.sha256}</dd>
        </div>
      </dl>
    </Panel>
  );
}
