import type { FraudCardData } from '../../types/case';
import { nextSteps } from '../../lib/caseFacts';
import { isInconclusive } from '../../lib/decision';
import Panel from '../ui/Panel';

export default function NextSteps({ data }: { data: FraudCardData }) {
  return (
    <Panel title="What to do next">
      <ol className="list-decimal space-y-2 pl-5 text-slate-800 marker:text-slate-500">
        {nextSteps(data, isInconclusive(data)).map((step) => (
          <li key={step} className="pl-1">{step}</li>
        ))}
      </ol>
    </Panel>
  );
}
