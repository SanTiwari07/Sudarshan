import type { FraudCardData } from '../types/case';
import AttackSequence from '../components/case/AttackSequence';
import FileFacts from '../components/case/FileFacts';
import LookalikePanel from '../components/case/LookalikePanel';
import NextSteps from '../components/case/NextSteps';
import SandboxRun from '../components/case/SandboxRun';
import ScoreBuild from '../components/case/ScoreBuild';
import VerdictHeader from '../components/case/VerdictHeader';
import VerdictReasons from '../components/case/VerdictReasons';

/**
 * The case page: verdict, then the evidence for it on the left, then what to do
 * and how the number was reached on the right.
 */
export default function FraudCard({ data }: { data: FraudCardData | null }) {
  if (!data) return null;
  return (
    <div className="w-full min-w-0 space-y-5">
      <VerdictHeader data={data} />
      <div className="grid grid-cols-1 items-start gap-5 lg:grid-cols-[minmax(0,1fr)_22rem] xl:grid-cols-[minmax(0,1fr)_24rem]">
        <div className="min-w-0 space-y-5">
          <VerdictReasons data={data} />
          <LookalikePanel data={data} />
          <SandboxRun data={data} />
          <AttackSequence data={data} />
        </div>
        <div className="min-w-0 space-y-5">
          <NextSteps data={data} />
          <ScoreBuild data={data} />
          <FileFacts data={data} />
        </div>
      </div>
    </div>
  );
}
