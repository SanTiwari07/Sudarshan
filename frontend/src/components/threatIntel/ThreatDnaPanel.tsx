import type { DnaObservation, DnaTrait } from '../../lib/threatIntelModel';
import Panel from '../ui/Panel';

const BEHAVIOUR_ORDER: {
  key: string;
  label: string;
  aliases: string[];
  explanation: string;
}[] = [
  {
    key: 'a11y',
    label: 'Accessibility control',
    aliases: ['Accessibility Abuse'],
    explanation: 'Lets an app read the screen and press buttons for the user.',
  },
  {
    key: 'cred',
    label: 'Stealing passwords',
    aliases: ['Credential Theft'],
    explanation: 'Captures what the user types into a login form.',
  },
  {
    key: 'sms',
    label: 'Reading text messages',
    aliases: ['SMS Interception'],
    explanation: 'One-time passwords arrive by text message.',
  },
  {
    key: 'overlay',
    label: 'Fake screens over other apps',
    aliases: ['Overlay Attack'],
    explanation: 'Places a copy of a login screen on top of the real one.',
  },
  {
    key: 'persist',
    label: 'Staying active in the background',
    aliases: ['Persistence'],
    explanation: 'Restarts itself or resists being removed.',
  },
  {
    key: 'remote',
    label: 'Remote control',
    aliases: ['Remote Access', 'Remote Communication'],
    explanation: 'Lets someone else run commands on the phone.',
  },
];

/** How the behaviour was established. Never a percentage: nobody measured one. */
const STATE: Record<DnaObservation, string> = {
  runtime_observed: 'Seen while running',
  statically_declared: 'Declared in the file',
  inferred: 'Indirect sign',
  not_observed: 'Not found',
};

export default function ThreatDnaPanel({ traits }: { traits: DnaTrait[] }) {
  return (
    <Panel title="Fraud behaviours" note="What banking malware usually does, and whether this app does it.">
      <ul className="divide-y divide-slate-200 border-t border-slate-200">
        {BEHAVIOUR_ORDER.map((b) => {
          const trait = traits.find((t) => b.aliases.some((a) => t.label.toLowerCase() === a.toLowerCase()));
          const observation = trait?.observation ?? 'not_observed';
          const found = observation !== 'not_observed';
          return (
            <li key={b.key} className="grid gap-x-6 gap-y-1 py-3 sm:grid-cols-[minmax(0,1fr)_11rem]">
              <div className="min-w-0">
                <p className="font-medium text-slate-900">{b.label}</p>
                <p className="text-sm text-slate-600">{found && trait?.rationale ? trait.rationale : b.explanation}</p>
              </div>
              <p className={`text-sm sm:text-right ${found ? 'font-semibold text-slate-900' : 'text-slate-500'}`}>{STATE[observation]}</p>
            </li>
          );
        })}
      </ul>
    </Panel>
  );
}
