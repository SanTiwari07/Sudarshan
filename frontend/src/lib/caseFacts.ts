import type { FraudCardData } from '../types/case';

/**
 * What the pages may say about a case.
 *
 * Every sentence here is tied to a field the engine filled in. The case and
 * intelligence pages both read from this file, so they cannot disagree and
 * neither can claim a behaviour that was not recorded.
 */

export type EvidenceSection = 'static' | 'dynamic' | 'visual' | 'network';

export type CaseReason = {
  id: string;
  title: string;
  detail?: string;
  section: EvidenceSection;
  /** Whether it was read from the file or seen while the app ran. */
  basis: 'In the file' | 'While running' | 'Threat database';
};

export type Lookalike = {
  /** What the app copies, for example "BOI Mobile". */
  app: string;
  bank?: string;
  percent: number;
  matchedText: string[];
  text: number;
  layout: number;
  colour: number;
};

const percent = (n: number | undefined) => Math.round((n ?? 0) * 100);

export function lookalike(data: FraudCardData): Lookalike | null {
  const vide = data.vide;
  const match = vide?.vide_compare?.detected ? vide.vide_compare : null;
  if (!vide?.visual_impersonation_detected && !match) return null;
  const corpus = vide?.corpus_compare as
    | { bank?: string; scores?: { string_containment?: number; structural?: number; color?: number } }
    | undefined;
  return {
    app: vide?.visual_impersonation_institution || match?.institution_display || 'a bank app',
    bank: corpus?.bank,
    percent: percent(vide?.visual_impersonation_confidence ?? match?.confidence),
    matchedText: match?.matched_strings ?? [],
    text: percent(match?.scores?.string_jaccard ?? corpus?.scores?.string_containment),
    layout: percent(match?.scores?.tree_similarity ?? corpus?.scores?.structural),
    colour: percent(match?.scores?.color_match ?? corpus?.scores?.color),
  };
}

export function knownFamily(data: FraudCardData): string | null {
  const family = data.family_classification;
  return family && family !== 'Unknown' ? family : null;
}

/**
 * The engine sets one flag for reading, receiving or sending texts. An app that
 * can only send them must not be said to read them.
 */
export function readsTexts(data: FraudCardData): boolean {
  if (!data.has_sms_read_write) return false;
  const asked = (data.all_permissions ?? []).join(' ');
  return !asked.includes('SEND_SMS') || /(READ|RECEIVE)_SMS/.test(asked);
}

const list = (items: string[]) =>
  items.length < 2 ? items.join('') : `${items.slice(0, -1).join(', ')} and ${items[items.length - 1]}`;

function abilities(data: FraudCardData): string[] {
  const out: string[] = [];
  if (data.has_accessibility_abuse) out.push('control the screen through accessibility');
  if (data.has_sms_read_write) {
    out.push(readsTexts(data) ? 'read text messages, including one-time passwords' : 'send text messages');
  }
  if (data.has_system_alert_window) out.push('draw its own screens over other apps');
  return out;
}

/** The answer, in one or two sentences. */
export function caseHeadline(data: FraudCardData, inconclusive: boolean): string {
  const copy = lookalike(data);
  const family = knownFamily(data);
  const can = abilities(data);
  if (copy) {
    return `This app copies the screens of ${copy.app}. Unless the bank published it, treat it as a fake banking app and block it.`;
  }
  if (inconclusive) {
    return 'The analysis could not see enough of this app to give a reliable verdict. Do not treat it as safe.';
  }
  const band = (data.risk_band || '').toLowerCase();
  if (band.includes('critical') || band.includes('high')) {
    if (family) return `This app matches the ${family} malware family. Block it and check any device it is installed on.`;
    if (can.length) return `This app can ${list(can)}. Block it until an analyst has reviewed it.`;
    return 'This app scored high enough to block. Review the evidence below before allowing it.';
  }
  if (band.includes('suspicious')) {
    return can.length
      ? `This app can ${list(can)}. That may be legitimate, so review it before trusting it.`
      : 'Some of what this app does needs a closer look. Review the evidence before trusting it.';
  }
  if (band.includes('safe')) return 'Nothing in this analysis points to banking malware.';
  return 'This app has been scored. The evidence is below.';
}

/** Why the verdict is what it is, strongest first. */
export function caseReasons(data: FraudCardData): CaseReason[] {
  const out: CaseReason[] = [];
  const copy = lookalike(data);
  const family = knownFamily(data);
  const stages = (data.fraud_workflow?.stages ?? []).filter(
    (s) => !(s as { is_precondition?: boolean }).is_precondition,
  );

  if (copy) {
    out.push({
      id: 'lookalike',
      title: `Copies the screens of ${copy.app}`,
      detail: `${copy.percent}% match overall: wording ${copy.text}%, layout ${copy.layout}%, colours ${copy.colour}%.`,
      section: 'visual',
      basis: 'In the file',
    });
  }
  if (family) {
    out.push({
      id: 'family',
      title: `Matches the ${family} malware family`,
      detail: data.technical_view?.matched_rule,
      section: 'static',
      basis: 'In the file',
    });
  }
  const detections = data.threat_correlation?.sha256_detections ?? 0;
  if (detections > 0) {
    out.push({
      id: 'detections',
      title: `${detections} of ${data.threat_correlation?.sha256_total ?? 0} antivirus engines flag this file`,
      section: 'static',
      basis: 'Threat database',
    });
  }
  if (data.has_accessibility_abuse) {
    out.push({
      id: 'accessibility',
      title: 'Asks for accessibility control',
      detail: 'This lets an app read the screen and press buttons for the user.',
      section: 'static',
      basis: 'In the file',
    });
  }
  if (data.has_sms_read_write) {
    out.push({
      id: 'sms',
      title: readsTexts(data) ? 'Asks to read text messages' : 'Asks to send text messages',
      detail: readsTexts(data)
        ? 'Bank one-time passwords arrive by text message.'
        : 'Texts can be sent without the user, at their cost.',
      section: 'static',
      basis: 'In the file',
    });
  }
  if (data.has_system_alert_window) {
    out.push({
      id: 'overlay',
      title: 'Asks to draw over other apps',
      detail: 'This is how a fake login screen is placed on top of a real bank app.',
      section: 'static',
      basis: 'In the file',
    });
  }
  if (data.targets_indian_banks) {
    out.push({
      id: 'banks',
      title: 'Contains the names of Indian banking apps',
      section: 'static',
      basis: 'In the file',
    });
  }
  if (data.frs_breakdown?.concealed_payload) {
    out.push({
      id: 'concealed',
      title: 'Hides code inside the file',
      detail: 'The hidden part cannot be read until the app unpacks it.',
      section: 'static',
      basis: 'In the file',
    });
  }
  for (const stage of stages) {
    if (/network (connection|communication)/i.test(stage.label)) continue;
    out.push({
      id: `stage-${stage.label}`,
      title: stage.label,
      detail: stage.description,
      section: 'dynamic',
      basis: 'While running',
    });
  }
  return out;
}

/** Warning signs that were looked for and are absent from this case. */
export function notFound(data: FraudCardData): string[] {
  const out: string[] = [];
  if (!data.has_accessibility_abuse) out.push('accessibility control');
  if (!data.has_sms_read_write) out.push('text message access');
  if (!data.has_system_alert_window) out.push('drawing over other apps');
  if (!knownFamily(data)) out.push('a known malware family');
  if (data.frs_breakdown && !data.frs_breakdown.concealed_payload) out.push('hidden code');
  return out;
}

/** Why the final score differs from the plain sum of its parts. */
export function scoreNote(data: FraudCardData): string | null {
  const total = data.final_risk_score;
  const base = data.base_score;
  if (!Number.isFinite(total) || !Number.isFinite(base) || total - base < 1) return null;
  const copy = lookalike(data);
  // That rule raises a score to 75 at most. Anything higher came from other rules.
  if (copy && total > 60 && total <= 75) {
    return `The parts add up to ${base.toFixed(1)}. The score was raised to ${total.toFixed(0)} because a fixed rule treats any copy of a bank's app as high risk.`;
  }
  return `The parts add up to ${base.toFixed(1)}. Fixed rules raised the final score to ${total.toFixed(1)}.`;
}

/** The AI narrative, or nothing when the AI did not write one. */
export function aiSummary(data: FraudCardData, sentences = 2): string | null {
  const text = data.intelligence_report?.plain_english_narrative || data.executive_view?.plain_english_narrative || '';
  if (!text || /deterministic|bypass|api key|auth_failed|invalid_argument|providers? failed|quota/i.test(text)) return null;
  const parts = text.replace(/\s+/g, ' ').trim().match(/[^.!?]+[.!?]+/g);
  return parts ? parts.slice(0, sentences).join(' ').trim() : text.trim();
}

/** How much of the planned sandbox work was left undone, when some was. */
export function sandboxGaps(data: FraudCardData): string | null {
  const c = data.frs_breakdown?.dynamic_coverage;
  if (!c || c.dynamic_complete || !c.goals_total) return null;
  return `It fully covered ${c.goals_successful ?? 0} of ${c.goals_total} planned checks, so other behaviour may have been missed.`;
}

export type SourceState = { label: string; state: 'used' | 'partial' | 'not used'; detail: string };

/** What each part of the analysis contributed, including the parts that did not run. */
export function analysisSources(
  data: FraudCardData,
  providers: { name: string; status: string }[] = [],
): SourceState[] {
  const frs = data.frs_breakdown;
  const active = providers.filter((p) => p.status === 'active').map((p) => p.name);
  const aiUsed = aiSummary(data) !== null;
  return [
    { label: 'App file', state: 'used', detail: 'Permissions, code and text were read.' },
    frs?.dynamic_ran
      ? frs.dynamic_conclusive
        ? sandboxGaps(data)
          ? { label: 'Sandbox run', state: 'partial', detail: `The app was run, and what was seen counts towards the score. ${sandboxGaps(data)}` }
          : { label: 'Sandbox run', state: 'used', detail: 'The app was run and its behaviour counted towards the score.' }
        : { label: 'Sandbox run', state: 'partial', detail: 'The app ran, but not far enough to count towards the score.' }
      : { label: 'Sandbox run', state: 'not used', detail: 'The app was not run.' },
    data.vide?.available
      ? { label: 'Bank look-alike check', state: 'used', detail: 'Screens were compared with ten Indian bank apps.' }
      : { label: 'Bank look-alike check', state: 'not used', detail: 'Screens could not be compared.' },
    active.length
      ? { label: 'Threat databases', state: 'used', detail: `Checked ${list(active)}.` }
      : { label: 'Threat databases', state: 'not used', detail: 'No lookup keys are set up, so nothing was checked.' },
    aiUsed
      ? { label: 'AI explanation', state: 'used', detail: 'Wrote the summary. It never changes the score.' }
      : { label: 'AI explanation', state: 'not used', detail: 'No AI key is set up. The score does not need one.' },
  ];
}

/** What to do next, from the verdict and from what is still missing. */
export function nextSteps(data: FraudCardData, inconclusive: boolean): string[] {
  const out: string[] = [];
  const copy = lookalike(data);
  const band = (data.risk_band || '').toLowerCase();
  const block = band.includes('critical') || band.includes('high');
  if (block) out.push('Block this app on managed devices.');
  if (copy) {
    out.push(`Ask ${copy.bank || copy.app} whether they published this file.`);
    out.push('If they did not, report it to CERT-In and ask for it to be taken down.');
  }
  if (!band.includes('safe') && (readsTexts(data) || data.has_accessibility_abuse)) {
    out.push('Reset banking credentials on any device where it was installed.');
  }
  if (!data.frs_breakdown?.dynamic_ran) out.push('Run it in the sandbox to see what it does.');
  else if (inconclusive || !data.frs_breakdown.dynamic_conclusive) out.push('Run the sandbox again for longer.');
  if (!block && !inconclusive && band.includes('suspicious')) out.push('Have an analyst review it before anyone installs it.');
  if (!out.length) out.push('No action needed. Scan again if a new version is released.');
  return out;
}
