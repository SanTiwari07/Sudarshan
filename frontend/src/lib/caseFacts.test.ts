import { describe, expect, it } from 'vitest';
import type { FraudCardData } from '../types/case';
import { analysisSources, caseHeadline, caseReasons, lookalike, nextSteps, notFound, scoreNote } from './caseFacts';

const base = {
  risk_band: 'Safe',
  final_risk_score: 12,
  base_score: 12,
  family_classification: 'Unknown',
  hardcoded_urls_ips: [],
  frs_breakdown: { dynamic_ran: true, dynamic_conclusive: true, concealed_payload: false },
} as unknown as FraudCardData;

const clone = {
  ...base,
  risk_band: 'High Risk',
  final_risk_score: 75,
  base_score: 11.48,
  vide: {
    available: true,
    visual_impersonation_detected: true,
    visual_impersonation_institution: 'BOI Mobile',
    visual_impersonation_confidence: 0.7878,
    vide_compare: { detected: true, scores: { string_jaccard: 0.7368, tree_similarity: 1, color_match: 0.5724 } },
    corpus_compare: { bank: 'Bank of India' },
  },
} as unknown as FraudCardData;

describe('caseFacts', () => {
  it('describes a copied bank app as a copy, not as malware behaviour', () => {
    expect(lookalike(clone)).toMatchObject({ app: 'BOI Mobile', bank: 'Bank of India', percent: 79, text: 74, layout: 100, colour: 57 });
    expect(caseHeadline(clone, false)).toContain('copies the screens of BOI Mobile');
    expect(caseReasons(clone).map((r) => r.id)).toEqual(['lookalike']);
    expect(nextSteps(clone, false).join(' ')).toContain('Ask Bank of India');
  });

  it('explains a score that was raised above the sum of its parts', () => {
    expect(scoreNote(clone)).toContain('raised to 75');
    expect(scoreNote(base)).toBeNull();
  });

  it('claims nothing for a clean app', () => {
    expect(caseReasons(base)).toEqual([]);
    expect(notFound(base)).toContain('text message access');
    expect(caseHeadline(base, false)).toBe('Nothing in this analysis points to banking malware.');
  });

  it('never calls an unfinished run safe', () => {
    expect(caseHeadline(base, true)).toContain('Do not treat it as safe');
  });

  it('does not present plain network traffic as a reason', () => {
    const data = { ...base, fraud_workflow: { stages: [{ label: 'C2 Network Communication', description: '' }] } } as unknown as FraudCardData;
    expect(caseReasons(data)).toEqual([]);
  });

  it('reports checks that did not run as not used', () => {
    const states = Object.fromEntries(analysisSources(clone, [{ name: 'VirusTotal', status: 'missing_key' }]).map((s) => [s.label, s.state]));
    expect(states).toMatchObject({ 'Sandbox run': 'used', 'Threat databases': 'not used', 'AI explanation': 'not used' });
  });
});
