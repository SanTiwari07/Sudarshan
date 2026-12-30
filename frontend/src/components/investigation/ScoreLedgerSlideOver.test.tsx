import { describe, expect, it } from 'vitest';
import { render, screen } from '@testing-library/react';
import { MemoryRouter } from 'react-router-dom';
import { InvestigationUIProvider } from '../../context/InvestigationUIContext';
import type { FraudCardData } from '../../types/case';
import type { InvestigationBundle } from '../../types/investigation';
import ScoreLedgerSlideOver from './ScoreLedgerSlideOver';

/** The engine's real output for the harmless BOI look-alike in this repo. */
const data = {
  sha256: 'a'.repeat(64),
  base_score: 10.54,
  final_risk_score: 75,
  risk_band: 'High Risk',
  family_classification: 'Unknown',
  obfuscation_score: 0.7,
  frs_breakdown: {
    stei: 14.85,
    dynamic: 2.06,
    correlation: 0,
    banking_impact: 20,
    axes_used: { stei: 0.312, dynamic: 0.437, banking_impact: 0.25 },
    axes_excluded: ['correlation'],
    dynamic_ran: true,
    dynamic_conclusive: true,
    stei_axes: { ct: 0, bt: 66.51, pr: 0, ob: 31, ir: 0 },
    stei_weights_used: { ct: 0.6, bt: 0.2, pr: 0.1, ob: 0.05, ir: 0.05 },
  },
} as unknown as FraudCardData;

const show = (scope: string, shown = data) =>
  render(
    <MemoryRouter initialEntries={[`/case/x?ledger=${scope}`]}>
      <InvestigationUIProvider>
        <ScoreLedgerSlideOver data={shown} bundle={{ ledgerLines: [] } as unknown as InvestigationBundle} />
      </InvestigationUIProvider>
    </MemoryRouter>,
  );

describe('score working', () => {
  it('shows parts that add up to the score the engine started from', () => {
    show('full');
    for (const points of ['4.6', '0.9', '5.0', '10.5', '+64.5']) {
      expect(screen.getByText(points)).toBeInTheDocument();
    }
    expect(screen.getByText('Not counted')).toBeInTheDocument();
  });

  it('does not call the total a score when the run did not earn one', () => {
    show('full', { ...data, verdict: 'INCOMPLETE_EXERCISE' });
    expect(screen.queryByText('Final score')).not.toBeInTheDocument();
    expect(screen.getByText('Total, not reliable enough to be a score')).toBeInTheDocument();
  });

  it('does not credit points to a cause the engine never scored', () => {
    const { container } = show('full');
    expect(container.textContent).not.toMatch(/intentionally hides|High Impact|Verified/);
    // The old drawer shared out all 75 points and gave 56 of them to this.
    expect(screen.queryByText('+56')).toBeNull();
  });

  it('opens on one part when asked for one part', () => {
    show('stei');
    expect(screen.getByRole('button', { name: 'See the whole sum' })).toBeInTheDocument();
    expect(screen.queryByText('Impact on banks')).toBeNull();
  });
});
