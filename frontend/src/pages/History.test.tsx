import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { fireEvent, render, screen, waitFor, within } from '@testing-library/react';
import { MemoryRouter } from 'react-router-dom';
import History from './History';

vi.mock('./Login', () => ({ getToken: () => 'token' }));
vi.mock('../context/AnalysisContext', () => ({ useAnalysis: () => ({ loadCaseByHash: vi.fn() }) }));

const row = (name: string, fields: object) => ({
  sha256: name.padEnd(64, '0'), app_name: name, package_name: `com.${name}`, family_classification: null,
  dynamic_available: true, created_at: '2026-12-30T00:00:00Z', inconclusive: false, ...fields,
});

const CASES = [
  row('bank', { final_risk_score: 34.91, risk_band: 'Suspicious', inconclusive: true }),
  row('calc', { final_risk_score: 25.7, risk_band: 'Safe' }),
];

/** The query of the newest request for the table; the tiles ask for one row each. */
let asked: URLSearchParams[] = [];
const last = () => asked[asked.length - 1];

describe('Cases', () => {
  beforeEach(() => {
    asked = [];
    vi.stubGlobal('fetch', vi.fn(async (url: string) => {
      const query = new URLSearchParams(url.split('?')[1]);
      if (query.get('limit') !== '1') asked.push(query);
      return { ok: true, status: 200, json: async () => ({ total: 40, limit: 15, offset: 0, cases: CASES }) };
    }));
  });
  afterEach(() => vi.unstubAllGlobals());

  const open = async () => {
    render(<MemoryRouter><History /></MemoryRouter>);
    await screen.findByText('calc');
  };

  it('asks the server to sort, turns the order round, and returns to page one', async () => {
    await open();
    fireEvent.click(screen.getByRole('button', { name: 'Next' }));
    await waitFor(() => expect(last().get('offset')).toBe('15'));

    fireEvent.click(screen.getByRole('button', { name: 'Risk score' }));
    await waitFor(() => expect(last().get('offset')).toBe('0'));
    expect([last().get('sort'), last().get('order')]).toEqual(['score', 'desc']);
    expect(screen.getByRole('columnheader', { name: 'Risk score' })).toHaveAttribute('aria-sort', 'descending');

    fireEvent.click(screen.getByRole('button', { name: 'Risk score' }));
    await waitFor(() => expect(last().get('order')).toBe('asc'));

    fireEvent.click(screen.getByRole('button', { name: 'Application' }));
    await waitFor(() => expect(last().get('sort')).toBe('application'));
    expect(last().get('order')).toBe('asc');
  });

  it('shows no score or band for a run that did not earn one', async () => {
    await open();
    const incomplete = within(screen.getByText('bank').closest('tr')!);
    expect(incomplete.getByText('Incomplete')).toBeInTheDocument();
    expect(incomplete.getByText('No score')).toBeInTheDocument();
    expect(incomplete.queryByText('34.9')).not.toBeInTheDocument();
    expect(incomplete.queryByText('Suspicious')).not.toBeInTheDocument();

    const scored = within(screen.getByText('calc').closest('tr')!);
    expect(scored.getByText('25.7')).toBeInTheDocument();
    expect(scored.getByText('Safe')).toBeInTheDocument();
  });
});
