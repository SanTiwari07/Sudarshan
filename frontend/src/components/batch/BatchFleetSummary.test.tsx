import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { render, screen, waitFor } from '@testing-library/react';
import BatchFleetSummary from './BatchFleetSummary';

let batches: object[] = [];

const one = (fields: object) => ({ total_jobs: 2, completed_jobs: 2, failed_jobs: 0, ...fields });
const tile = (label: string | RegExp) => screen.getByText(label).previousElementSibling?.textContent;

describe('batch totals', () => {
  beforeEach(() => {
    vi.stubGlobal('fetch', vi.fn(async (url: string) => {
      const query = new URLSearchParams(url.split('?')[1]);
      const from = Number(query.get('offset'));
      const page = batches.slice(from, from + Number(query.get('limit')));
      return { ok: true, json: async () => ({ total: batches.length, batches: page }) };
    }));
  });
  afterEach(() => vi.unstubAllGlobals());

  it('shows how the finished apps were judged, and leaves unfinished ones out', async () => {
    batches = [
      one({ safe_count: 1, incomplete_count: 1 }),
      one({ total_jobs: 5, completed_jobs: 3, failed_jobs: 1, critical_count: 1, high_risk_count: 1, suspicious_count: 1 }),
    ];
    render(<BatchFleetSummary progress="" />);
    await screen.findByText('APKs scanned');
    expect(tile('APKs scanned')).toBe('5');
    for (const label of ['Critical', 'High risk', 'Suspicious', 'Safe', 'Incomplete']) expect(tile(label)).toBe('1');
    expect(tile(/Batches run/)).toBe('2');
  });

  it('counts batches past the first page', async () => {
    batches = Array.from({ length: 230 }, () => one({ safe_count: 2 }));
    render(<BatchFleetSummary progress="" />);
    await screen.findByText('Safe');
    expect(tile('Safe')).toBe('460');
  });

  it('reads the totals again when an app finishes', async () => {
    batches = [one({ completed_jobs: 1, safe_count: 1 })];
    const { rerender } = render(<BatchFleetSummary progress="a 1" />);
    await screen.findByText('Safe');
    batches = [one({ safe_count: 2 })];
    rerender(<BatchFleetSummary progress="a 2" />);
    await waitFor(() => expect(tile('Safe')).toBe('2'));
  });
});
