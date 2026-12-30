import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import type { FraudCardData } from '../types/case';
import { alertIfCritical } from './criticalAlert';
import { savePreferences } from './preferences';

const opened = vi.fn();
const result = (fields: object) => fields as unknown as FraudCardData;

describe('sound on a critical verdict', () => {
  beforeEach(() => {
    opened.mockReset();
    vi.stubGlobal('AudioContext', class {
      currentTime = 0;
      constructor() { opened(); }
      createOscillator() {
        return { frequency: {}, connect: (next: unknown) => next, start() {}, stop() {} };
      }
      createGain() { return { gain: {}, connect: () => undefined }; }
    });
    savePreferences({ autoExpandDrawers: true, soundAlerts: true });
  });
  afterEach(() => vi.unstubAllGlobals());

  it('plays for a critical result', () => {
    alertIfCritical(result({ risk_band: 'Critical' }));
    expect(opened).toHaveBeenCalledTimes(1);
  });

  it('is silent for any other result, and for a run with no verdict', () => {
    alertIfCritical(result({ risk_band: 'High Risk' }));
    alertIfCritical(result({ risk_band: 'Critical', verdict: 'INCOMPLETE_EXERCISE' }));
    expect(opened).not.toHaveBeenCalled();
  });

  it('is silent when switched off', () => {
    savePreferences({ autoExpandDrawers: true, soundAlerts: false });
    alertIfCritical(result({ risk_band: 'Critical' }));
    expect(opened).not.toHaveBeenCalled();
  });
});
