import type { FraudCardData } from '../types/case';
import { caseSeverity } from '../theme/severity';
import { isInconclusive } from './decision';
import { loadPreferences } from './preferences';

/** Two short beeps when an analysis ends Critical, if the reader asked for them in Settings. */
export function alertIfCritical(result: FraudCardData): void {
  if (!loadPreferences().soundAlerts) return;
  if (caseSeverity(result.risk_band, isInconclusive(result)).level !== 'CRITICAL') return;
  try {
    const audio = new AudioContext();
    for (const start of [0, 0.25]) {
      const tone = audio.createOscillator();
      const volume = audio.createGain();
      tone.frequency.value = 880;
      volume.gain.value = 0.15;
      tone.connect(volume).connect(audio.destination);
      tone.start(audio.currentTime + start);
      tone.stop(audio.currentTime + start + 0.15);
      if (start > 0) tone.onended = () => void audio.close();
    }
  } catch {
    // No sound device must not stop the reader from seeing the result.
  }
}
