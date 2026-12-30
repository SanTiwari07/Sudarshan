/** The reader's own choices from the Settings page, kept in this browser. */
export type Preferences = {
  soundAlerts: boolean;
};

const KEY = 'sudarshan.preferences';

const DEFAULTS: Preferences = { soundAlerts: false };

export function loadPreferences(): Preferences {
  try {
    const saved = JSON.parse(localStorage.getItem(KEY) ?? '{}') ?? {};
    return { soundAlerts: typeof saved.soundAlerts === 'boolean' ? saved.soundAlerts : DEFAULTS.soundAlerts };
  } catch {
    return { ...DEFAULTS };
  }
}

/** False when the browser refused to store them, so the page does not claim otherwise. */
export function savePreferences(preferences: Preferences): boolean {
  try {
    localStorage.setItem(KEY, JSON.stringify(preferences));
    return true;
  } catch {
    return false;
  }
}
