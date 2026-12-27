export const APP_NAME = 'Matrix Protector';
export const APP_TAGLINE = 'Private by design. Protected by default.';
export const VERSION = '1.0.0';
export const DEFAULT_PORT = 47831;
export const BIND_HOST = '127.0.0.1';

export const SETTING_KEYS = [
  'adTrackerBlocking',
  'popupBlocker',
  'fingerprintCloak',
  'clipboardGuard',
  'suspiciousSiteWarnings',
  'queryParamStrip',
  'referrerTrim'
];

export const DEFAULT_SETTINGS = Object.freeze({
  adTrackerBlocking: true,
  popupBlocker: true,
  fingerprintCloak: true,
  clipboardGuard: true,
  suspiciousSiteWarnings: true,
  queryParamStrip: true,
  referrerTrim: true
});
