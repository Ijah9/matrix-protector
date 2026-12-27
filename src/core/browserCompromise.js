import fsp from 'node:fs/promises';
import os from 'node:os';
import path from 'node:path';

/** Platform-specific browser profile roots. */
function chromiumRoots(platform, home, env) {
  if (platform === 'darwin') {
    const base = path.join(home, 'Library', 'Application Support');
    return [
      ['Chrome', path.join(base, 'Google', 'Chrome')],
      ['Edge', path.join(base, 'Microsoft Edge')],
      ['Brave', path.join(base, 'BraveSoftware', 'Brave-Browser')],
      ['Chromium', path.join(base, 'Chromium')],
      ['Vivaldi', path.join(base, 'Vivaldi')],
      ['Arc', path.join(base, 'Arc', 'User Data')]
    ];
  }
  if (platform === 'linux') {
    const config = env.XDG_CONFIG_HOME || path.join(home, '.config');
    return [
      ['Chrome', path.join(config, 'google-chrome')],
      ['Chromium', path.join(config, 'chromium')],
      ['Edge', path.join(config, 'microsoft-edge')],
      ['Brave', path.join(config, 'BraveSoftware', 'Brave-Browser')],
      ['Vivaldi', path.join(config, 'vivaldi')]
    ];
  }
  if (platform === 'win32') {
    const local = env.LOCALAPPDATA || path.join(home, 'AppData', 'Local');
    return [
      ['Chrome', path.join(local, 'Google', 'Chrome', 'User Data')],
      ['Edge', path.join(local, 'Microsoft', 'Edge', 'User Data')],
      ['Brave', path.join(local, 'BraveSoftware', 'Brave-Browser', 'User Data')],
      ['Chromium', path.join(local, 'Chromium', 'User Data')]
    ];
  }
  return [];
}

function firefoxRoots(platform, home, env) {
  if (platform === 'darwin') return path.join(home, 'Library', 'Application Support', 'Firefox');
  if (platform === 'linux') return path.join(home, '.mozilla', 'firefox');
  if (platform === 'win32') return path.join(env.APPDATA || path.join(home, 'AppData', 'Roaming'), 'Mozilla', 'Firefox');
  return null;
}

/** Check for suspicious Chrome policies (enterprise/enrollment). */
async function checkChromePolicies(platform, home, env) {
  const results = [];
  for (const [browser, root] of chromiumRoots(platform, home, env)) {
    if (!(await fsp.access(root, { fpath: root }).then(() => true).catch(() => false))) continue;
    const configDir = path.join(root, 'Preferences');
    try {
      const prefs = JSON.parse(await fsp.readFile(configDir, 'utf8'));
      if (prefs.enrollment_info) {
        results.push({ browser, type: 'policy', label: 'Enterprise enrollment detected', severity: 'high' });
      }
      if (prefs.managed_by) {
        results.push({ browser, type: 'policy', label: 'Browser managed by organization: ' + prefs.managed_by, severity: 'high' });
      }
      if (prefs.cloud_extension_install) {
        results.push({ browser, type: 'policy', label: 'Cloud extension install enabled', severity: 'medium' });
      }
    } catch { /* prefs file may not exist */ }
  }
  return results;
}

/** Check for developer mode and sideloaded extensions. */
async function checkDeveloperMode(platform, home, env) {
  const results = [];
  for (const [browser, root] of chromiumRoots(platform, home, env)) {
    if (!(await fsp.access(root, { fpath: root }).then(() => true).catch(() => false))) continue;
    // Check Secure Preferences for developer mode
    const secPrefsPath = path.join(root, 'Secure Preferences');
    try {
      const secPrefs = JSON.parse(await fsp.readFile(secPrefsPath, 'utf8'));
      if (secPrefs.pem || secPrefs.devices) {
        results.push({ browser, type: 'sideload', label: 'Sideloaded extension capabilities detected', severity: 'high' });
      }
      if (secPrefs.enabled_labs_features && secPrefs.enabled_labs_features.includes('ext_dev_mode')) {
        results.push({ browser, type: 'devmode', label: 'Developer mode enabled', severity: 'medium' });
      }
    } catch { /* Secure Preferences may not exist */ }
  }
  return results;
}

/** Check for Firefox policies. */
async function checkFirefoxPolicies(platform, home, env) {
  const results = [];
  const base = firefoxRoots(platform, home, env);
  if (!base) return results;
  try {
    const entries = await fsp.readdir(base, { withFileTypes: true });
    for (const entry of entries) {
      if (!entry.isDirectory()) continue;
      const profPath = path.join(base, entry.name);
      const extensionsJson = path.join(profPath, 'extensions.json');
      try {
        const raw = await fsp.readFile(extensionsJson, 'utf8');
        const parsed = JSON.parse(raw);
        for (const addon of parsed.addons || []) {
          if (addon.userPermissions) {
            const perms = addon.userPermissions.permissions || [];
            if (perms.includes('<all_urls>') || perms.includes('*://*/*')) {
              results.push({ browser: 'Firefox', type: 'policy', label: 'Firefox extension with all-site permissions', severity: 'high' });
            }
          }
          if (addon.policies) {
            results.push({ browser: 'Firefox', type: 'policy', label: 'Firefox extension with policies', severity: 'high' });
          }
        }
      } catch { /* may not have extensions.json */ }
    }
  } catch { /* base dir may not exist */ }
  return results;
}

/** Build the browser compromise audit result. */
export function buildBrowserCompromiseReport({ platform, home, env } = {}) {
  const findings = [];
  findings.push(...checkChromePolicies(platform, home, env));
  findings.push(...checkDeveloperMode(platform, home, env));
  findings.push(...checkFirefoxPolicies(platform, home, env));

  const high = findings.filter((f) => f.severity === 'high').length;
  const medium = findings.filter((f) => f.severity === 'medium').length;
  const low = findings.filter((f) => f.severity === 'low').length;

  const status = high > 0 ? 'fail' : medium > 0 ? 'warn' : 'pass';
  const summary = `${high} high-risk${high > 0 ? '' : ''} ${medium} medium-risk${medium > 0 ? '' : ''} ${low} low-risk${low > 0 ? '' : ''} browser compromise indicators detected`;

  return {
    status,
    summary,
    detail: findings.length
      ? findings.map((f, i) => `${i + 1}. [${f.severity}] ${f.browser} — ${f.label}`).join('; ')
      : 'No browser compromise indicators detected',
    evidence: {
      findings,
      highCount: high,
      mediumCount: medium,
      lowCount: low
    }
  };
}