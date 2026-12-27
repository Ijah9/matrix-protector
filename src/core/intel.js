import { BUILTIN_BLOCKLIST, BUILTIN_DOMAINS } from '../data/builtin-blocklist.js';

const BUILTIN_SET = new Set(BUILTIN_DOMAINS);

export const BRAND_DOMAINS = Object.freeze({
  paypal: ['paypal.com', 'paypal.me'],
  apple: ['apple.com', 'icloud.com'],
  icloud: ['icloud.com', 'apple.com'],
  microsoft: ['microsoft.com', 'live.com', 'microsoftonline.com', 'office.com', 'office365.com'],
  outlook: ['outlook.com', 'live.com', 'microsoft.com'],
  office365: ['office365.com', 'office.com', 'microsoft.com'],
  amazon: ['amazon.com', 'amazon.co.uk', 'amazon.de', 'amazon.fr', 'amazon.ca', 'amazon.in', 'amazon.co.jp', 'amazon.com.au', 'amazon.es', 'amazon.it', 'amazon.nl', 'amazon.se', 'amazon.pl', 'amazon.sg', 'amazon.ae', 'amazon.com.br', 'amazon.com.mx'],
  netflix: ['netflix.com'],
  google: ['google.com', 'google.co.uk', 'google.ca', 'google.com.au', 'google.de', 'google.fr', 'google.co.in', 'google.co.jp', 'google.es', 'google.it', 'google.nl', 'google.se', 'google.pl', 'google.com.br', 'google.com.mx', 'googlemail.com'],
  gmail: ['gmail.com', 'google.com'],
  facebook: ['facebook.com', 'fb.com'],
  instagram: ['instagram.com'],
  whatsapp: ['whatsapp.com', 'wa.me'],
  binance: ['binance.com', 'binance.us'],
  coinbase: ['coinbase.com', 'coinbase.org'],
  metamask: ['metamask.io'],
  chase: ['chase.com'],
  wellsfargo: ['wellsfargo.com'],
  bankofamerica: ['bankofamerica.com'],
  hsbc: ['hsbc.com', 'hsbc.co.uk', 'hsbc.com.hk'],
  dhl: ['dhl.com', 'dhl.de'],
  fedex: ['fedex.com'],
  ups: ['ups.com'],
  usps: ['usps.com'],
  irs: ['irs.gov'],
  discord: ['discord.com', 'discord.gg', 'discordapp.com'],
  steam: ['steampowered.com', 'steamcommunity.com'],
  roblox: ['roblox.com'],
  github: ['github.com', 'githubusercontent.com', 'github.io'],
  dropbox: ['dropbox.com'],
  adobe: ['adobe.com']
});

const BRAND_TOKENS = Object.keys(BRAND_DOMAINS);
const HIGH_RISK_TLDS = new Set([
  'zip', 'mov', 'country', 'kim', 'work', 'click', 'link', 'gq', 'tk', 'ml', 'cf', 'ga',
  'buzz', 'cam', 'rest', 'monster', 'sbs', 'cfd', 'icu', 'cyou', 'bar', 'quest', 'lol',
  'autos', 'bond', 'xin', 'top'
]);
const SHORTENERS = new Set([
  'bit.ly', 'tinyurl.com', 't.co', 'goo.gl', 'rb.gy', 'shorturl.at', 'is.gd', 'ow.ly',
  'cutt.ly', 'rebrand.ly', 'buff.ly', 'bl.ink', 'tiny.cc', 'lnkd.in', 't.ly'
]);
const EXECUTABLE_EXTENSIONS = new Set([
  'exe', 'scr', 'msi', 'bat', 'cmd', 'com', 'pif', 'vbs', 'vbe', 'js', 'jse', 'wsf', 'wsh',
  'ps1', 'hta', 'apk', 'jar', 'lnk', 'iso', 'img', 'dmg', 'pkg', 'appimage', 'deb', 'rpm'
]);
const URGENCY_TERMS = [
  [/\b(login|signin|sign-in|log-in|verify|verification|validate)\b/i, 'sign-in lure'],
  [/\b(account|billing|invoice|payment|wallet|recovery|unlock|suspend(ed)?|confirm)\b/i, 'account or payment lure'],
  [/\b(password|passcode|seed[-_ ]?phrase|recovery[-_ ]?phrase|kyc|otp|2fa|mfa)\b/i, 'credential lure'],
  [/\b(prize|winner|reward|gift|claim|free|bonus|crypto|airdrop)\b/i, 'giveaway lure']
];

const OFFICIAL_CACHE = new Map();

export function isSubdomainOf(host, domain) {
  return host === domain || host.endsWith(`.${domain}`);
}

/** Normalize user input like "https://www.Example.com/path" to "example.com". */
export function normalizeDomain(input) {
  if (typeof input !== 'string') return '';
  const original = input.trim().toLowerCase();
  if (!original) return '';
  let value = original;
  if (!/^[a-z][a-z0-9+.-]*:\/\//.test(value)) value = `http://${value}`;
  let host;
  try {
    host = new URL(value).hostname.toLowerCase();
  } catch {
    return '';
  }
  host = host.replace(/\.$/, '');
  if (host.startsWith('www.')) host = host.slice(4);
  if (!host || host.length > 253) return '';
  if (isIpLiteral(host)) {
    // WHATWG URL accepts shorthand IPv4 forms ("42" -> 0.0.0.42, "127.1"). Only keep
    // full dotted quads or bracketed IPv6 so user input is never silently rewritten.
    const authority = original.replace(/^[a-z][a-z0-9+.-]*:\/\//, '').split(/[/?#]/, 1)[0].replace(/^.*@/, '');
    const rawHost = authority.startsWith('[') ? authority.slice(0, authority.indexOf(']') + 1) : authority.replace(/:\d*$/, '');
    const looksCanonical = /^\d{1,3}(?:\.\d{1,3}){3}$/.test(rawHost) || /^\[[0-9a-f:.]+\]$/.test(rawHost);
    return looksCanonical ? host : '';
  }
  if (host === 'localhost') return host;
  const labels = host.split('.');
  if (labels.length < 2) return '';
  if (!labels.every((label) => /^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$/.test(label))) return '';
  if (!/^[a-z]{2,63}$/.test(labels.at(-1)) && !/^xn--[a-z0-9-]+$/.test(labels.at(-1))) return '';
  return host;
}

export function isValidDomain(domain) {
  return Boolean(normalizeDomain(domain)) && normalizeDomain(domain) === domain;
}

export function isIpLiteral(host) {
  return /^\d{1,3}(\.\d{1,3}){3}$/.test(host) || (host.startsWith('[') && host.endsWith(']'));
}

export function extractHost(input) {
  const normalized = normalizeDomain(input);
  return normalized || '';
}

/** Convert loose user input ("example.com/login") to a URL we can parse. */
export function toCheckableUrl(input) {
  if (typeof input !== 'string') return null;
  let value = input.trim();
  if (!value) return null;
  if (!/^[a-z][a-z0-9+.-]*:/i.test(value)) value = `https://${value}`;
  try {
    const url = new URL(value);
    return url;
  } catch {
    return null;
  }
}

function isOfficialBrandHost(host, brand) {
  const allowed = BRAND_DOMAINS[brand] || [];
  return allowed.some((domain) => isSubdomainOf(host, domain));
}

function hasBrandToken(host, brand) {
  const parts = host.split(/[.\-_]/);
  return parts.includes(brand);
}

function isPrivateHost(host) {
  return host === 'localhost' || host.endsWith('.local') || host.endsWith('.internal') || host.endsWith('.lan');
}

/**
 * Classify a URL using only local heuristics and the local block lists.
 * No network requests are made. Returns a structured verdict for the bot,
 * dashboard and extension overlay.
 */
export function classifyUrl(input, options = {}) {
  const {
    userBlocklist = [],
    allowlist = [],
    builtinBlocklist = BUILTIN_BLOCKLIST
  } = options;

  const url = input instanceof URL ? input : toCheckableUrl(input);
  if (!url) {
    return {
      url: String(input ?? ''),
      host: '',
      risk: 'low',
      verdict: 'caution',
      score: 0,
      blockedBy: null,
      reasons: [{ code: 'invalid-url', label: 'Not a valid URL', detail: 'I could not parse that as a web address.', weight: 0 }],
      summary: 'That does not look like a valid web address.'
    };
  }

  const host = url.hostname.toLowerCase().replace(/\.$/, '');
  const reasons = [];
  const add = (code, label, detail, weight) => reasons.push({ code, label, detail, weight });

  if (url.protocol !== 'http:' && url.protocol !== 'https:') {
    add('unsafe-protocol', 'Unusual URL scheme', `Links using ${url.protocol} can run code or hide their destination.`, 55);
    return finalize(url, host, reasons, { blockedBy: null, verdict: 'dangerous' });
  }

  const normalizedHost = host.startsWith('www.') ? host.slice(4) : host;

  if (matchesDomainList(host, allowlist)) {
    return {
      url: url.href,
      host: normalizedHost,
      risk: 'none',
      verdict: 'allowed',
      score: 0,
      blockedBy: null,
      reasons: [{ code: 'allowlisted', label: 'On your allow list', detail: 'You chose to trust this domain.', weight: 0 }],
      summary: `${normalizedHost} is on your allow list.`
    };
  }

  const userBlocked = matchesDomainList(host, userBlocklist);
  if (userBlocked) {
    add('user-blocked', 'On your block list', 'You asked Matrix Protector to block this domain.', 100);
    return finalize(url, normalizedHost, reasons, { blockedBy: 'user', verdict: 'blocked' });
  }

  const builtinEntry = builtinBlocklist.find((entry) => isSubdomainOf(host, entry.domain));
  if (builtinEntry) {
    add('builtin-tracker', `Known ${builtinEntry.category.toLowerCase()} network`, 'This domain appears on the built-in tracker and ad-network list.', 45);
    return finalize(url, normalizedHost, reasons, { blockedBy: 'builtin', verdict: 'tracker' });
  }

  if (isPrivateHost(host)) {
    return {
      url: url.href,
      host: normalizedHost,
      risk: 'low',
      verdict: 'safe',
      score: 0,
      blockedBy: null,
      reasons: [],
      summary: `${normalizedHost} is a local network address. Local checks cannot vouch for what it serves.`
    };
  }

  if (url.username || url.password) {
    add('embedded-credentials', 'Credentials inside the link', 'A link with a username or password in front of the host can disguise where it really goes.', 45);
  }

  if (/^xn--/.test(host) || host.split('.').some((label) => label.startsWith('xn--'))) {
    add('punycode', 'Look-alike international characters', 'The host uses punycode (xn--), which can imitate a familiar brand with foreign characters.', 38);
  }

  if (isIpLiteral(host)) {
    add('ip-literal', 'Raw IP address instead of a name', 'Legitimate services rarely send you to a bare IP address, especially for sign-in or payment.', 22);
  }

  if (url.protocol === 'http:') {
    add('not-https', 'No HTTPS encryption', 'Traffic to this site is not encrypted in transit.', 10);
  }

  const labels = host.split('.');
  if (labels.length >= 6) {
    add('many-subdomains', 'Deeply nested subdomains', 'Many subdomains are often used to bury a recognizable brand name.', 14);
  }
  if ((host.match(/-/g) || []).length >= 4) {
    add('hyphen-heavy', 'Hyphen-heavy hostname', 'Long chains of hyphenated words are common in throwaway phishing domains.', 10);
  }

  const tld = labels.at(-1) || '';
  if (HIGH_RISK_TLDS.has(tld)) {
    add('risky-tld', `High-abuse ending (.${tld})`, 'This top-level domain is frequently used for spam and phishing. It is not proof of harm on its own.', 14);
  }

  const brandHits = [];
  for (const brand of BRAND_TOKENS) {
    if (hasBrandToken(host, brand) && !isOfficialBrandHost(host, brand)) {
      brandHits.push(brand);
    }
  }
  if (brandHits.length) {
    add('brand-impersonation', `Possible ${brandHits[0]} impersonation`, `The host contains “${brandHits[0]}” but is not an official ${brandHits[0]} domain.`, 42);
  }

  const pathAndQuery = `${url.pathname}${url.search}`;
  const matchedLures = [];
  for (const [pattern, label] of URGENCY_TERMS) {
    if (pattern.test(pathAndQuery) || pattern.test(host)) matchedLures.push(label);
  }
  if (matchedLures.length) {
    const weight = brandHits.length ? 20 : matchedLures.length >= 2 ? 18 : 11;
    add('urgency-language', 'Sign-in or urgency language', `The link uses ${[...new Set(matchedLures)].join(' and ')} wording.`, weight);
  }

  const shortener = [...SHORTENERS].find((domain) => isSubdomainOf(host, domain));
  if (shortener) {
    add('shortener', 'Shortened link hides its destination', 'You cannot tell where this goes until it redirects. Expand it before signing in or paying.', 10);
  }

  const pathname = url.pathname.toLowerCase();
  if (url.port && !['80', '443', ''].includes(url.port)) {
    add('unusual-port', `Unusual network port (${url.port})`, 'Services on non-standard ports are sometimes used to bypass web filters.', 8);
  }
  if (url.href.length > 180) {
    add('long-url', 'Unusually long URL', 'Very long addresses can hide the real destination or carry encoded tracking data.', 8);
  }
  if ((url.href.match(/%[0-9a-f]{2}/gi) || []).length >= 6) {
    add('encoded-url', 'Heavily encoded address', 'Lots of percent-encoding can obscure what a link contains.', 8);
  }
  const fileMatch = pathname.match(/\.([a-z0-9]{2,5})$/);
  if (fileMatch && EXECUTABLE_EXTENSIONS.has(fileMatch[1])) {
    add('executable-download', `Direct .${fileMatch[1]} download`, 'The URL points straight at an executable or installer. Only open files you expected from a source you trust.', 28);
  }

  const blockedBy = null;
  let verdict = 'safe';
  if (reasons.length === 0) {
    return {
      url: url.href,
      host: normalizedHost,
      risk: 'none',
      verdict: 'safe',
      score: 0,
      blockedBy,
      reasons: [],
      summary: `No local warning signs for ${normalizedHost}. That is not a guarantee — always check the address bar before signing in.`
    };
  }

  const result = finalize(url, normalizedHost, reasons, { blockedBy: null, verdict });
  if (result.score >= 45) result.verdict = 'dangerous';
  else if (result.score >= 22) result.verdict = 'caution';
  else result.verdict = 'low';
  result.summary = result.verdict === 'dangerous'
    ? `High-risk signs on ${normalizedHost}. Do not enter passwords, payment details or codes.`
    : result.verdict === 'caution'
      ? `Some warning signs on ${normalizedHost}. Verify the destination before sharing anything.`
      : `Only minor warning signs on ${normalizedHost}.`;
  return result;
}

function finalize(url, host, reasons, { blockedBy, verdict }) {
  const score = Math.min(100, reasons.reduce((sum, reason) => sum + (Number(reason.weight) || 0), 0));
  let risk = 'low';
  if (blockedBy === 'user' || score >= 45) risk = 'high';
  else if (blockedBy === 'builtin' || score >= 22) risk = 'medium';
  else if (score === 0) risk = 'none';
  return {
    url: url.href,
    host,
    risk,
    verdict,
    score,
    blockedBy,
    reasons,
    summary: ''
  };
}

export function matchesDomainList(host, domains) {
  if (!host || !Array.isArray(domains)) return false;
  return domains.some((domain) => typeof domain === 'string' && isSubdomainOf(host, domain.toLowerCase()));
}

export function builtinCategoryFor(host, builtinBlocklist = BUILTIN_BLOCKLIST) {
  const entry = builtinBlocklist.find((item) => isSubdomainOf(host, item.domain));
  return entry ? entry.category : null;
}

export function isBuiltinDomain(domain) {
  const normalized = normalizeDomain(domain);
  if (!normalized) return false;
  return BUILTIN_SET.has(normalized) || BUILTIN_BLOCKLIST.some((entry) => isSubdomainOf(normalized, entry.domain));
}
