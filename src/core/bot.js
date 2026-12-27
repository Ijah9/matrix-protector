import { BUILTIN_BLOCKLIST } from '../data/builtin-blocklist.js';
import { normalizeDomain } from './intel.js';

const HELP_TEXT = [
  'I am Matrix, your local security bot. I run on this device and never call a cloud AI. Try:',
  '• “Scan my system” or “run a full scan”',
  '• “How protected am I?”',
  '• “Is paypal-secure-login.xyz safe?”',
  '• “Block ads.example.com” / “allow example.com”',
  '• “What extensions can read my pages?”',
  '• “Turn off popup blocker” / “enable clipboard guard”',
  '• “What should I fix?”'
].join('\n');

const SETTING_TERMS = [
  [/\b(ad|ads|advert|tracker|trackers)\b/, 'adTrackerBlocking', 'ad and tracker blocking'],
  [/\bpop-?ups?\b/, 'popupBlocker', 'popup blocking'],
  [/\b(fingerprint|fingerprinting|canvas)\b/, 'fingerprintCloak', 'fingerprint cloaking'],
  [/\bclipboard\b/, 'clipboardGuard', 'clipboard peek guard'],
  [/\b(suspicious|phishing|warning|warnings|site warnings?)\b/, 'suspiciousSiteWarnings', 'suspicious-site warnings']
];

const URL_CANDIDATE_RE = /(?:https?:\/\/|www\.)[^\s<>"']+|\b[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)+(?::\d{1,5})?(?:\/[^\s<>"']*)?/i;

function cleanTarget(token) {
  return String(token || '').trim().replace(/^[<("'`]+|[>)"'`,.;:!?]+$/g, '');
}

export function extractUrlCandidate(message) {
  const match = String(message || '').match(URL_CANDIDATE_RE);
  return match ? cleanTarget(match[0]) : null;
}

function extractionFor(message, verbPattern) {
  const match = String(message).match(verbPattern);
  if (!match) return null;
  return cleanTarget(match[1]);
}

function findingLine(finding, index) {
  return `${index + 1}. ${finding.title}${finding.remediation ? `\n   → ${finding.remediation}` : ''}`;
}

/**
 * Deterministic, private, local intent router. No model, no network.
 * Returns { reply, actions, refresh, scan? }.
 */
export async function answerBotMessage(service, rawMessage) {
  const message = String(rawMessage ?? '').trim().slice(0, 1000);
  if (!message) {
    return { reply: 'Ask me to scan your system, check a link, block a domain, or review your browser extensions.', actions: [{ label: 'Scan my system', send: 'scan my system' }, { label: 'How protected am I?', send: 'how protected am I?' }] };
  }
  const lower = message.toLowerCase();
  const actions = (...items) => items.map(([label, send]) => ({ label, send }));

  /* ---------- Greetings and help ---------- */
  if (/^(hi|hello|hey|yo|good (morning|afternoon|evening))\b[\s!,.?]*$/i.test(lower)) {
    return {
      reply: 'Hello. I am Matrix, your local security bot. Nothing you type here leaves this computer. Want me to scan your posture or check a link?',
      actions: actions(['Scan my system', 'scan my system'], ['How protected am I?', 'how protected am I?'])
    };
  }
  if (/\b(help|what can you do|commands|how do i use)\b/.test(lower)) {
    return { reply: HELP_TEXT, actions: actions(['Scan my system', 'scan my system'], ['Review my extensions', 'what extensions can read my pages?']) };
  }
  if (/\b(who are you|what are you|about matrix|are you an ai|do you use (an? )?(llm|ai|cloud))\b/.test(lower)) {
    return {
      reply: 'I am Matrix, the built-in bot of Matrix Protector. I am deterministic, rule-based and fully local: no cloud AI, no account and no telemetry. That keeps your questions and findings on this machine. The trade-off is that I understand a focused set of security commands rather than open-ended conversation.',
      actions: actions(['Show commands', 'help'])
    };
  }

  /* ---------- Link / URL checking ---------- */
  const systemScanIntent = /\b(scan|check|inspect|audit|review)\b/.test(lower)
    && /\b(system|computer|pc|mac|macbook|device|machine|posture|security|everything)\b/.test(lower);
  const fullScan = /\bfull\b/.test(lower);
  if (/\b(scan|check)\b/.test(lower) && (systemScanIntent || /\b(run|start|do)\b.*\bscan\b/.test(lower) || /^scan\b/.test(lower) && !extractUrlCandidate(message))) {
    const report = await service.runScan({ mode: fullScan ? 'full' : 'quick' });
    const issueLines = report.findings.slice(0, 3).map((f, i) => findingLine(f, i)).join('\n');
    const reply = [
      `Scan complete — posture score ${report.score.value}/100 (${report.score.grade}, ${report.score.label.toLowerCase()}).`,
      `${report.summary.pass} checks passed, ${report.summary.warn} warned, ${report.summary.fail} failed, ${report.summary.unknown} could not be verified.`,
      issueLines ? `\nTop priorities:\n${issueLines}` : '\nNo actionable issues surfaced in this pass.',
      report.fileScan?.truncated ? '\nNote: the file scan hit its coverage limit, so it was partial.' : ''
    ].filter(Boolean).join('\n');
    return {
      reply,
      scan: report,
      refresh: true,
      actions: report.findings.length
        ? actions(['What should I fix?', 'what should I fix?'], ['How protected am I?', 'how protected am I?'])
        : actions(['How protected am I?', 'how protected am I?'], ['Review my extensions', 'what extensions can read my pages?'])
    };
  }

  const candidate = extractUrlCandidate(message);
  if (candidate && /\b(check|is|safe|legit|scan|verify|look|url|link|site|website|phish|phishing|scam)\b/.test(lower)) {
    const result = await service.classify(candidate);
    if (!result.host) {
      return { reply: `I could not read “${candidate}” as a web address. Try something like “Is example.com safe?”`, actions: actions(['Show commands', 'help']) };
    }
    const verdictLabel = { dangerous: 'High risk', caution: 'Be careful', low: 'Minor flags only', safe: 'No local warning signs', tracker: 'Tracker / ad network', blocked: 'On your block list', allowed: 'On your allow list' }[result.verdict] || result.verdict;
    const lines = [`${verdictLabel} — ${result.host} (risk score ${result.score}/100).`];
    if (result.reasons.length) {
      lines.push('', ...result.reasons.slice(0, 4).map((reason) => `• ${reason.label}: ${reason.detail}`));
    }
    lines.push('', result.summary);
    if (result.verdict === 'dangerous' || result.verdict === 'blocked') {
      lines.push('Do not enter passwords, payment details or one-time codes on this site.');
      if (result.blockedBy !== 'user' && result.host) {
        lines.push(`You can also say “block ${result.host}”.`);
      }
    }
    return {
      reply: lines.join('\n'),
      actions: result.host
        ? actions([`Block ${result.host}`, `block ${result.host}`], ['Check another link', 'help'])
        : actions(['Show commands', 'help'])
    };
  }

  /* ---------- Block list summary (checked before block/allow commands) ---------- */
  if (/\b(?:block ?list|allow ?list|blocking list)(?![\w.-])|\bblocked domains?\b|what.*\bblocked\b/.test(lower)) {
    const shield = (await service.status()).shield;
    const custom = shield.blocklist.length ? shield.blocklist.slice(0, 10).join(', ') + (shield.blocklist.length > 10 ? `, +${shield.blocklist.length - 10} more` : '') : 'none yet';
    const allowed = shield.allowlist.length ? shield.allowlist.slice(0, 10).join(', ') + (shield.allowlist.length > 10 ? `, +${shield.allowlist.length - 10} more` : '') : 'none';
    return {
      reply: `Built-in tracker & ad domains: ${shield.builtinCount}.\nYour custom blocks: ${custom}.\nYour allow list: ${allowed}.\n\nAdd one with “block domain.com”, or override the built-in list with “allow domain.com”.`,
      actions: actions(['How protected am I?', 'how protected am I?'], ['Scan my system', 'scan my system'])
    };
  }

  /* ---------- Block / unblock / allow ---------- */
  const unallowTarget = extractionFor(message, /\b(?:unallow|un-allow|disallow|remove from allow\s?list|remove from allowlist|untrust)\s+(.+)$/i);
  if (unallowTarget) {
    const domain = normalizeDomain(extractUrlCandidate(unallowTarget) || unallowTarget);
    if (!domain) return { reply: 'That does not look like a valid domain. Try “unallow example.com”.', actions: actions(['Show commands', 'help']) };
    const result = await service.unallowDomain(domain);
    return {
      reply: result.removed ? `${domain} is off your allow list. The built-in rules apply to it again.` : `${domain} was not on your allow list.`,
      refresh: true,
      actions: actions([`Block ${domain}`, `block ${domain}`], ['How protected am I?', 'how protected am I?'])
    };
  }
  const allowTarget = extractionFor(message, /\b(?:allow|allowlist|trust)\s+(.+)$/i);
  if (allowTarget) {
    const domain = normalizeDomain(extractUrlCandidate(allowTarget) || allowTarget);
    if (!domain) return { reply: 'That does not look like a valid domain. Try “allow example.com”.', actions: actions(['Show commands', 'help']) };
    const result = await service.allowDomain(domain);
    return {
      reply: `${domain} is now on your allow list${result.wasBlocked ? ' and was removed from your block list' : ''}. The extension will let it load even if it is on the built-in tracker list. Sync happens within about a minute, or immediately from the extension popup.`,
      refresh: true,
      actions: actions([`Block ${domain}`, `block ${domain}`], ['How protected am I?', 'how protected am I?'])
    };
  }
  const unblockTarget = extractionFor(message, /\b(?:unblock|stop blocking)\s+(.+)$/i);
  if (unblockTarget) {
    const domain = normalizeDomain(extractUrlCandidate(unblockTarget) || unblockTarget);
    if (!domain) return { reply: 'That does not look like a valid domain. Try “unblock example.com”.', actions: actions(['Show commands', 'help']) };
    const result = await service.unblockDomain(domain);
    if (result.removed) {
      return { reply: `${domain} was removed from your block list.`, refresh: true, actions: actions(['How protected am I?', 'how protected am I?']) };
    }
    const builtin = BUILTIN_BLOCKLIST.find((entry) => domain === entry.domain || domain.endsWith(`.${entry.domain}`));
    if (builtin) {
      await service.allowDomain(domain);
      return {
        reply: `${domain} is part of the built-in ${builtin.category.toLowerCase()} list, so it cannot be removed from that list. I added it to your allow list instead — your allow list overrides the built-in rules.`,
        refresh: true,
        actions: actions([`Remove ${domain} from allow list`, `unallow ${domain}`])
      };
    }
    return { reply: `${domain} was not on your block list.`, actions: actions([`Block ${domain}`, `block ${domain}`]) };
  }
  const blockTarget = extractionFor(message, /\bblock\s+(.+)$/i);
  if (blockTarget) {
    const domain = normalizeDomain(extractUrlCandidate(blockTarget) || blockTarget);
    if (!domain) {
      return {
        reply: 'I need a specific domain to block, like “block ads.example.com”. I do not block vague categories because that would break sites unpredictably.',
        actions: actions(['Show commands', 'help'])
      };
    }
    const result = await service.blockDomain(domain);
    return {
      reply: `${result.already ? `${domain} was already on your block list.` : `${domain} is now blocked in the Browser Shield.`} Subdomains are covered too. Sync happens within about a minute, or immediately from the extension popup.`,
      refresh: true,
      actions: actions([`Check ${domain}`, `is ${domain} safe?`], [`Allow ${domain}`, `allow ${domain}`])
    };
  }

  /* ---------- Settings toggles ---------- */
  const toggleMatch = message.match(/\b(enable|turn on|switch on|disable|turn off|switch off)\s+(.+)$/i);
  if (toggleMatch) {
    const on = /^(enable|turn on|switch on)$/i.test(toggleMatch[1]);
    const target = toggleMatch[2].toLowerCase();
    const found = SETTING_TERMS.find(([re]) => re.test(target));
    if (found) {
      const [, key, label] = found;
      await service.updateSettings({ [key]: on });
      const connected = (await service.status()).extension.connected;
      return {
        reply: `${label[0].toUpperCase()}${label.slice(1)} is now ${on ? 'on' : 'off'}.${connected ? ' The extension will apply it within about a minute, or immediately from its popup.' : ' The Browser Shield is not connected yet, so this will apply once you load the extension.'}`,
        refresh: true,
        actions: actions(['How protected am I?', 'how protected am I?'], ['Open Web Shield', 'status'])
      };
    }
  }

  /* ---------- Status ---------- */
  if (/\b(status|how protected|how am i|am i (safe|protected)|posture|summary|score|overview)\b/.test(lower)) {
    const status = await service.status();
    const scan = status.latestScan;
    const lines = [];
    if (scan) {
      lines.push(`Posture score: ${scan.score.value}/100 (${scan.score.grade} — ${scan.score.label}). Last ${scan.mode} scan: ${new Date(scan.finishedAt).toLocaleString()}.`);
    } else {
      lines.push('No full posture scan has run yet. Run one and I will grade firewall, disk encryption, open ports, startup items, browser extensions and downloads.');
    }
    lines.push(`Browser Shield: ${status.extension.connected ? `connected (${status.extension.browser || 'Chromium'})` : 'not connected'}.`);
    lines.push(`Blocking: ${status.shield.blocklist.length} custom domain${status.shield.blocklist.length === 1 ? '' : 's'} + ${status.shield.builtinCount} built-in tracker domains, ${status.shield.allowlist.length} allowlisted.`);
    lines.push(`Stopped by the shield so far: ${status.stats.popupsBlocked} popup${status.stats.popupsBlocked === 1 ? '' : 's'}, ${status.stats.sitesWarned} risky site warning${status.stats.sitesWarned === 1 ? '' : 's'}, ${status.stats.clipboardReadsBlocked} silent clipboard read${status.stats.clipboardReadsBlocked === 1 ? '' : 's'}.`);
    if (scan && scan.findings.length) {
      lines.push('', 'Open items:', ...scan.findings.slice(0, 3).map((f, i) => findingLine(f, i)));
    }
    return {
      reply: lines.join('\n'),
      actions: scan
        ? actions(['What should I fix?', 'what should I fix?'], ['Run quick scan', 'scan my system'])
        : actions(['Scan my system', 'scan my system'], ['Review my extensions', 'what extensions can read my pages?'])
    };
  }

  /* ---------- AI Peek Guard / extensions ---------- */
  if (/\b(extension|extensions|add-?ons?|ai peek|peeking|ai (?:read|reading|see|seeing|access)|what.*(?:read|see).*(?:pages|tabs)|browser audit)\b/.test(lower)) {
    const audit = await service.auditBrowsers();
    const lines = [`${audit.aiSummary}.`];
    if (!audit.browsersChecked) {
      lines.push('I could not find a supported browser profile (Chrome, Edge, Brave, Chromium, Vivaldi, Arc or Firefox) in the usual locations.');
    } else {
      lines.push(`${audit.extensions.length} extension${audit.extensions.length === 1 ? '' : 's'} audited across ${audit.browsersFound.join(', ')}.`);
      const flagged = audit.extensions.filter((ext) => ext.risk !== 'low').slice(0, 5);
      if (flagged.length) {
        lines.push('', 'Review these:', ...flagged.map((ext, index) => {
          const topFlag = ext.flags[0]?.label || 'Broad permissions';
          return `${index + 1}. ${ext.name} (${ext.browser}) — ${ext.risk} risk, score ${ext.score}/100. ${topFlag}.${ext.aiCapable ? ' Flagged as AI-capable.' : ''}`;
        }));
      } else if (audit.extensions.length) {
        lines.push('None of the installed extensions currently show up as high or medium risk.');
      }
      lines.push('', 'Matrix only audits; it never disables extensions for you. Remove anything you do not recognize in your browser’s extensions page, and restrict broad ones to specific sites.');
    }
    return {
      reply: lines.join('\n'),
      actions: actions(['Run full scan', 'run a full scan'], ['How protected am I?', 'how protected am I?'])
    };
  }

  /* ---------- Privacy and fingerprinting ---------- */
  if (/\b(privacy|fingerprint|fingerprinting|tracker|trackers|ad blocker|adblock|pop-?up|telemetry|data)\b/.test(lower)) {
    const settings = (await service.status()).shield.settings;
    const onOff = (value) => (value ? 'on' : 'off');
    return {
      reply: [
        'How Matrix Protector reduces your web exposure:',
        `• Ad & tracker blocking is ${onOff(settings.adTrackerBlocking)} — blocks ${BUILTIN_BLOCKLIST.length}+ known ad, analytics, social-pixel and fingerprinting domains.`,
        `• Popup blocker is ${onOff(settings.popupBlocker)} — stops window.open popups that are not tied to a click or key press.`,
        `• Fingerprint cloak is ${onOff(settings.fingerprintCloak)} — adds subtle canvas readback noise and blends WebGL vendor/renderer plus a few hardware values.`,
        `• Clipboard peek guard is ${onOff(settings.clipboardGuard)} — blocks page clipboard reads that are not tied to a recent user action.`,
        `• Suspicious-site warnings are ${onOff(settings.suspiciousSiteWarnings)} — checks pages locally for phishing patterns before you share anything.`,
        '',
        'There is no telemetry, no account and no cloud AI. The honest limit: anti-fingerprinting reduces casual tracking but cannot make you anonymous, and it may break a few canvas-heavy sites. If something misbehaves, turn fingerprint cloak off in Web Shield.'
      ].join('\n'),
      actions: actions(['Turn off fingerprint cloak', 'turn off fingerprint cloak'], ['How protected am I?', 'how protected am I?'])
    };
  }

  /* ---------- Findings / remediation ---------- */
  if (/\b(fix|harden|improve|recommend|recommendations?|advice|review findings|issues|what.*wrong)\b/.test(lower)) {
    const status = await service.status();
    const scan = status.latestScan;
    if (!scan) {
      return { reply: 'I do not have a scan to work from yet. Run a quick scan first and I will turn the results into a short to-do list.', actions: actions(['Scan my system', 'scan my system']) };
    }
    const items = scan.findings.filter((finding) => finding.remediation).slice(0, 5);
    if (!items.length) {
      return {
        reply: `Nothing is asking for a fix from the last scan (score ${scan.score.value}/100). Keep your OS and browser updated, and rerun a scan after installing new extensions or apps.`,
        actions: actions(['Review my extensions', 'what extensions can read my pages?'], ['Run full scan', 'run a full scan'])
      };
    }
    return {
      reply: [`Your top fixes from the last ${scan.mode} scan (score ${scan.score.value}/100):`, '', ...items.map((finding, index) => findingLine(finding, index))].join('\n'),
      actions: actions(['Run quick scan', 'scan my system'], ['How protected am I?', 'how protected am I?'])
    };
  }

  /* ---------- Fallback ---------- */
  return {
    reply: 'I did not catch a command in that. I am a focused local bot, not a general chatbot — no cloud AI is involved. Here is what I can do right now:',
    actions: actions(['Scan my system', 'scan my system'], ['How protected am I?', 'how protected am I?'], ['Review my extensions', 'what extensions can read my pages?'], ['Show all commands', 'help'])
  };
}
