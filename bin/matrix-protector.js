#!/usr/bin/env node
import { spawn } from 'node:child_process';
import process from 'node:process';
import { APP_NAME, APP_TAGLINE, DEFAULT_PORT, VERSION } from '../src/core/constants.js';
import { appDataDir, extensionDir } from '../src/core/paths.js';
import { MatrixProtectorService } from '../src/core/service.js';
import { AppError } from '../src/core/util.js';
import { startServer } from '../src/server.js';

const useColor = process.stdout.isTTY && !process.env.NO_COLOR;
const c = (code, text) => (useColor ? `\x1b[${code}m${text}\x1b[0m` : text);
const bold = (t) => c('1', t);
const dim = (t) => c('2', t);
const green = (t) => c('32', t);
const yellow = (t) => c('33', t);
const red = (t) => c('31', t);
const cyan = (t) => c('36', t);

const STATUS_ICON = { pass: green('✓'), warn: yellow('!'), fail: red('✗'), unknown: dim('?') };

const HELP = `${bold(APP_NAME)} ${dim(`v${VERSION}`)} — ${APP_TAGLINE}

Usage: matrix-protector <command> [options]

  start [--port 47831] [--no-open]   Start the local dashboard and API
  scan [--full] [--json]             Run a posture scan (firewall, ports, extensions, files…)
  status [--json]                    Show protection status and last scan
  check <url> [--json]               Check a link with local phishing heuristics
  block <domain>                     Block a domain in the Browser Shield
  unblock <domain>                   Remove a custom block
  allow <domain>                     Trust a domain (overrides built-in tracker blocks)
  unallow <domain>                   Remove a domain from the allow list
  extensions [--json]                Audit installed browser extensions (AI Peek Guard)
  bot "<message>" [--json]           Ask the local Matrix bot
  version                            Print the version
  help                               Show this help

Environment:
  MATRIX_PROTECTOR_HOME   Override the local data directory
  MATRIX_PROTECTOR_PORT   Default port for \`start\`

Everything stays on this computer. There is no account, telemetry, or cloud AI.`;

function parseArgs(argv) {
  const flags = new Set();
  const values = {};
  const positionals = [];
  for (let i = 0; i < argv.length; i += 1) {
    const arg = argv[i];
    if (arg === '--') {
      positionals.push(...argv.slice(i + 1));
      break;
    }
    if (arg.startsWith('--')) {
      const eq = arg.indexOf('=');
      if (eq !== -1) {
        values[arg.slice(2, eq)] = arg.slice(eq + 1);
      } else if (['port', 'mode'].includes(arg.slice(2)) && argv[i + 1] && !argv[i + 1].startsWith('--')) {
        values[arg.slice(2)] = argv[i + 1];
        i += 1;
      } else {
        flags.add(arg.slice(2));
      }
    } else if (arg === '-h') {
      flags.add('help');
    } else if (arg === '-v' && argv.length === 1) {
      flags.add('version');
    } else {
      positionals.push(arg);
    }
  }
  return { flags, values, positionals };
}

async function makeService() {
  return new MatrixProtectorService({ dataDir: appDataDir() }).init();
}

function printChecks(report) {
  for (const check of report.checks) {
    console.log(`  ${STATUS_ICON[check.status] || '?'} ${bold(check.name.padEnd(22))} ${check.summary}`);
    if (check.status !== 'pass' && check.remediation) console.log(`      ${dim('→')} ${check.remediation}`);
  }
}

function printScan(report) {
  const scoreColor = report.score.value >= 90 ? green : report.score.value >= 75 ? cyan : report.score.value >= 60 ? yellow : red;
  console.log('');
  console.log(`  ${bold('Posture')}  ${scoreColor(bold(`${report.score.value}/100`))}  ${report.score.grade} — ${report.score.label}   ${dim(`${report.mode} scan · ${(report.durationMs / 1000).toFixed(1)}s`)}`);
  console.log(`  ${dim(`${report.summary.pass} passed · ${report.summary.warn} warned · ${report.summary.fail} failed · ${report.summary.unknown} unverified`)}`);
  console.log('');
  printChecks(report);
  const files = report.fileScan?.findings || [];
  if (files.length) {
    console.log('');
    console.log(`  ${bold('Files to review')}`);
    for (const file of files.slice(0, 8)) {
      console.log(`  ${file.severity === 'high' ? red('●') : yellow('●')} ${file.path}`);
      console.log(`      ${dim(file.reasons.join(' · '))}`);
    }
    if (files.length > 8) console.log(`  ${dim(`…and ${files.length - 8} more (see dashboard or --json)`)}`);
  }
  if (report.fileScan?.truncated) {
    console.log(`  ${yellow('Note:')} file scan was partial (${report.fileScan.truncationReason}). Limit: quick = 3,000 files / 15s.`);
  }
  const ai = report.browserAudit;
  if (ai?.extensions?.length) {
    const flagged = ai.extensions.filter((ext) => ext.risk !== 'low').slice(0, 5);
    if (flagged.length) {
      console.log('');
      console.log(`  ${bold('Browser extensions to review')}`);
      for (const ext of flagged) {
        console.log(`  ${ext.risk === 'high' ? red('●') : yellow('●')} ${ext.name} ${dim(`(${ext.browser})`)} — ${ext.risk} risk · ${ext.score}/100${ext.aiCapable ? ' · AI-capable' : ''}`);
        console.log(`      ${dim(ext.flags[0]?.label || '')}`);
      }
    }
  }
  console.log('');
  console.log(`  ${dim('Local checks reduce risk; they cannot guarantee you are unhackable.')}`);
  console.log('');
}

function openInBrowser(url) {
  try {
    let command;
    let args;
    if (process.platform === 'darwin') {
      command = 'open';
      args = [url];
    } else if (process.platform === 'win32') {
      command = 'cmd';
      args = ['/c', 'start', '', url];
    } else {
      command = 'xdg-open';
      args = [url];
    }
    const child = spawn(command, args, { detached: true, stdio: 'ignore' });
    child.on('error', () => {});
    child.unref();
  } catch {
    // Opening a browser is a convenience; never fail the server because of it.
  }
}

async function main() {
  const rawArgs = process.argv.slice(2);
  const { flags, values, positionals } = parseArgs(rawArgs);
  const command = positionals.shift() || 'start';

  if (flags.has('version') || command === 'version' || command === '--version') {
    console.log(`${APP_NAME} v${VERSION}`);
    return;
  }
  if (flags.has('help') || command === 'help') {
    console.log(HELP);
    return;
  }

  if (command === 'start' || command === 'dashboard' || command === 'ui') {
    const portText = values.port ?? process.env.MATRIX_PROTECTOR_PORT ?? String(DEFAULT_PORT);
    const port = Number(portText);
    if (!Number.isInteger(port) || port < 0 || port > 65535) {
      throw new AppError(400, `Invalid port: ${portText}`);
    }
    let instance;
    try {
      instance = await startServer({ dataDir: appDataDir(), port });
    } catch (error) {
      if (error && error.code === 'EADDRINUSE') {
        console.error(red(`Port ${port} is already in use.`));
        console.error(`If Matrix Protector is already running, open http://127.0.0.1:${port} — otherwise start with --port <number>.`);
        process.exitCode = 1;
        return;
      }
      throw error;
    }
    const { baseUrl, extensionPath: extPath } = instance;
    console.log('');
    console.log(`  ${green('▰')} ${bold(APP_NAME)} ${dim(`v${VERSION}`)}`);
    console.log(`  ${dim(APP_TAGLINE)}`);
    console.log('');
    console.log(`  ${bold('Dashboard')}   ${cyan(baseUrl)}`);
    console.log(`  ${bold('Local data')}  ${dim(instance.service.dataDir)}`);
    console.log(`  ${bold('Extension')}   ${dim(extPath)}`);
    console.log(`  ${bold('Bind')}        ${dim('127.0.0.1 only · no telemetry · no cloud')}`);
    console.log('');
    console.log(`  ${dim('Press Ctrl+C to stop.')}`);
    console.log('');
    if (!flags.has('no-open') && !process.env.MATRIX_PROTECTOR_NO_OPEN) openInBrowser(baseUrl);
    const shutdown = async () => {
      console.log(`\n  ${dim('Stopping Matrix Protector…')}`);
      await instance.close().catch(() => {});
      process.exit(0);
    };
    process.on('SIGINT', shutdown);
    process.on('SIGTERM', shutdown);
    return;
  }

  const service = await makeService();

  if (command === 'scan') {
    const report = await service.runScan({ mode: flags.has('full') ? 'full' : 'quick' });
    if (flags.has('json')) {
      console.log(JSON.stringify(report, null, 2));
    } else {
      printScan(report);
    }
    return;
  }

  if (command === 'status') {
    const status = await service.status();
    if (flags.has('json')) {
      console.log(JSON.stringify(status, null, 2));
      return;
    }
    console.log('');
    console.log(`  ${bold(APP_NAME)} ${dim(`v${VERSION}`)} — ${status.app.tagline}`);
    console.log(`  ${bold('Browser Shield')}  ${status.extension.connected ? green('connected') : yellow('not connected')}${status.extension.browser ? dim(` · ${status.extension.browser}${status.extension.version ? ` · v${status.extension.version}` : ''}`) : ''}`);
    console.log(`  ${bold('Block lists')}     ${status.shield.blocklist.length} custom blocks · ${status.shield.builtinCount} built-in trackers · ${status.shield.allowlist.length} allowlisted`);
    console.log(`  ${bold('Stopped')}         ${status.stats.popupsBlocked} popups · ${status.stats.sitesWarned} risky-site warnings · ${status.stats.clipboardReadsBlocked} clipboard peeks`);
    if (status.latestScan) {
      console.log(`  ${bold('Last scan')}       ${status.latestScan.score.value}/100 (${status.latestScan.score.grade}) · ${new Date(status.latestScan.finishedAt).toLocaleString()} · ${status.latestScan.findings.length} open item${status.latestScan.findings.length === 1 ? '' : 's'}`);
      for (const finding of status.latestScan.findings.slice(0, 5)) {
        console.log(`      ${finding.severity === 'high' ? red('●') : yellow('●')} ${finding.title}`);
      }
    } else {
      console.log(`  ${bold('Last scan')}       ${dim('none yet — run: matrix-protector scan')}`);
    }
    console.log('');
    return;
  }

  if (command === 'check') {
    const target = positionals.join(' ').trim();
    if (!target) throw new AppError(400, 'Usage: matrix-protector check <url>');
    const result = await service.classify(target);
    if (flags.has('json')) {
      console.log(JSON.stringify(result, null, 2));
      return;
    }
    const verdictColor = result.risk === 'high' ? red : result.risk === 'medium' ? yellow : green;
    console.log('');
    console.log(`  ${verdictColor(bold(`${result.verdict.toUpperCase()} · ${result.risk} risk · ${result.score}/100`))}  ${result.host || target}`);
    for (const reason of result.reasons) console.log(`  ${result.risk === 'high' ? red('●') : yellow('●')} ${reason.label} ${dim(`(+${reason.weight})`)}`);
    if (result.reasons.length) console.log(`      ${dim(result.reasons[0].detail)}`);
    console.log('');
    console.log(`  ${result.summary}`);
    console.log('');
    return;
  }

  if (command === 'block') {
    const domain = positionals.join(' ').trim();
    if (!domain) throw new AppError(400, 'Usage: matrix-protector block <domain>');
    const result = await service.blockDomain(domain);
    console.log(result.already ? `${result.domain} is already blocked.` : `${green('Blocked')} ${result.domain}. The extension syncs within about a minute.`);
    return;
  }
  if (command === 'unblock') {
    const domain = positionals.join(' ').trim();
    if (!domain) throw new AppError(400, 'Usage: matrix-protector unblock <domain>');
    const result = await service.unblockDomain(domain);
    if (result.removed) console.log(`${green('Unblocked')} ${result.domain}.`);
    else console.log(`${result.domain} was not in your custom block list. Built-in tracker domains need \`allow\` instead.`);
    return;
  }
  if (command === 'allow') {
    const domain = positionals.join(' ').trim();
    if (!domain) throw new AppError(400, 'Usage: matrix-protector allow <domain>');
    const result = await service.allowDomain(domain);
    console.log(`${green('Allowed')} ${result.domain}${result.wasBlocked ? ' (removed from your block list)' : ''}.`);
    return;
  }
  if (command === 'unallow') {
    const domain = positionals.join(' ').trim();
    if (!domain) throw new AppError(400, 'Usage: matrix-protector unallow <domain>');
    const result = await service.unallowDomain(domain);
    console.log(result.removed ? `${green('Removed')} ${result.domain} from your allow list.` : `${result.domain} was not on your allow list.`);
    return;
  }

  if (command === 'extensions') {
    const audit = await service.auditBrowsers();
    if (flags.has('json')) {
      console.log(JSON.stringify(audit, null, 2));
      return;
    }
    console.log('');
    console.log(`  ${bold('AI Peek Guard')} — ${audit.aiSummary}`);
    console.log(`  ${dim(audit.summary)}`);
    if (!audit.extensions.length) {
      console.log(`  ${dim('No browser extensions found in the checked profiles.')}`);
    }
    for (const ext of audit.extensions) {
      const color = ext.risk === 'high' ? red : ext.risk === 'medium' ? yellow : green;
      console.log(`  ${color('●')} ${bold(ext.name)} ${dim(`(${ext.browser})`)} — ${ext.risk} risk · ${ext.score}/100${ext.aiCapable ? ' · AI-capable' : ''}`);
      for (const flag of ext.flags.slice(0, 3)) console.log(`      ${dim('·')} ${flag.label}`);
    }
    console.log('');
    return;
  }

  if (command === 'bot') {
    let message = positionals.join(' ').trim();
    if (!message && !process.stdin.isTTY) {
      message = (await new Promise((resolve) => {
        let data = '';
        process.stdin.setEncoding('utf8');
        process.stdin.on('data', (chunk) => { data += chunk; });
        process.stdin.on('end', () => resolve(data));
      })).trim();
    }
    if (!message) throw new AppError(400, 'Usage: matrix-protector bot "<message>"');
    const result = await service.botMessage(message);
    if (flags.has('json')) {
      const { scan, ...rest } = result;
      console.log(JSON.stringify({ ...rest, scan: scan ? { id: scan.id, score: scan.score, summary: scan.summary } : undefined }, null, 2));
    } else {
      console.log('');
      console.log(result.reply.split('\n').map((line) => `  ${line}`).join('\n'));
      if (result.actions?.length) console.log(`\n  ${dim('Next:')} ${result.actions.map((a) => `“${a.send}”`).join('  ')}`);
      console.log('');
    }
    return;
  }

  throw new AppError(400, `Unknown command: ${command}\n\n${HELP}`);
}

main().catch((error) => {
  const message = error instanceof AppError ? error.message : error?.message || String(error);
  console.error(`${red('Error:')} ${message}`);
  process.exitCode = 1;
});
