# Threat model

This document describes what Matrix Protector defends against, where its trust
boundaries sit, and what it cannot do. It is deliberately conservative: a
security tool that overstates its coverage is worse than no tool at all.

## 1. What Matrix Protector is

Matrix Protector is a local-first collection of defensive checks:

1. **A loopback web/API service + dashboard** (`src/server.js`, `src/core/`) that
   grades your security posture, manages block/allow lists, triages files,
   audits browser extensions and hosts a deterministic local bot.
2. **A Chromium MV3 extension** (`extension/`) that applies web protections in
   the browser: ad/tracker blocking, popup blocking, fingerprint cloaking,
   clipboard peek guarding and suspicious-site warnings.

Both parts run with your user's privileges, on your machine. Neither part
contacts the internet.

## 2. Assets

- **Browsing activity and page content** — what you read, type, copy and paste.
- **Session material in the browser** — cookies, tokens, logged-in accounts.
- **Local files** — downloads, documents, scripts and installers, plus the
  private local data in the Matrix Protector data directory.
- **Device posture** — firewall, disk encryption, listening TCP services,
  startup/persistence items and hosts-file integrity.
- **Browser extensions** — which ones are installed, what they can read, and
  which are AI-capable page readers.

## 3. Adversaries and threats in scope

| Threat | Where Matrix Protector helps | Component |
| --- | --- | --- |
| Advertising, analytics, social-pixel and fingerprinting networks | Blocks a curated set of 165 domains, plus subdomains, before requests load | Static + dynamic declarativeNetRequest rules |
| Unwanted popups and redirects | Blocks gestureless `window.open`, programmatic `target=_blank` and `javascript:` clicks | `popup.js` MAIN-world guard |
| Casual browser fingerprinting | Adds subtle noise to canvas readbacks and blends WebGL/hardware values | `fingerprint.js` MAIN-world guard |
| Silent clipboard reading by pages | Refuses clipboard reads and `execCommand("paste")` without a fresh user gesture | `clipboard.js` MAIN-world guard |
| Phishing / scam URLs and deceptive download links | Rates the URL locally using brand impersonation, lure wording, risky TLDs, raw IPs, punycode, embedded credentials, shorteners, executable paths and user lists; shows a warning overlay | `intel.js`, `content.js` |
| AI or "copilot" extensions reading every page | Audits installed extension manifests for all-site access, AI names/descriptions and sensitive permissions | `system.js` (AI Peek Guard) |
| Typical malware droppers and deceptive files | SHA-256 matching against a small test-signature store, double-extension names, hidden executables, setuid bits, executables in Downloads/Desktop/temp, and script-content heuristics | `scanner.js` |
| Misconfiguration and weak posture | Checks browser shield connection, firewall, disk encryption, exposed listening ports, startup items, extensions, files, hosts file | `scanner.js`, `system.js` |
| Other local processes or random websites reaching the dashboard | 127.0.0.1-only bind, per-process token, same-origin/CORS checks, CSP, no inline scripts, `nosniff` | `server.js` |

## 4. Trust boundaries

```
  ┌────────────────────────── Your computer (trusted by Matrix Protector) ──────────────────────────┐
  │                                                                                                  │
  │  Untrusted web page ──(isolated content script)──► extension service worker ──► 127.0.0.1:47831  │
  │        │                                                   │                         │           │
  │        │ (MAIN-world guards run inside the page world)     │ static DNR rules        ▼           │
  │        ▼                                                   ▼                 local data dir      │
  │  Browser engine                                     chrome.* APIs          (0700 / 0600 files)  │
  │                                                                                                  │
  │  Dashboard (http://127.0.0.1:47831) ── token ──► local API ──► OS checks via execFile (no shell)  │
  │                                                                                                  │
  │  CLI (bin/matrix-protector.js) ──► same service, same data directory                             │
  └──────────────────────────────────────────────────────────────────────────────────────────────────┘
                    No outbound network requests. No accounts. No telemetry. No cloud AI.
```

- **The web page is untrusted.** Content scripts and guard scripts are written
  to treat page data as hostile: DOM output uses `textContent`, the warning
  overlay lives in a closed shadow root, and page messages are validated.
- **The local API is semi-trusted.** Any local process running as your user
  could read the per-process token from `/api/session` on loopback. The token
  and Origin checks stop random websites and cross-origin browser requests, not
  a local process that already has your privileges. If your machine has
  untrusted local users or processes, isolate them at the OS level.
- **The browser extension is trusted code**, because it runs with broad
  permissions. Read `extension/manifest.json` and the extension sources before
  loading it. The extension's only network destination is
  `http://127.0.0.1:47831`.
- **The local data directory is trusted, user-private state.** Files are written
  atomically with owner-only permissions.

## 5. How detections work

### Posture scan (9 weighted checks, 100 points)

Each check is one of `pass`, `warn`, `fail` or `unknown`. The score is the
weighted share of earned points: pass earns full weight, warn/unknown earn
half, fail earns zero. A scan grade is reported with the score.

1. **Browser Shield** (12) — has the extension sent a heartbeat in the last 5 minutes?
2. **Firewall** (16) — OS firewall state.
3. **Disk Encryption** (14) — FileVault, LUKS/dm-crypt, or BitLocker.
4. **Network Exposure** (10) — listening TCP sockets bound beyond loopback.
5. **Startup & Persistence** (10) — launch agents/daemons, autostart entries,
   Windows Startup folders and Run keys, scored with transparent text rules.
6. **AI Peek Guard** (16) — browser extension manifest audit.
7. **Malware & Spyware Triage** (16) — file scan.
8. **Hosts File Integrity** (6) — well-known domains redirected in the hosts file.
9. **Kernel & Firmware Integrity** (10) — kernel taint flags, lockdown mode,
   Secure Boot status, loaded kernel extensions, system extensions, boot
   security policy. Exposure of these indicators is local-only and does not
   prove active compromise.

If a check cannot run (missing command, unsupported OS, permission error) it is
reported as `unknown`, never as `pass`.

### Extension audit (AI Peek Guard)

Reads manifests only. For each Chromium extension it looks at `permissions`,
`host_permissions` and content-script `matches`; for Firefox it reads the
profile's `extensions.json`. It adds weights for all-site access, debugger,
native messaging, proxy, clipboardRead, cookies, history, webRequest, location
and similar permissions, plus a bonus when an AI-capable name or description
also has all-site access. Ratings are transparent sums capped at 100. Nothing
is disabled, removed or reported to a server.

### File triage

Quick scan checks `~/Downloads`, `~/Desktop` and the OS temp folder (limits:
3,000 files, 15 seconds, 5 levels deep). Full scan walks the home folder
(limits: 15,000 files, 60 seconds, 8 levels deep). Skipped directories include
VCS metadata, dependency folders, caches and app bundles. Scoring signals:

- SHA-256 match against the bundled test-signature list (+100);
- double extension such as `invoice.pdf.exe` (+55);
- risky executable or script in a drop folder (+25; suppressed for source files
  inside a recognised development project so normal working files are not
  flagged for location alone);
- hidden executable or script (+30);
- setuid bit on POSIX (+40);
- script-content heuristics (+35 to +45 each): download piped into a shell,
  base64 piped into a shell, encoded PowerShell, `eval(atob(...))`, reverse
  shells, and code that touches stored credentials and a network destination.

A score of 50+ is high severity, 25–49 medium. Findings are capped at 80 and
truncation is always reported. This is triage, not detection engineering.

### URL classification

`classifyUrl()` inspects the URL only — scheme, host, path and query — with
local rules and the user's lists. It makes no network requests and does not
fetch or render the page. Scheme confusion and user-blocked domains are
`dangerous`/risk high; built-in tracker domains get a `tracker` verdict. Other
URLs accumulate weights and land in `dangerous` (45+), `caution` (22–44),
`low` (1–21) or `safe` (0). The extension overlay appears only for
`dangerous`.

## 6. Out of scope and known limitations

Matrix Protector does **not** protect against, and cannot definitively detect:

- **Targeted attacks or a compromised OS.** Kernel malware, rootkits, firmware
  implants, malicious drivers, a compromised browser binary or an attacker with
  your user/root session are outside what this architecture can see.
- **Kernel/firmware compromise indicators.** The kernel and firmware integrity
  checks expose configuration weaknesses (kernel taint flags, disabled lockdown,
  Secure Boot status) but cannot distinguish between legitimate driver loading
  and malicious compromise, or between firmware weaknesses and active implants.
- **Browser extension server behaviour.** AI Peek Guard and the browser compromise
  audit read extension manifests only. They cannot see an extension's server-side
  behaviour, what data it exfiltrates, or whether a seemingly harmless extension
  is malicious or AI-capable in practice.
- **Real-time malware.** There is no file-system minifilter/EndpointSecurity
  driver, no process monitoring, no behavioural engine, no ransomware rollback
  and no quarantine. File checks are on-demand heuristics plus a tiny hash set.
- **Network threats.** No packet filtering, IDS, DNS filtering, VPN or
  malicious-download proxy.
- **Account takeover and phishing pages that look benign in the URL.** URL-only
  heuristics miss fresh or clean-looking phishing pages and will produce false
  positives. A warning is a prompt to check, not proof.
- **Extension behaviour.** AI Peek Guard reads declared manifests. An extension
  can be AI-capable without saying so, can change behaviour after review, or can
  be compromised at its update server. Manifest permissions do not show what
  code actually does with data.
- **Anonymity.** Fingerprint cloaking is a blunt local perturbation. It does not
  hide your IP address, clear cookies or defeat sophisticated fingerprinting.
  Kernel/firmware integrity checks and browser compromise audits expose
  configuration weaknesses but do not provide anonymity guarantees: they expose
  local indicators only, not active compromise or network behaviour changes.
- **Other browsers.** The Shield extension supports Chromium browsers. Firefox
  is audited by AI Peek Guard but the extension does not run there; Safari is
  not supported.
- **Other browsers.** The Shield extension supports Chromium browsers. Firefox
  is audited by AI Peek Guard but the extension does not run there; Safari is
  not supported.
- **Comprehensive ad blocking.** The built-in list is 165 human-reviewed
  domains, not a filter subscription. First-party ads and unlisted networks get
  through.

## 7. Supply chain and attack surface

- **Zero runtime dependencies** — no npm install, no transitive packages.
- **No remote updates** — the block list and rules ship in the repository; updating
  requires deliberately pulling a new version.
- **No shell execution** — OS probes use `execFile` with fixed binaries and
  argument arrays. User input is never passed to a command.
- **Small HTTP surface** — static files from `src/web` and `assets/brand`,
  JSON API with a 64 KB body limit, loopback bind. Path traversal is rejected.
- **Extension permissions** are limited to what the features need: `alarms`,
  `declarativeNetRequest`, `scripting`, `storage`, and host access to run
  guards/content scripts on pages and reach the local bot. `<all_urls>` is
  broad; it is required to block network requests and inject guards everywhere.
- **Residual risk:** a flaw in the parsing code (URL, JSON, host list or
  manifest parsing) or in a browser's extension sandboxing. Report suspected
  vulnerabilities as described in `SECURITY.md`.
