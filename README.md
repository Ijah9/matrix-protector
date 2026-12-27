<p align="center">
  <img src="assets/brand/logo.svg" alt="Matrix Protector — an emerald shield and keyhole rising out of faded coded symbols" width="760">
</p>

<p align="center">
  <strong>A free, open-source, local-first security bot for your browser and computer.</strong><br>
  Block ads and trackers, stop popups, blunt fingerprinting, audit the extensions that can read your pages,<br>
  warn before phishing pages, and triage risky downloads — with zero telemetry and no cloud AI.
</p>

<p align="center">
  <code>MIT</code> · <code>Node.js 20+</code> · <code>zero runtime dependencies</code> · <code>macOS · Linux · Windows</code> · <code>127.0.0.1 only</code>
</p>

---

## What Matrix Protector is

Matrix Protector is two pieces that work together on your machine:

| Piece | What it does | Where it runs |
| --- | --- | --- |
| **Local bot + dashboard** | A Node.js service and web dashboard that grades your security posture, audits browser extensions, checks links with local phishing rules, manages your block/allow lists, scans files, and hosts *Matrix*, a deterministic on-device bot. | `http://127.0.0.1:47831` (loopback only) |
| **Matrix Protector Shield** | A Chromium Manifest V3 extension that actually applies the web protections: ad/tracker blocking, popup blocking, fingerprint cloaking, clipboard peek guarding and suspicious-site warnings. | Chrome, Edge, Brave, Arc, Vivaldi, Opera, Chromium |

Everything is local. Matrix Protector makes **no outbound network requests**, has **no accounts**, **no telemetry**, and **no cloud AI**. The extension's only server is the local bot at `127.0.0.1:47831`. Open the DevTools Network tab and check.

The bot, *Matrix*, is a rule-based intent router — not a language model. It understands a focused set of commands (`scan my system`, `is example.com safe?`, `block ads.example.com`, `turn off popup blocker`, …).

## Features

- **Web Shield (extension + dashboard)**
  - **Ad & tracker blocking** — 165 curated, human-reviewed advertising, analytics, social-pixel, tag-manager and fingerprinting domains shipped as declarativeNetRequest rules. No opaque remote filter list.
  - **Popup blocker** — stops `window.open()` and programmatic `target="_blank"` / `javascript:` clicks that are not tied to a recent click or key press. Popups you actually ask for pass through.
  - **Fingerprint cloak** — adds subtle deterministic noise to canvas pixel/data-URL readbacks, blends WebGL vendor/renderer strings, and reports shared `hardwareConcurrency`, `deviceMemory` and `webdriver` values.
  - **Clipboard peek guard** — refuses asynchronous clipboard reads and `execCommand("paste")` without a fresh user gesture. Normal copy/paste keeps working.
  - **Suspicious-site warnings** — local URL heuristics (brand impersonation, sign-in/payment/crypto lures, raw IP hosts, punycode, high-abuse TLDs, executable downloads, disguised links) drive a full-screen warning in a closed shadow root on high-risk pages.
  - **Your rules** — add custom blocks, allowlist domains (allow rules override built-in tracker blocks), toggle each module independently. Changes sync to the extension every minute, or instantly from its popup.
- **AI Peek Guard** — audits installed browser extensions (Chrome, Edge, Brave, Chromium, Vivaldi, Arc and Firefox profiles) from their manifests: all-site access, AI-capable names/descriptions, clipboard, cookie, history, debugger, native-messaging, proxy and other sensitive permissions. It never disables or removes anything for you.
- **Malware & spyware triage** — SHA-256 hash matching (a small signature store for malware test files and custom signatures), double-extension detection, hidden executables, setuid bits, scripts in download/desktop/temp folders, and transparent script-content heuristics (piped shell installers, encoded PowerShell, reverse shells, credential + network patterns).
- **Posture scan** — weighted checks (100 points): Browser Shield, firewall, disk encryption, listening network ports, startup/persistence items, AI Peek Guard, file triage, hosts-file integrity and kernel/firmware integrity.
- **Honest, local checks** — permission errors and missing commands show as *Unverified* rather than being counted as passes.
- **Activity log & JSON report** — scans, shield changes, connected extension, blocked popups, blocked silent clipboard reads and warned/bypassed sites, stored locally, capped at 300 entries. Export or clear any time.
- **Brand** — optional `assets/brand/` logo with faded coded symbols (SVG + PNG icons).

## Quick start

Requirements: **Node.js 20 or newer** (Node 22 recommended). No `npm install` is needed — there are zero runtime dependencies.

```bash
cd matrix-protector

# 1. Start the local dashboard + bot API (opens http://127.0.0.1:47831)
npm start
# or: node bin/matrix-protector.js start

# 2. In another terminal, try the CLI
node bin/matrix-protector.js scan          # posture scan
node bin/matrix-protector.js status        # shield + last scan summary
node bin/matrix-protector.js check "https://paypal-secure-login.xyz/verify"
node bin/matrix-protector.js extensions    # AI Peek Guard
node bin/matrix-protector.js bot "how protected am I?"
```

Build the extension package (needed for the dashboard's one-click download):

```bash
npm run build:extension      # regenerate static DNR rules from the curated list
npm run package:extension    # -> dist/matrix-protector-extension-1.0.0.zip
```

`npm start` → **Web Shield → Download extension**, or install the unpacked folder directly:

1. Unzip `dist/matrix-protector-extension-1.0.0.zip` (or use the repository's `extension/` folder).
2. Open `chrome://extensions` (or `edge://extensions`) and enable **Developer mode**.
3. Click **Load unpacked** and select the `extension` folder that contains `manifest.json`.
4. Pin **Matrix Protector Shield** and open the dashboard again. The extension checks in within seconds and shows as connected.

> The built-in ad/tracker rules, popup blocker, fingerprint cloak, clipboard guard and suspicious-site warnings continue to work even when the dashboard is closed. The local bot only needs to be running to sync your custom settings, block/allow lists and to classify pages. The extension's manifest and requested permissions are worth reading before installing — it's all in `extension/manifest.json`.

## CLI reference

```
matrix-protector <command> [options]

  start [--port 47831] [--no-open]   Start the local dashboard and API
  scan [--full] [--json]             Run a posture scan
  status [--json]                    Show protection status and last scan
  check <url> [--json]               Check a link with local phishing heuristics
  block <domain>                     Block a domain in the Browser Shield
  unblock <domain>                   Remove a custom block
  allow <domain>                     Trust a domain (overrides built-in tracker blocks)
  unallow <domain>                   Remove a domain from the allow list
  extensions [--json]                Audit installed browser extensions (AI Peek Guard)
  bot "<message>" [--json]           Ask the local Matrix bot
  version                            Print the version
  help                               Show help
```

Running from source without installing a global binary:

```bash
node bin/matrix-protector.js status
```

Environment variables:

- `MATRIX_PROTECTOR_HOME` — override the local data folder (defaults to the OS app-data directory for “Matrix Protector”: `~/Library/Application Support/Matrix Protector` on macOS, `$XDG_DATA_HOME/matrix-protector` or `~/.local/share/matrix-protector` on Linux, `%LOCALAPPDATA%\Matrix Protector` on Windows).
- `MATRIX_PROTECTOR_PORT` — default port for `start`.
- `MATRIX_PROTECTOR_NO_OPEN` — if set, `start` does not try to open a browser.
- `NO_COLOR` — disable ANSI colors in CLI output.

## Matrix (the local bot)

Examples that work in the dashboard chat and via `matrix-protector bot "..."`:

- `scan my system` / `run a full scan`
- `how protected am I?`
- `is paypal-secure-login.xyz safe?` / `check https://example.com/login`
- `block ads.example.com` / `unblock ads.example.com`
- `allow example.com` / `unallow example.com`
- `what extensions can read my pages?`
- `turn off fingerprint cloak` / `enable popup blocker` / `turn off suspicious site warnings`
- `what's on my block list?`
- `what should I fix?`

A *full* scan walks your home folder (up to 15,000 files / 60 s); a *quick* scan checks Downloads, Desktop and the OS temp folder (up to 3,000 files / 15 s).

## How it works

```
matrix-protector/
├── bin/matrix-protector.js        CLI entry point (start, scan, status, check, bot, …)
├── src/
│   ├── server.js                  Loopback HTTP server: API, static dashboard, CSP + token auth
│   ├── core/
│   │   ├── constants.js           App name, version, setting keys, defaults
│   │   ├── paths.js               Project + per-user data directory resolution
│   │   ├── util.js                Atomic 0600 JSON writes, tokens, errors
│   │   ├── intel.js               URL classification + domain normalization (no network)
│   │   ├── store.js               Config, activity and latest-scan persistence
│   │   ├── system.js              OS checks + browser extension manifest audit
│   │   ├── scanner.js             Posture scan, file triage, script content heuristics
│   │   ├── bot.js                 Deterministic local intent router
│   │   └── service.js             Shared application logic for CLI, server and bot
│   ├── data/
│   │   ├── builtin-blocklist.js   165 curated ad/tracker domains by category
│   │   └── malware-hashes.json    Small SHA-256 signature store (EICAR test hashes)
│   └── web/                       Dashboard: index.html, styles.css, app.js (vanilla, CSP-safe)
├── extension/
│   ├── manifest.json              MV3 manifest
│   ├── rules/ad-trackers.json     Generated static declarativeNetRequest rules
│   ├── icons/                     PNG icons generated from the brand SVG
│   └── src/
│       ├── background.js          Service worker: sync, DNR rules, guard registration, heartbeat
│       ├── content.js             Isolated world: URL classification + warning overlay
│       ├── guard/fingerprint.js   MAIN world: canvas noise, WebGL/hardware blending
│       ├── guard/popup.js         MAIN world: gesture-gated window.open
│       ├── guard/clipboard.js     MAIN world: gesture-gated clipboard reads
│       └── popup.*                Toolbar popup UI
├── assets/brand/                  Logo SVG, PNG icons
├── scripts/                       Extension build, ZIP packager, static checks
├── docs/                          Threat model, privacy, install guide
├── test/                          node:test suites (no external test runner)
└── .github/workflows/ci.yml       macOS / Linux / Windows CI on Node 20 & 22
```

**Sync loop.** The extension's service worker calls `GET /api/session`, then polls `GET /api/extension/snapshot` every minute (and on browser start, install, popup open or manual refresh). It rebuilds dynamic declarativeNetRequest rules for your custom block list (priority 2) and allow list (priority 3) and registers or unregisters the three MAIN-world guard scripts according to the five toggles. It then posts a heartbeat; the dashboard treats the shield as connected for five minutes after the last heartbeat.

**Scanning.** A scan runs eight checks through `scanner.js`. The score is the weighted share of earned points (pass = full weight, warn/unknown = half, fail = zero). Checks that cannot be verified on the current OS or without permissions are reported as *Unverified* — never as a pass. Only one scan can run at a time.

**Triage details.** Quick file checks are a fast triage layer, not an antivirus. The bundled hash store only contains EICAR antivirus test-file hashes so you can safely verify detection; everything else is filename, position, permission-bit and script-content heuristics with explicit reasons. Scripts inside recognised development projects (`package.json`, `.git`, `pyproject.toml`, …) are not flagged merely for living on the Desktop or in Downloads — content, hash and filename checks still apply.

## Privacy & security

- **Loopback only.** The server binds `127.0.0.1` (not `0.0.0.0`). Every API route except `/api/session` and `/api/health` requires the per-process random session token, compared in constant time.
- **No cross-origin access.** API requests with a foreign `Origin` are rejected. CORS is granted only to `chrome-extension://` / `moz-extension://` origins. The dashboard ships a strict CSP (`script-src 'self'`), `X-Content-Type-Options: nosniff`, `X-Frame-Options: DENY`, `Referrer-Policy: no-referrer`, `Cross-Origin-Resource-Policy: same-origin` and a restrictive `Permissions-Policy`.
- **No shell.** OS checks call fixed binaries through `execFile` with argument arrays; no shell strings are constructed from user input.
- **Private local data.** Config, activity and scan data live in a `0700` directory with `0600` files, written atomically (temp file + rename). They never leave your machine.
- **Safe rendering.** Dashboard and extension UIs build DOM nodes with `textContent` — extension names, URLs and file paths from disk are never interpreted as HTML.
- **No telemetry, no cloud AI, no accounts, no remote filter updates.**

More detail: [`docs/PRIVACY.md`](docs/PRIVACY.md) · [`docs/THREAT-MODEL.md`](docs/THREAT-MODEL.md) · [`SECURITY.md`](SECURITY.md)

## Honest limits — what Matrix Protector does **not** do

No local tool can honestly promise to make you unhackable. Matrix Protector is designed to **reduce everyday exposure** and tell you what it found and what it could not check.

- **It is not antivirus** and has no real-time file scanning, behavioural monitoring or ransomware rollback. File triage uses known test hashes, filename deception rules and script heuristics. It can miss malware and occasionally flags harmless scripts in Downloads/temp/Desktop.
- **It can now detect some kernel firmware indicators** (kernel taint, lockdown mode, Secure Boot status) and **audit browser extensions for compromise indicators** (suspicious policies, sideloading capabilities, developer mode), but these are local evidence flags — not proof of compromise or guarantee of security.
- **Fingerprint cloaking reduces casual fingerprinting only.** It cannot make you anonymous, does not hide your IP address, and is detectable by sophisticated scripts. Subtle canvas noise can break canvas-heavy apps or sites that validate pixel-exact output — switch *Fingerprint cloak* off in Web Shield if something misbehaves.
- **The browser compromise audit is based on extension manifest analysis only.** It cannot see an extension's server-side behaviour, what data it exfiltrates, or whether a seemingly harmless extension is malicious. The kernel/firmware checks expose configuration weaknesses, not active compromise.
- **Ad blocking is a curated seed list** of 165 domains, not a comprehensive filter subscription. First-party ads, unlisted networks and sponsored content will get through. The popup blocker may occasionally block a legitimate popup that isn't tied to a user gesture.
- **Suspicious-site warnings classify the URL only** (host, path and query) with local heuristics. They do not inspect page content, run a reputation service, or know about freshly compromised legitimate sites. False positives and false negatives happen. A high-risk warning is a strong hint, not proof.
- **AI Peek Guard reads extension manifests only.** It cannot see what an extension actually does, what its server does with data, or whether a seemingly harmless extension is an AI tool in disguise. It never disables anything.
- **OS checks depend on your OS and permissions.** For example, the Windows Firewall check reads localized `netsh` output, BitLocker status may need elevation, and newer Linux setups (containers, cloud images, LUKS under LVM/overlays) may return *Unverified*. Unverified is not a pass.
- **The bot is not a general-purpose assistant or an LLM.** It routes a fixed set of commands and will politely decline anything else.
- **Extension scope:** Chromium browsers (Chrome, Edge, Brave, Arc, Vivaldi, Opera, Chromium — Chrome 110+ as declared in the extension manifest). Firefox profiles are audited by AI Peek Guard, but the Matrix Protector Shield extension does not run in Firefox yet. Safari is not supported.
- **`Load unpacked` is a developer install.** The extension is distributed as source/ZIP, not through browser web stores, so the browser will warn on developer-mode extensions and they may be disabled on browser restart unless developer mode stays on.
- **A clean scan is not a guarantee.** It means the checks that ran found nothing, not that your device is uncompromised.

If you need verified protection against targeted attacks, pair this with your OS's built-in protections, a reputable antivirus/EDR suite, full-disk encryption, timely updates and a password manager with phishing-resistant MFA.

## Testing

```bash
npm test          # node:test suites: intel, store, file scanner, extension rules, server, bot
npm run check     # syntax + JSON + manifest references + DNR rules + brand assets
```

CI runs the tests and checks on macOS, Linux and Windows with Node 20 and 22 (`.github/workflows/ci.yml`).

## Contributing

Issues and pull requests are welcome — see [`CONTRIBUTING.md`](CONTRIBUTING.md). In particular, PRs that add well-reviewed tracker domains, improve classification rules with tests, add honest OS checks or fix false positives are valuable.

## License

[MIT](LICENSE) © Matrix Protector contributors. Free to use, modify and share.
