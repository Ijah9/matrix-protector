# Privacy

**Short version:** Matrix Protector runs entirely on your computer. It makes no
outbound network connections, has no accounts, no telemetry, no analytics and
no cloud AI. Your data stays in a private folder on your machine until you
delete it.

## No telemetry or cloud processing

- The Node.js service, dashboard, CLI and bot never contact a remote host.
- The bot (*Matrix*) is a deterministic intent router in `src/core/bot.js`. It
  does not call an LLM or any network service.
- The extension's only network destination is the local bot at
  `http://127.0.0.1:47831` (or `localhost`). Its manifests reference no remote
  scripts, fonts, images or update endpoints.
- The dashboard loads only same-origin assets. Its CSP is
  `default-src 'self'` with no external origins.

## Loopback only

The dashboard and API bind `127.0.0.1`, never `0.0.0.0`. Requests to API routes
(other than `/api/session` and the informational `/api/health`) need the random
per-process token delivered in `X-Matrix-Token`. Requests carrying a foreign
`Origin` header are rejected (403). CORS is granted only to `chrome-extension://`
and `moz-extension://` origins so the local extension can sync.

This protects against random websites poking your local API. It does **not**
protect against other processes running as your user — they can read the token
just as the dashboard does. Use OS accounts and permissions to isolate
untrusted local software.

## What is stored locally

Data lives in the Matrix Protector data directory:

| OS | Default location |
| --- | --- |
| macOS | `~/Library/Application Support/Matrix Protector` |
| Linux | `$XDG_DATA_HOME/matrix-protector` or `~/.local/share/matrix-protector` |
| Windows | `%LOCALAPPDATA%\Matrix Protector` |

Override with `MATRIX_PROTECTOR_HOME`. The directory is created `0700`; JSON
files are written atomically with mode `0600`.

| File | Contents | Retention |
| --- | --- | --- |
| `config.json` | Five shield toggles, custom block list (max 2,000), allow list (max 2,000), counters, last extension heartbeat (version and browser name) | Until changed or deleted |
| `activity.json` | Recent local events: scan summaries, shield list/setting changes, extension check-ins, blocked popups, blocked silent clipboard reads, warned/bypassed sites | Newest 300 entries; rolling on write |
| `scan-latest.json` | Latest posture report: check results, OS/platform info, open port summary, startup item names and reasons, extension manifests' names/descriptions/rules ratings, and paths of flagged files | Replaced on each scan; until deleted |

The dashboard shows up to 100 activity entries. **Clear activity** deletes
`activity.json` contents without touching the block/allow lists, settings or
latest scan. **Export** downloads a JSON copy of the current status and latest
scan to wherever your browser saves downloads.

`config.json` and the scan report survive **Clear activity**. To remove
everything, stop Matrix Protector and delete the data directory.

## Extension activity

- **URL checks:** When you open an http(s) page (not loopback), the content
  script has the background worker ask the local bot to classify the URL. The
  URL is processed in memory and never written to disk. The bot's answer (risk
  verdict and reasons) is returned to the extension. Only high-risk warnings and
  "Continue anyway" actions are recorded in the activity log, as the site host
  plus up to four reason labels.
- **Warned/bypassed sites:** recorded as host and reason labels in
  `activity.json`, not full URLs or page content.
- **Blocked popups / clipboard reads:** recorded as an event count and host in
  `activity.json`. No page content or clipboard contents are read by the
  extension's guard — it only refuses the page's request.
- **Extension settings and lists:** sync from the local bot every minute (and
  on browser start, install, popup open or manual refresh). The extension
  stores its last sync time, connected flag, last error, settings, and a
  transient session token in `chrome.storage.local` and service-worker memory.
- **AI Peek Guard** reads extension manifest files and Firefox
  `extensions.json` from browser profiles. It does not read extension storage,
  browsing history, cookies, page content or communications. The results are
  saved only in `scan-latest.json`.

## What the extension can see (be informed)

The extension requests `<all_urls>` host access because network-level ad/tracker
blocking, dynamic rules, warning overlays and MAIN-world guards require it. That
means, technically, the extension *could* read page content. In this codebase
it does not: the guards only patch specific browser APIs, the content script
only reads `location.href` to classify the URL and renders a warning when the
local bot says the page is high risk. You can verify this by reading
`extension/src/`.

The guards add local noise and gating:

- **Fingerprint cloak** makes canvas `getImageData`/`toDataURL` readbacks
  slightly noisy, replaces WebGL vendor/renderer strings, reports
  `hardwareConcurrency = 4`, `deviceMemory = 8` and `webdriver = false`. Changes
  are deterministic per session. Disable it for a site or globally if a
  canvas-heavy app breaks.
- **Popup blocker** refuses `window.open` and programmatic `_blank` /
  `javascript:` clicks unless they are tied to a recent real user gesture.
- **Clipboard peek guard** refuses page clipboard reads and
  `document.execCommand('paste')` without a recent gesture. It does not log
  clipboard content.
- **Suspicious-site warnings** classify the page URL via the local bot. If the
  bot is offline, the page simply loads without a warning.

## Permissions and OS access

The Node.js service reads local OS state to run scans:

- firewall, disk-encryption, listening-port, startup-item and hosts-file
  commands (via `execFile`, never a shell);
- file metadata and contents under your Downloads, Desktop and temp folders
  (quick scan) or home folder (full scan) for triage;
- browser profile folders for extension manifests.

It does not modify system settings, firewalls, extensions or files. It only
writes inside its data directory (and `dist/` when you run a packaging script).

Some checks need elevation or OS-specific tools; when unavailable they report
**Unverified** rather than guessing.

## Data you choose to share

The repository ships no analytics or crash reporting. If you paste scan output
into a bug report, remember that it can contain local paths, extension names
and startup item names. Review and redact before posting publicly.

## Children and sensitive data

The tool is not directed at children and has no user profiles or accounts. Do
not add secrets, credentials or personal data to block lists, settings or
issues. There is no vault feature in this project.
