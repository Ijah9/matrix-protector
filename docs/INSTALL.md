# Install & usage guide

Matrix Protector has two pieces: a zero-dependency Node.js service/dashboard
and a Chromium browser extension. You can use the dashboard/CLI on its own, but
web protections need the extension.

## Requirements

- **Node.js 20 or newer** (Node 22 recommended). Check with `node --version`.
- A Chromium-based browser for the Shield extension: Chrome, Edge, Brave, Arc,
  Vivaldi, Opera or Chromium (see `minimum_chrome_version` in
  `extension/manifest.json`, currently 110).
- No `npm install` is needed: there are no runtime dependencies.

## 1. Get the code

```bash
git clone <your-fork-or-mirror-url> matrix-protector
cd matrix-protector
```

Or unpack the release archive (`dist/matrix-protector-1.0.0.zip`).

## 2. Start the local dashboard and bot

```bash
npm start
# equivalent: node bin/matrix-protector.js start
```

This binds `http://127.0.0.1:47831`, opens your browser, and prints the local
data folder and extension folder. Keep the terminal open while you use the
dashboard. Press `Ctrl+C` to stop.

Options:

```bash
node bin/matrix-protector.js start --port 47832    # another port (see note below)
node bin/matrix-protector.js start --no-open       # do not launch a browser
```

> **Port note:** the browser extension is hard-coded to talk to
> `http://127.0.0.1:47831`. Start the dashboard on the default port if you want
> the extension to sync settings, custom block/allow lists, blocked-popup stats
> and URL classifications. Built-in ad/tracker blocking, popup blocking, the
> fingerprint cloak and clipboard guard still work in the browser when the
> dashboard is not running or uses another port — they just run with the
> last-synced settings and built-in rules only.

## 3. Install the Shield extension

Build the ZIP (optional; the repository's `extension/` folder is already
loadable after `npm run build:extension`):

```bash
npm run build:extension      # regenerates extension/rules/ad-trackers.json
npm run package:extension    # -> dist/matrix-protector-extension-1.0.0.zip
```

You can install from the unpacked `extension/` folder directly, or unzip the
package into a folder you keep. Then:

1. Open `chrome://extensions` (or `edge://extensions`, `brave://extensions`,
   `vivaldi://extensions`).
2. Turn on **Developer mode** (top-right toggle).
3. Click **Load unpacked** and select the folder containing `manifest.json`
   (the `extension` folder, not its `src` subfolder).
4. Pin **Matrix Protector Shield** from the puzzle-piece menu if you want the
   toolbar icon.
5. Open the extension popup once, or wait up to a minute. The dashboard should
   show **Shield connected** in Web Shield and on Overview.

From the dashboard you can also use **Web Shield → Download extension** (the
ZIP must exist in `dist/`), and **Copy path** to get the folder path for
Load unpacked.

> Loading unpacked extensions requires developer mode to stay on in some
> Chromium builds; otherwise the browser may disable the extension on restart.
> Re-enable it in `chrome://extensions` and open the popup to reconnect. The
> extension is not distributed through browser web stores by this project.

**Firefox/Safari:** the Shield extension targets Chromium MV3 and does not run
in Firefox or Safari. AI Peek Guard still audits Firefox extension manifests
from profiles it finds.

## 4. Try the CLI

Run from the project folder while the dashboard may or may not be running
(both use the same local data directory):

```bash
node bin/matrix-protector.js scan            # quick posture scan
node bin/matrix-protector.js scan --full     # home-folder triage pass
node bin/matrix-protector.js status
node bin/matrix-protector.js check "https://paypal-secure-login.xyz/verify"
node bin/matrix-protector.js block ads.example.com
node bin/matrix-protector.js allow doubleclick.net
node bin/matrix-protector.js unallow doubleclick.net
node bin/matrix-protector.js unblock ads.example.com
node bin/matrix-protector.js extensions    # AI Peek Guard audit
node bin/matrix-protector.js bot "how protected am I?"
node bin/matrix-protector.js help
```

Add `--json` to `scan`, `status`, `check`, `extensions` and `bot` for
machine-readable output. The CLI and a running dashboard detect each other's
edits by re-reading the data files.

You can also invoke the CLI directly if you put it on your `PATH`:

```bash
npm link                 # optional, exposes `matrix-protector` globally
matrix-protector status
```

## 5. Use the dashboard

The dashboard has six views:

- **Overview** — posture score, open findings, eight-check checklist, four
  status tiles.
- **Matrix** — the local rule-based bot. It can run scans, check links, block
  or allow domains, toggle shield settings, summarize posture and audit
  extensions. It does not do open-ended conversation and never calls a cloud AI.
- **Web Shield** — five feature toggles, custom block/allow lists, the curated
  built-in block list count and categories, and extension setup/download.
- **AI Peek Guard** — per-extension risk cards, permissions flags, all-site/AI
  badges and filters. Rescan from here.
- **Activity** — recent local events; export a JSON report or clear history.
- **Settings & limits** — data folder, version, export and clear shortcuts,
  and a plain-language limits summary.

Changes to toggles and lists are saved by the local bot immediately and synced
to the extension within about a minute — or immediately via the popup's refresh
button or next popup toggle.

## Per-OS notes

### macOS

- Data directory: `~/Library/Application Support/Matrix Protector`.
- Firewall via `/usr/libexec/ApplicationFirewall/socketfilterfw`; FileVault via
  `fdesetup`; listening ports via `lsof`; startup items from LaunchAgents and
  LaunchDaemons.
- Some checks (e.g. FileVault status for some managed Macs) may show
  **Unverified** if the command cannot report status.

### Linux

- Data directory: `$XDG_DATA_HOME/matrix-protector` or
  `~/.local/share/matrix-protector`.
- Firewall via `ufw`, `firewall-cmd` or `nft`; disk encryption via `lsblk`/`cryptsetup`
  or `dmsetup`; listening ports via `ss` (iproute2); startup items from
  `~/.config/autostart`, `~/.config/systemd/user` and `/etc/xdg/autostart`.
- Distros without these tools report **Unverified**, not failure.
- Headless machines: the dashboard URL still works; `start --no-open` avoids
  trying to launch a browser.

### Windows

- Data directory: `%LOCALAPPDATA%\Matrix Protector`.
- Firewall via `netsh advfirewall`; disk encryption via BitLocker
  (`manage-bde` or PowerShell); listening ports via `netstat` + `tasklist`;
  startup items from Startup folders and the `HKCU`/`HKLM` Run keys.
- `netsh` output is localized; if the check cannot parse it, it shows
  **Unverified**. BitLocker detail may need an elevated shell.
- Use PowerShell or Windows Terminal for CLI examples.

## Updating

Pull the latest source, then:

```bash
npm run build:extension
npm run package:extension
```

Reload the extension in `chrome://extensions` (the reload icon on its card). If
the rules or manifest changed, reloading is required; if only the local bot or
dashboard changed, refresh the dashboard page.

## Uninstalling

1. Remove the extension in `chrome://extensions`.
2. Stop the dashboard (`Ctrl+C`).
3. Delete the project folder.
4. Delete the data directory listed above (or your `MATRIX_PROTECTOR_HOME`).
   This removes settings, lists, activity and the latest scan.

## Troubleshooting

| Symptom | Fix |
| --- | --- |
| Dashboard shows “Trying to reconnect” / boot error | Make sure `npm start` is still running. Reload the page. |
| “Port 47831 is already in use” | Another instance is running. Open `http://127.0.0.1:47831` or start with `--port <n>`. |
| Shield says “Not connected” | Load/reload the extension in `chrome://extensions`, check the popup for errors, and confirm the server runs on port 47831. |
| Download extension button is disabled | Run `npm run package:extension` first. |
| Extension popup shows “Bot offline” | Start `npm start` on port 47831, then hit Refresh in the popup. Static ad blocking still works offline. |
| A canvas/WebGL site breaks | Turn off **Fingerprint cloak** in Web Shield (or from the popup). |
| A legitimate popup is blocked | The popup was not tied to a click; open the link directly or report it via the feedback paths in `CONTRIBUTING.md`. |
| Scan shows **Unverified** checks | The OS tool was unavailable or its output could not be parsed; install the tool or run with appropriate permissions. Unverified is not a pass. |
| macOS Gatekeeper blocks `qlmanage` etc. | Not needed at runtime; only used to generate brand PNGs. |
