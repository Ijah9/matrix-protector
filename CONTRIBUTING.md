# Contributing to Matrix Protector

Thanks for wanting to help make local-first protection better. Contributions of
all sizes are welcome: bug reports, docs fixes, new tests, heuristic tuning,
audited tracker domains and OS check improvements.

## Ground rules

- **Stay local-first.** Do not add telemetry, remote calls, cloud AI, accounts,
  remote filter downloads or runtime dependencies without a compelling reason
  and prior discussion. The project intentionally has zero runtime
  dependencies.
- **Be honest about coverage.** Features should report what they could not
  check (`unknown`) rather than claiming a pass. Do not add marketing claims of
  complete protection.
- **No secrets in issues, PRs, block lists or test fixtures.** Use test domains
  and synthetic data. Never commit real credentials, tokens or malware.
- **Keep the CSP.** No inline `<script>`, inline event handlers or external
  resources in the dashboard or extension pages. Build DOM with `textContent`
  and `createElement`, not `innerHTML` with untrusted strings.
- **Respect privacy.** Extension content should only send the minimum needed
  (host or URL for classification) to the local bot, and must never log page
  content or clipboard data.

## Development setup

Requirements: Node.js 20+ (22 recommended). No `npm install` required.

```bash
npm run check             # syntax, JSON, manifest refs, DNR rules, assets
npm test                  # node:test suites (tests/*.test.mjs)
npm run build:extension   # regenerate extension/rules/ad-trackers.json
npm run package:extension # build dist/matrix-protector-extension-<version>.zip
npm run package:release   # build dist/matrix-protector-<version>.zip
node bin/matrix-protector.js start
```

After editing files under `extension/` or the manifest, run
`npm run build:extension`, then reload the unpacked extension in
`chrome://extensions`. After changing the version in `package.json`, run the
build script so `extension/manifest.json` stays in sync (`npm run check`
enforces this).

Tests must pass on macOS, Linux and Windows (see `.github/workflows/ci.yml`).
Use `os.tmpdir()`/`mkdtemp` for fixtures, avoid POSIX-only shell calls, and guard
mode-bit or platform-specific assertions with `process.platform`.

## Where to contribute

### Curated block list (`src/data/builtin-blocklist.js`)

Add a domain only if it is clearly an advertising, analytics, social-pixel,
telemetry, tag-manager or fingerprinting endpoint. Write entries in the
`['domain', 'Category']` shape with a short clarifying comment when needed.
Avoid:

- domains that primarily serve content or login (first-party services);
- breakage-prone CDNs or broadly shared infrastructure without a strong reason;
- anything you have not verified is tracker/ad related.

After editing, run `npm run build:extension` so the static DNR rules regenerate,
and check that `npm run check` passes.

### Classification rules (`src/core/intel.js`)

Rules must not make network requests. False positives matter: a "dangerous"
verdict blocks a page with a full-screen warning. Add tests for both the new
signal and nearby benign URLs (for example official brand domains, plain
`https://example.com/`).

### File triage and script heuristics (`src/core/scanner.js`)

Keep rules transparent, bounded and explainable. Every score contribution
should come with a human-readable reason. Prefer signals with low false-positive
rates; suppression for normal development files (scripts inside a project with
`package.json`, `.git`, `pyproject.toml`, etc.) exists for that reason. Add
tests using temp fixtures, never real malware.

### OS checks (`src/core/system.js`)

Use `execFile` via `run()` with fixed binaries and argument arrays — never a
shell string. If a tool is unavailable or output is unparseable, return
`unknown` with a clear detail and remediation. Parsing helpers should be pure
and exported where practical so they can be unit tested.

### Extension (`extension/`)

- Manifest permissions should stay as narrow as the features allow. Any new
  permission needs a privacy note in `docs/PRIVACY.md` and `README.md`.
- MAIN-world guards must remain gated by their setting, bail out safely and
  never break a page. Prefer feature detection and narrow patching.
- The background worker must talk only to `http://127.0.0.1:47831`. Keep rule
  and guard registration failures from marking the bot offline.
- Content scripts must not trust page messages; validate structure and source.

## Pull request checklist

- [ ] `npm run check` passes
- [ ] `npm test` passes (new behavior has tests)
- [ ] `extension/rules/ad-trackers.json` regenerated if the block list changed
- [ ] Docs updated if behavior, permissions, settings or limitations changed
- [ ] No secrets, real malware, personal paths or telemetry added
- [ ] Commits are focused and explain *why*

## Reporting bugs / requesting features

Open an issue with:

- what you expected and what happened;
- OS, Node version, browser and Matrix Protector version;
- steps to reproduce, and relevant CLI output or dashboard text after redacting
  local paths/personal data.

For security issues, follow [`SECURITY.md`](SECURITY.md) instead of opening a
public issue.

## Code style

- Plain modern ES modules; no build step for the Node code or dashboard.
- 2-space indentation, single quotes, semicolons, trailing commas in multiline
  literals. Match surrounding code.
- Keep comments useful and sparse; explain non-obvious constraints and security
  decisions.
- No new runtime dependencies; prefer Node built-ins (`node:test`,
  `node:assert/strict`, `node:http`, etc.).

By contributing, you agree your contributions are licensed under the project's
[MIT License](LICENSE).
