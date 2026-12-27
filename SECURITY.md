# Security policy

Matrix Protector is a defensive, local-first tool. We take reports about
vulnerabilities in this codebase seriously and appreciate responsible
disclosure.

## Reporting a vulnerability

**Do not open a public issue for a suspected vulnerability.**

Instead, use GitHub's private vulnerability reporting on the repository
(**Security → Report a vulnerability**), or contact the maintainers privately
through the repository's listed security contact. If neither is available, open
a minimal issue asking for a private channel without disclosing details.

Please include, where possible:

- a description of the issue and its impact;
- affected version/commit and OS/browser;
- steps to reproduce or a proof of concept;
- any suggested fix or mitigation.

We aim to acknowledge reports within a few days and to keep you updated while
we investigate. Please give us a reasonable opportunity to release a fix before
public disclosure.

## In scope

Vulnerabilities in Matrix Protector's own code, for example:

- bypassing the loopback-only bind, token authentication, same-origin/CORS
  checks or security headers in `src/server.js`;
- path traversal or arbitrary file read/write through static serving, export or
  extension packaging routes;
- command or argument injection in OS checks (`src/core/system.js`), which are
  supposed to use `execFile` with fixed binaries and argument arrays;
- cross-site scripting or DOM injection in the dashboard (`src/web/`) or
  extension UIs/overlay (`extension/src/`) caused by untrusted URLs, extension
  manifests, file names or events;
- the extension making network requests to hosts other than the local bot, or
  syncing data anywhere else;
- permission, guard or declarativeNetRequest logic that silently fails open in
  a way a page can exploit to break the advertised protections;
- secret/credential leakage in logs, exports or the data directory permissions.

## Out of scope (by design)

The following are documented limitations rather than vulnerabilities:

- **A local process or user with your privileges** reading the session token
  from loopback `/api/session`, reading/writing the data directory, or calling
  OS tools. Loopback plus a per-process token is not an OS-level isolation
  boundary against code already running as you.
- **The extension's broad permissions** (`<all_urls>` etc.). They are disclosed
  and required for network blocking and page guards; the code's actual behavior
  is what matters for a report.
- **Inherent bypasses of heuristic protections**, such as:
  - malware missed by the small file-triage rules or hash list;
  - phishing URLs that do not match local heuristics;
  - unlisted ad/tracker domains or first-party ads;
  - sophisticated fingerprinting that defeats canvas/WebGL noise;
  - an extension that misbehaves despite benign-looking manifest permissions;
  - kernel-, firmware-, OS- or browser-level compromise.
- **The dashboard being reachable on `127.0.0.1`** — that is the intended
  design.
- **Denial of service by a local user** (e.g. deleting data files or
  exhausting disk) — outside the trust boundary.
- **Reports from automated scanners** without a concrete, reproducible issue
  in this codebase.

## Security design summary

- The HTTP server binds `127.0.0.1` only. `/api/session` returns a random
  per-process token; all other API routes (except `/api/health`) require it via
  `X-Matrix-Token` and compare it in constant time. POSIX-style POSTs must send
  `Content-Type: application/json`; bodies are limited to 64 KB and parsed as
  JSON objects.
- Foreign `Origin` headers on API requests are rejected with 403. CORS is
  granted only to extension origins. The dashboard runs under a strict CSP
  without inline or third-party scripts; dashboard rendering builds DOM nodes
  with `textContent`.
- OS probes run through `execFile` with fixed programs and argument arrays; no
  shell is invoked. User-controlled domain strings are normalized and
  validated before storage.
- Static file serving resolves paths under `src/web` or `assets/brand` and
  rejects traversal, hidden path segments and non-files.
- Local data lives in a `0700` directory with atomic `0600` writes.
- See [`docs/THREAT-MODEL.md`](docs/THREAT-MODEL.md) and
  [`docs/PRIVACY.md`](docs/PRIVACY.md) for details.

## Supported versions

Security fixes go to the latest released minor line (currently 1.0.x). This is
a community project; there is no bug bounty or guaranteed response window.
