import { timingSafeEqual } from 'node:crypto';
import fs from 'node:fs';
import fsp from 'node:fs/promises';
import http from 'node:http';
import path from 'node:path';
import { BIND_HOST, DEFAULT_PORT, VERSION } from './core/constants.js';
import { brandDir, extensionDir, projectRoot } from './core/paths.js';
import { MatrixProtectorService } from './core/service.js';
import { AppError, createToken, isObject, nowIso } from './core/util.js';

const JSON_LIMIT = 64 * 1024;
const EXTENSION_ORIGIN_RE = /^(?:chrome|moz)-extension:\/\/[a-z0-9-]+$/i;

const MIME = {
  '.html': 'text/html; charset=utf-8',
  '.js': 'text/javascript; charset=utf-8',
  '.mjs': 'text/javascript; charset=utf-8',
  '.css': 'text/css; charset=utf-8',
  '.json': 'application/json; charset=utf-8',
  '.svg': 'image/svg+xml; charset=utf-8',
  '.png': 'image/png',
  '.jpg': 'image/jpeg',
  '.jpeg': 'image/jpeg',
  '.webp': 'image/webp',
  '.ico': 'image/x-icon',
  '.txt': 'text/plain; charset=utf-8',
  '.md': 'text/markdown; charset=utf-8'
};

const SECURITY_HEADERS = {
  'X-Content-Type-Options': 'nosniff',
  'Referrer-Policy': 'no-referrer',
  'X-Frame-Options': 'DENY',
  'Cross-Origin-Resource-Policy': 'same-origin',
  'Permissions-Policy': 'camera=(), microphone=(), geolocation=(), payment=(), usb=()',
  'Content-Security-Policy': "default-src 'self'; script-src 'self'; style-src 'self' 'unsafe-inline'; img-src 'self' data:; connect-src 'self'; font-src 'self'; object-src 'none'; base-uri 'none'; form-action 'self'; frame-ancestors 'none'"
};

function isExtensionOrigin(origin) {
  return Boolean(origin) && EXTENSION_ORIGIN_RE.test(origin);
}

function isSameOrigin(origin, host) {
  if (!origin || !host) return false;
  try {
    const parsed = new URL(origin);
    return parsed.host === host && (parsed.protocol === 'http:' || parsed.protocol === 'https:');
  } catch {
    return false;
  }
}

function originKind(req) {
  const origin = req.headers.origin;
  if (!origin) return 'none';
  if (isExtensionOrigin(origin)) return 'extension';
  if (isSameOrigin(origin, req.headers.host)) return 'same';
  return 'foreign';
}

function setCorsHeaders(res, origin) {
  if (!isExtensionOrigin(origin)) return;
  res.setHeader('Access-Control-Allow-Origin', origin);
  res.setHeader('Vary', 'Origin');
  res.setHeader('Access-Control-Allow-Methods', 'GET, POST, OPTIONS');
  res.setHeader('Access-Control-Allow-Headers', 'Content-Type, X-Matrix-Token, X-Matrix-Client');
  res.setHeader('Access-Control-Max-Age', '600');
}

function sendJson(res, status, payload, extraHeaders = {}) {
  const body = JSON.stringify(payload);
  res.writeHead(status, {
    'Content-Type': 'application/json; charset=utf-8',
    'Content-Length': Buffer.byteLength(body),
    'Cache-Control': 'no-store',
    ...extraHeaders
  });
  res.end(body);
}

function readBody(req) {
  return new Promise((resolve, reject) => {
    const chunks = [];
    let size = 0;
    let tooLarge = false;
    req.on('data', (chunk) => {
      size += chunk.length;
      if (size > JSON_LIMIT) {
        tooLarge = true;
        return;
      }
      chunks.push(chunk);
    });
    req.on('end', () => {
      if (tooLarge) return reject(new AppError(413, 'Request body is too large.', 'body-too-large'));
      const raw = Buffer.concat(chunks).toString('utf8').trim();
      if (!raw) return resolve({});
      try {
        const parsed = JSON.parse(raw);
        if (!isObject(parsed)) return reject(new AppError(400, 'Request body must be a JSON object.', 'invalid-json'));
        resolve(parsed);
      } catch {
        reject(new AppError(400, 'Request body is not valid JSON.', 'invalid-json'));
      }
    });
    req.on('error', () => reject(new AppError(400, 'Could not read the request body.', 'request-error')));
  });
}

function tokensMatch(expected, received) {
  if (typeof received !== 'string' || received.length !== expected.length) return false;
  try {
    return timingSafeEqual(Buffer.from(expected, 'utf8'), Buffer.from(received, 'utf8'));
  } catch {
    return false;
  }
}

function within(root, candidate) {
  const resolvedRoot = path.resolve(root);
  const resolved = path.resolve(candidate);
  return resolved === resolvedRoot || resolved.startsWith(resolvedRoot + path.sep);
}

async function serveStatic(req, res, pathname) {
  let relative;
  let root;
  if (pathname.startsWith('/brand/')) {
    root = brandDir();
    relative = pathname.slice('/brand/'.length);
  } else {
    root = path.join(projectRoot(), 'src', 'web');
    relative = pathname === '/' ? 'index.html' : pathname.slice(1);
  }
  if (!relative || relative.includes('\0')) return false;
  let decoded;
  try {
    decoded = decodeURIComponent(relative);
  } catch {
    return false;
  }
  if (decoded.split(/[\\/]/).some((part) => part === '..' || part.startsWith('.'))) return false;
  const candidate = path.join(root, decoded);
  if (!within(root, candidate)) return false;
  let stat;
  try {
    stat = await fsp.stat(candidate);
  } catch {
    return false;
  }
  if (!stat.isFile()) return false;
  const ext = path.extname(candidate).toLowerCase();
  const headers = {
    ...SECURITY_HEADERS,
    'Content-Type': MIME[ext] || 'application/octet-stream',
    'Content-Length': stat.size,
    'Cache-Control': ext === '.html' || ext === '.js' || ext === '.css' ? 'no-store' : 'public, max-age=3600'
  };
  res.writeHead(200, headers);
  if (req.method === 'HEAD') {
    res.end();
    return true;
  }
  fs.createReadStream(candidate).pipe(res);
  return true;
}

/**
 * Start the local Matrix Protector dashboard + API.
 * Binds loopback only. All API routes except /api/session require the
 * per-process session token.
 */
export async function startServer(options = {}) {
  const {
    dataDir,
    port = DEFAULT_PORT,
    host = BIND_HOST,
    quiet = false,
    scanner,
    platform = process.platform,
    home,
    env = process.env
  } = options;

  const service = new MatrixProtectorService({ dataDir, scanner, platform, home, env });
  await service.init();
  const token = options.token || createToken(24);
  const extensionPath = extensionDir();
  const packageFile = path.join(projectRoot(), 'dist', `matrix-protector-extension-${VERSION}.zip`);

  const handler = async (req, res) => {
    try {
      const method = req.method || 'GET';
      const origin = req.headers.origin;
      const kind = originKind(req);
      const headerHost = req.headers.host || '';

      if (kind === 'extension') setCorsHeaders(res, origin);
      if (req.url && req.url.startsWith('/api/')) {
        if (kind === 'foreign') throw new AppError(403, 'Cross-origin API requests are not allowed.', 'forbidden-origin');
        if (method === 'OPTIONS') {
          res.writeHead(204, { 'Cache-Control': 'no-store' });
          res.end();
          return;
        }
      }

      if (method === 'GET' && (req.url === '/api/health' || req.url === '/healthz')) {
        sendJson(res, 200, { ok: true, app: 'Matrix Protector', version: VERSION });
        return;
      }

      const url = new URL(req.url || '/', `http://${headerHost || '127.0.0.1'}`);
      const pathname = url.pathname;

      if (!pathname.startsWith('/api/')) {
        if (method !== 'GET' && method !== 'HEAD') throw new AppError(405, 'Method not allowed.', 'method-not-allowed');
        const served = await serveStatic(req, res, pathname);
        if (!served) {
          res.writeHead(404, { ...SECURITY_HEADERS, 'Content-Type': 'text/plain; charset=utf-8' });
          res.end('Not found');
        }
        return;
      }

      if (method === 'GET' && pathname === '/api/session') {
        let packageAvailable = false;
        try {
          packageAvailable = (await fsp.stat(packageFile)).isFile();
        } catch {
          packageAvailable = false;
        }
        sendJson(res, 200, {
          token,
          app: 'Matrix Protector',
          version: VERSION,
          tokenHeader: 'X-Matrix-Token',
          extensionPath,
          extensionPackageAvailable: packageAvailable,
          extensionPackageName: packageAvailable ? path.basename(packageFile) : null
        });
        return;
      }

      const provided = req.headers['x-matrix-token'];
      if (!tokensMatch(token, typeof provided === 'string' ? provided : '')) {
        throw new AppError(401, 'Missing or invalid session token. Reload the dashboard or reconnect the extension.', 'unauthorized');
      }

      /* ----------------------------- GET routes ----------------------------- */
      if (method === 'GET' && pathname === '/api/status') {
        const status = await service.status();
        let packageAvailable = false;
        try {
          const stat = await fsp.stat(packageFile);
          packageAvailable = stat.isFile();
        } catch {
          packageAvailable = false;
        }
        sendJson(res, 200, {
          ...status,
          extensionPath,
          extensionPackageAvailable: packageAvailable,
          extensionPackageName: packageAvailable ? path.basename(packageFile) : null
        });
        return;
      }

      if (method === 'GET' && pathname === '/api/extension/snapshot') {
        sendJson(res, 200, {
          ...service.extensionSnapshot(),
          appVersion: VERSION,
          blockBuiltin: true
        });
        return;
      }

      if (method === 'GET' && pathname === '/api/extension/package') {
        let data;
        try {
          data = await fsp.readFile(packageFile);
        } catch {
          throw new AppError(404, 'The extension package has not been built yet. Run `npm run package:extension`.', 'package-missing');
        }
        res.writeHead(200, {
          'Content-Type': 'application/zip',
          'Content-Length': data.length,
          'Content-Disposition': `attachment; filename="${path.basename(packageFile)}"`,
          'Cache-Control': 'no-store',
          'X-Content-Type-Options': 'nosniff'
        });
        res.end(data);
        return;
      }

      if (method === 'GET' && pathname === '/api/export') {
        const status = await service.status();
        sendJson(res, 200, {
          exportedAt: nowIso(),
          format: 'matrix-protector-export-v1',
          status
        }, {
          'Content-Disposition': `attachment; filename="matrix-protector-report-${new Date().toISOString().slice(0, 10)}.json"`
        });
        return;
      }

      /* ----------------------------- POST routes ---------------------------- */
      if (method === 'POST') {
        const contentType = String(req.headers['content-type'] || '').toLowerCase();
        if (!contentType.startsWith('application/json')) {
          throw new AppError(415, 'Send JSON with Content-Type: application/json.', 'unsupported-media-type');
        }
        const body = await readBody(req);

        if (pathname === '/api/scan') {
          const mode = body.mode === 'full' ? 'full' : 'quick';
          const report = await service.runScan({ mode });
          sendJson(res, 200, { report, status: await service.status() });
          return;
        }

        if (pathname === '/api/classify') {
          const target = typeof body.url === 'string' ? body.url.slice(0, 2048) : '';
          if (!target.trim()) throw new AppError(400, 'Provide a url to classify.', 'missing-url');
          sendJson(res, 200, { result: await service.classify(target) });
          return;
        }

        if (pathname === '/api/shield/block') {
          const result = await service.blockDomain(String(body.domain || ''));
          sendJson(res, 200, { result, status: await service.status() });
          return;
        }
        if (pathname === '/api/shield/unblock') {
          const result = await service.unblockDomain(String(body.domain || ''));
          sendJson(res, 200, { result, status: await service.status() });
          return;
        }
        if (pathname === '/api/shield/allow') {
          const result = await service.allowDomain(String(body.domain || ''));
          sendJson(res, 200, { result, status: await service.status() });
          return;
        }
        if (pathname === '/api/shield/unallow') {
          const result = await service.unallowDomain(String(body.domain || ''));
          sendJson(res, 200, { result, status: await service.status() });
          return;
        }

        if (pathname === '/api/settings') {
          const result = await service.updateSettings(body.patch);
          sendJson(res, 200, { result, status: await service.status() });
          return;
        }

        if (pathname === '/api/bot') {
          const message = typeof body.message === 'string' ? body.message.slice(0, 1000) : '';
          if (!message.trim()) throw new AppError(400, 'Type a message for Matrix.', 'missing-message');
          const result = await service.botMessage(message);
          sendJson(res, 200, result);
          return;
        }

        if (pathname === '/api/extension/heartbeat') {
          const result = await service.recordHeartbeat({
            version: typeof body.version === 'string' ? body.version : undefined,
            browser: typeof body.browser === 'string' ? body.browser : undefined
          });
          sendJson(res, 200, { ok: true, ...result });
          return;
        }

        if (pathname === '/api/extension/event') {
          const result = await service.recordExtensionEvent(body);
          sendJson(res, 200, result);
          return;
        }

        if (pathname === '/api/activity/clear') {
          sendJson(res, 200, await service.clearActivity());
          return;
        }
      }

      throw new AppError(404, 'Not found.', 'not-found');
    } catch (error) {
      if (res.headersSent) {
        res.end();
        return;
      }
      if (error instanceof AppError) {
        sendJson(res, error.status, { error: { message: error.message, code: error.code } });
      } else {
        if (!quiet) console.error('[matrix-protector] request failed:', error);
        sendJson(res, 500, { error: { message: 'Something went wrong on this device. Check the terminal running Matrix Protector.', code: 'internal' } });
      }
    }
  };

  const server = http.createServer((req, res) => {
    handler(req, res).catch(() => {
      if (!res.headersSent) sendJson(res, 500, { error: { message: 'Unexpected server error.', code: 'internal' } });
    });
  });
  server.requestTimeout = 120_000;
  server.headersTimeout = 20_000;

  await new Promise((resolve, reject) => {
    const onError = (error) => reject(error);
    server.once('error', onError);
    server.listen(port, host, () => {
      server.off('error', onError);
      resolve();
    });
  });

  const address = server.address();
  const actualPort = typeof address === 'object' && address ? address.port : port;
  const baseUrl = `http://${host}:${actualPort}`;

  return {
    server,
    service,
    token,
    port: actualPort,
    host,
    baseUrl,
    extensionPath,
    packageFile,
    async close() {
      await new Promise((resolve) => server.close(() => resolve()));
    }
  };
}
