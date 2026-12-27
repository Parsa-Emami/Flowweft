import http from 'node:http';
import { readFile, realpath, stat } from 'node:fs/promises';
import { resolve, relative, extname, isAbsolute } from 'node:path';
import { pathToFileURL } from 'node:url';
import { validReadiness } from '../apps/web/src/lib/local-readiness.mjs';
import { validateRuntimeConfig } from '../apps/web/src/lib/runtime-config.mjs';

const types = { '.html': 'text/html; charset=utf-8', '.js': 'text/javascript; charset=utf-8', '.css': 'text/css; charset=utf-8', '.svg': 'image/svg+xml', '.png': 'image/png', '.webmanifest': 'application/manifest+json' };
const csp = "default-src 'none'; script-src 'self'; style-src 'self' 'unsafe-inline'; img-src 'self' data:; connect-src 'self'; manifest-src 'self'; base-uri 'none'; form-action 'none'; frame-ancestors 'none'; object-src 'none'";
const contractRoute = '/api/v1/contracts/validate';
const mappingRoute = '/api/v1/import/schema';
const uploadRoute = '/api/v1/import/upload';
const normalizeRoute = '/api/v1/import/normalize';
const identityRoute = '/api/v1/import/identity';
const readinessRoute = '/api/v1/import/readiness';
const maxUploadBytes = 16 * 1024 * 1024;
const storageDemoRoute = '/api/v1/storage/demo/commit';
const privateReadRoute = '/api/v1/private/read';
const postRoutes = new Set([privateReadRoute, storageDemoRoute, contractRoute, mappingRoute, uploadRoute, normalizeRoute, identityRoute, readinessRoute]);
const maxContractBytes = 65536;
const diagnosticRoute = '/api/v1/readiness';
const engineRoutes = new Set([diagnosticRoute, '/api/v1/health', '/api/v1/version']);

export function validateEngineBaseUrl(value) {
  if (value === null || value === undefined || value === '') return null;
  let url;
  try { url = new URL(value); } catch { throw new Error('Engine URL must be an absolute loopback HTTP URL.'); }
  if (url.protocol !== 'http:' || url.hostname !== '127.0.0.1' || !url.port ||
      url.username || url.password || url.pathname !== '/' || url.search || url.hash) {
    throw new Error('Engine URL must target http://127.0.0.1:<port> without credentials or extra path.');
  }
  const port = Number(url.port);
  if (!Number.isInteger(port) || port < 1 || port > 65535) throw new Error('Engine URL port is invalid.');
  return url;
}


const unavailable = Object.freeze({
  schema_version: 1, kind: 'local-readiness', engine: 'unavailable',
  providers: 'unavailable', storage: 'unavailable',
});

function readinessHandler(target, log) {
  // Log only state transitions. No headers, request data or engine exception text.
  let previous = '', remaining = 24;
  return (res, send) => {
    let finished = false, timer;
    const finish = (result = unavailable) => {
      if (finished) return;
      finished = true;
      clearTimeout(timer);
      if (res.destroyed || res.writableEnded) return;
      const { engine, providers, storage } = result;
      const state = [engine, providers, storage].join('/');
      if (state !== previous && remaining > 0) {
        remaining--;
        previous = state;
        log(JSON.stringify({ event: 'local_readiness', engine, providers, storage }));
      }
      send(state.includes('unavailable') ? 503 : 200, JSON.stringify(result));
    };
    if (!target) return finish();
    const upstream = http.get({
      hostname: target.hostname, port: Number(target.port), path: diagnosticRoute,
      headers: { host: target.host, accept: 'application/json' }, agent: false, maxHeaderSize: 4096,
    }, response => {
      response.on('error', () => finish());
      if (![200, 503].includes(response.statusCode) ||
          response.headers['content-type']?.split(';')[0].trim().toLowerCase() !== 'application/json') {
        response.destroy();
        finish();
        return;
      }
      let size = 0;
      const chunks = [];
      response.on('data', chunk => {
        size += chunk.length;
        if (size > 1024) {
          response.destroy();
          finish();
        } else chunks.push(chunk);
      });
      response.on('end', () => {
        let body;
        try { body = JSON.parse(Buffer.concat(chunks).toString('utf8')); } catch { return finish(); }
        if (!validReadiness(body, response.statusCode) || body.engine !== 'ready') return finish();
        finish(body);
      });
    });
    upstream.on('error', () => finish());
    timer = setTimeout(() => { upstream.destroy(); finish(); }, 5000);
    res.once('close', () => {
      if (!finished) { finished = true; clearTimeout(timer); upstream.destroy(); }
    });
  };
}

function proxyEngine(req, res, target, path, send, body = null) {
  const upstream = http.request({
    hostname: target.hostname,
    port: Number(target.port),
    path,
    method: body === null ? 'GET' : 'POST',
    headers: { host: target.host, accept: 'application/json', ...(body === null ? {} : { 'content-type': 'application/json', 'content-length': body.length }), ...([storageDemoRoute, privateReadRoute].includes(path) ? { origin: 'http://' + target.host } : {}) },
    timeout: path === privateReadRoute ? 14000 : 2500,
  }, response => {
    response.on('error', () => res.destroy());
    const headers = {
      'Content-Type': response.headers['content-type'] ?? 'application/json; charset=utf-8',
      'Cache-Control': 'no-store',
      'X-Content-Type-Options': 'nosniff',
    };
    if (response.headers['content-length']) headers['Content-Length'] = response.headers['content-length'];
    res.writeHead(response.statusCode ?? 502, headers);
    if (req.method === 'HEAD') {
      response.resume();
      res.end();
    } else {
      response.pipe(res);
    }
  });
  upstream.on('timeout', () => upstream.destroy(new Error('engine request timed out')));
  upstream.on('error', () => {
    if (!res.headersSent) send(503, '{"error":"engine_unavailable"}');
    else res.destroy();
  });
  res.once('close', () => { if (!res.writableEnded) upstream.destroy(); });
  upstream.end(body ?? undefined);
}

function proxyUpload(req, res, target, reject, path) {
  const descriptor = req.headers['x-flowweft-descriptor'];
  const length = req.headers['content-length'];
  if (typeof descriptor !== 'string' || descriptor.length > 8192 || !/^[A-Za-z0-9_-]+$/.test(descriptor)) {
    reject(422, 'INVALID_UPLOAD_DESCRIPTOR'); return;
  }
  if (req.headers['content-encoding'] || req.headers['content-disposition']) {
    reject(400, 'INVALID_UPLOAD_REQUEST'); return;
  }
  if ((req.headers['content-type'] ?? '').toLowerCase() !== 'application/octet-stream') {
    reject(415, 'INVALID_MEDIA_TYPE'); return;
  }
  if (length !== undefined && (!/^\d{1,10}$/.test(length) || Number(length) > maxUploadBytes)) {
    res.setHeader('Connection', 'close'); reject(413, 'SIZE_LIMIT_EXCEEDED'); return;
  }
  let total = 0, stopped = false;
  const upstream = http.request({
    hostname: target.hostname, port: Number(target.port), path, method: 'POST',
    headers: { host: target.host, accept: 'application/json',
      'content-type': 'application/octet-stream', 'x-flowweft-descriptor': descriptor,
      ...(length !== undefined ? { 'content-length': length } : {}) },
  }, response => {
    if (stopped || res.destroyed) { response.destroy(); return; }
    stopped = true;
    clearTimeout(timer);
    req.unpipe(upstream); req.resume();
    const headers = { 'Content-Type': 'application/json', 'Cache-Control': 'no-store',
      'X-Content-Type-Options': 'nosniff' };
    if (response.headers['content-length']) headers['Content-Length'] = response.headers['content-length'];
    res.writeHead(response.statusCode ?? 502, headers);
    response.on('error', () => res.destroy());
    response.pipe(res);
  });
  function stop(status, code) {
    if (stopped) return;
    stopped = true; clearTimeout(timer);
    req.unpipe(upstream); upstream.destroy(); req.resume();
    if (!res.destroyed && !res.headersSent) {
      res.setHeader('Connection', 'close'); reject(status, code);
    }
  }
  const timer = setTimeout(() => stop(408, 'TIME_LIMIT_EXCEEDED'), path === readinessRoute ? 17000 : 14000);
  req.on('data', chunk => {
    total += chunk.length;
    if (total > maxUploadBytes) stop(413, 'SIZE_LIMIT_EXCEEDED');
  });
  req.once('aborted', () => { stopped = true; clearTimeout(timer); upstream.destroy(); });
  req.once('error', () => stop(400, 'CANCELLED'));
  res.once('close', () => { clearTimeout(timer); if (!res.writableEnded) upstream.destroy(); });
  upstream.on('error', () => stop(503, 'ENGINE_UNAVAILABLE'));
  req.pipe(upstream); // backpressure; no request-sized buffer in the web proxy
}

// Use the same readable, confined index for startup, readiness and normal requests.
async function publicFile(root, path) {
  const resource = path === '/' ? '/index.html' : path;
  const filename = await realpath(resolve(root, '.' + resource));
  const diff = relative(root, filename);
  if (diff === '..' || diff.startsWith('../') || isAbsolute(diff) || !(await stat(filename)).isFile()) {
    throw new Error('Web resource is unavailable.');
  }
  const bytes = await readFile(filename);
  if (resource === '/index.html' && bytes.length === 0) throw new Error('Empty web index.');
  return { filename, bytes };
}

function versionedAsset(path) {
  // Support existing hexadecimal suffixes and Vite's URL-safe build IDs.
  const token = /^\/assets\/[\w.-]+-([0-9a-fA-F]{3,}|[\w-]{8,})\.(?:js|css)$/.exec(path)?.[1];
  return Boolean(token && (/^[0-9a-f]+$/i.test(token) || /[A-Z0-9]/.test(token)));
}

export function createWebServer({ root, config, projectId, engineBaseUrl = null, logReadiness = () => {} }) {
  const valid = validateRuntimeConfig(config, projectId);
  const engineTarget = validateEngineBaseUrl(engineBaseUrl);
  const diagnostics = readinessHandler(engineTarget, logReadiness);
  const publicRoot = resolve(root);
  return http.createServer({ requestTimeout: 15000, headersTimeout: 10000, keepAliveTimeout: 5000, maxHeaderSize: 16384 }, async (req, res) => {
    res.setHeader('Content-Security-Policy', csp);
    res.setHeader('X-Content-Type-Options', 'nosniff');
    res.setHeader('Referrer-Policy', 'no-referrer');
    res.setHeader('Permissions-Policy', 'camera=(), microphone=(), geolocation=()');
    res.setHeader('X-Frame-Options', 'DENY');
    res.setHeader('Cache-Control', 'no-store');
    const send = (status, body, type = 'application/json; charset=utf-8') => {
      if (res.headersSent) { res.destroy(); return; }
      res.writeHead(status, { 'Content-Type': type, 'Content-Length': Buffer.byteLength(body) });
      res.end(req.method === 'HEAD' ? undefined : body);
    };
    const localAuthority = /^(?:localhost|127\.0\.0\.1|\[::1\])(?::([0-9]{1,5}))?$/i.exec(req.headers.host ?? '');
    if (!localAuthority || req.headersDistinct.host?.length !== 1 ||
        Number(localAuthority[1] ?? 80) !== req.socket.localPort) {
      send(403, '{"error":"invalid_host"}');
      return;
    }
    if (!['GET', 'HEAD'].includes(req.method ?? '') && !(req.method === 'POST' && postRoutes.has((req.url ?? '').split('?')[0]))) { res.setHeader('Allow', 'GET, HEAD'); send(405, '{"error":"method_not_allowed"}'); return; }
    let path;
    try {
      path = decodeURIComponent((req.url ?? '/').split('?')[0]);
      if (!path.startsWith('/') || path.includes('\\') || path.includes('\0') || path.split('/').some(part => part.startsWith('.'))) throw new Error();
    } catch { send(400, '{"error":"invalid_path"}'); return; }
    if (path === '/healthz') { send(200, '{"status":"ok","scope":"web-shell"}'); return; }
    if (path === '/readyz') {
      try { await publicFile(publicRoot, '/index.html'); send(200, '{"status":"ready","scope":"web-workspace"}'); }
      catch { send(503, '{"status":"not_ready","scope":"web-workspace"}'); }
      return;
    }
    if (postRoutes.has(path)) {
      const isDemo = path === storageDemoRoute;
      const isPrivate = path === privateReadRoute;
      const maximum = isDemo || isPrivate ? 256 : maxContractBytes;
      const reject = (status, error_code) => send(status, JSON.stringify({
        schema_version: 1, kind: isPrivate ? 'private-api-error' : isDemo ? 'storage-demo-error' : path === readinessRoute ? 'readiness-error' : path === identityRoute ? 'identity-error' : path === normalizeRoute ? 'normalization-error' : path === uploadRoute ? 'upload-error' : path === mappingRoute ? 'mapping-error' : 'validation-error', status: 'rejected', error_code,
        ...(isDemo || isPrivate ? {} : { scope: path === readinessRoute ? 'readiness-only' : path === identityRoute ? 'identity-only' : path === normalizeRoute ? 'normalization-only' : path === uploadRoute ? 'upload-only' : path === mappingRoute ? 'schema-only' : 'contract-only' }), committed: false,
        ...([uploadRoute, normalizeRoute, identityRoute, readinessRoute].includes(path) ? { retained: false } : {}),
        ...(path === mappingRoute ? { fields: [] } : {}),
      }));
      if (req.method !== 'POST') { res.setHeader('Allow', 'POST'); reject(405, 'INVALID_CONTRACT'); return; }
      if ((req.url ?? '').includes('?')) { reject(400, 'INVALID_CONTRACT'); return; }
      const origin = req.headers.origin;
      if ((isDemo || isPrivate || origin !== undefined) && origin !== 'http://' + req.headers.host) { reject(403, 'INVALID_ORIGIN'); return; }
      if (isPrivate && (req.headers['content-encoding'] || req.headers['content-disposition'])) { reject(400, 'API_INVALID_REQUEST'); return; }
      if ([uploadRoute, normalizeRoute, identityRoute, readinessRoute].includes(path)) {
        if (!engineTarget) { reject(503, 'ENGINE_UNAVAILABLE'); return; }
        proxyUpload(req, res, engineTarget, reject, path); return;
      }
      if ((req.headers['content-type'] ?? '').split(';')[0].trim().toLowerCase() !== 'application/json') {
        reject(415, 'INVALID_MEDIA_TYPE'); return;
      }
      if (!engineTarget) { reject(503, 'ENGINE_UNAVAILABLE'); return; }
      const declared = req.headers['content-length'];
      if (declared !== undefined && (!/^\d+$/.test(declared) || Number(declared) > maximum)) {
        res.setHeader('Connection', 'close'); reject(413, 'SIZE_LIMIT_EXCEEDED'); return;
      }
      let size = 0;
      const chunks = [];
      let ended = false;
      const timer = setTimeout(() => {
        if (!ended) {
          ended = true; res.setHeader('Connection', 'close');
          reject(408, 'TIME_LIMIT_EXCEEDED'); req.resume();
        }
      }, 2000);
      req.on('data', chunk => {
        if (ended) return;
        size += chunk.length;
        if (size > maximum) {
          ended = true; clearTimeout(timer); res.setHeader('Connection', 'close');
          reject(413, 'SIZE_LIMIT_EXCEEDED'); return;
        }
        chunks.push(chunk);
      });
      req.once('end', () => {
        clearTimeout(timer);
        if (ended || res.destroyed) return;
        ended = true;
        proxyEngine(req, res, engineTarget, path, (_, __) => reject(503, 'ENGINE_UNAVAILABLE'), Buffer.concat(chunks));
      });
      req.once('close', () => clearTimeout(timer));
      req.once('error', () => clearTimeout(timer));
      return;
    }
    if (path === '/api' || path.startsWith('/api/')) {
      if (!engineRoutes.has(path)) { send(404, '{"error":"route_not_implemented"}'); return; }
      if (req.headers.origin !== undefined && req.headers.origin !== 'http://' + req.headers.host) {
        send(403, '{"error":"invalid_origin"}');
        return;
      }
      if (req.method !== 'GET') { res.setHeader('Allow', 'GET'); send(405, '{"error":"method_not_allowed"}'); return; }
      if ((req.url ?? '').includes('?')) { send(400, '{"error":"query_not_supported"}'); return; }
      if (req.headers['transfer-encoding'] || (req.headers['content-length'] ?? '0') !== '0') {
        res.setHeader('Connection', 'close');
        send(400, '{"error":"invalid_request"}');
        return;
      }
      if (path === diagnosticRoute) return diagnostics(res, send);
      if (!engineTarget) { send(503, '{"error":"engine_unavailable"}'); return; }
      proxyEngine(req, res, engineTarget, path, send);
      return;
    }
    if (path === '/runtime-config.json') { send(200, JSON.stringify(valid)); return; }
    const asset = path.startsWith('/assets/');
    if (!(asset || ['/', '/index.html', '/icon.svg', '/manifest.webmanifest', '/robots.txt'].includes(path))) { send(404, '{"error":"not_found"}'); return; }
    try {
      const { filename, bytes } = await publicFile(publicRoot, path);
      const immutable = versionedAsset(path) && filename === resolve(publicRoot, '.' + path);
      res.writeHead(200, { 'Content-Type': types[extname(filename)] ?? 'application/octet-stream', 'Content-Length': bytes.length, 'Cache-Control': immutable ? 'public, max-age=31536000, immutable' : 'no-store' });
      res.end(req.method === 'HEAD' ? undefined : bytes);
    } catch { send(404, '{"error":"not_found"}'); }
  });
}

if (process.argv[1] && import.meta.url === pathToFileURL(resolve(process.argv[1])).href) {
  const args = process.argv.slice(2);
  const options = { host: '127.0.0.1', port: '4173', root: 'dist/web', config: 'ops/web/runtime-config.json', 'engine-url': null };
  for (let i = 0; i < args.length; i += 2) {
    const key = args[i].slice(2);
    if (!args[i].startsWith('--') || !Object.hasOwn(options, key) || !args[i + 1]) {
      throw new Error('Usage: node scripts/serve-web.mjs [--host 127.0.0.1] [--port 4173] [--root dist/web] [--config path] [--engine-url http://127.0.0.1:4174]');
    }
    options[key] = args[i + 1];
  }
  if (!['127.0.0.1', '::1'].includes(options.host)) throw new Error('Bind to loopback and use the documented TLS proxy.');
  const port = Number(options.port);
  if (!Number.isInteger(port) || port < 1 || port > 65535) throw new Error('Invalid port.');
  const product = JSON.parse(await readFile(new URL('../ops/web/brand.json', import.meta.url), 'utf8'));
  const config = JSON.parse(await readFile(resolve(options.config), 'utf8'));
  try { await publicFile(resolve(options.root), '/index.html'); }
  catch { throw new Error('A readable, nonempty web index is required inside the selected root.'); }
  const server = createWebServer({ root: options.root, config, projectId: product.slug, engineBaseUrl: options['engine-url'], logReadiness: line => console.log(line) });
  server.maxRequestsPerSocket = 1000;
  server.on('error', error => {
    console.error(JSON.stringify({ event: 'web_failed', code: error.code === 'EADDRINUSE' ? 'PORT_BUSY' : 'LISTEN_FAILED' }));
    process.exitCode = 1;
  });
  server.listen(port, options.host, () => console.log(JSON.stringify({
    service: product.slug + '-web',
    host: options.host,
    port,
    engineProxyConfigured: Boolean(options['engine-url']),
  })));
  for (const signal of ['SIGINT', 'SIGTERM']) process.once(signal, () => {
    server.close(() => process.exit(0));
    setTimeout(() => { server.closeAllConnections(); process.exit(1); }, 10000).unref();
  });
}
