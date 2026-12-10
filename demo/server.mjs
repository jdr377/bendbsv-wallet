import http from 'node:http';
import https from 'node:https';
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
const PORT = Number(process.env.PORT ?? 4173);

const ONESAT_STACK_URL = (process.env.ONESAT_STACK_URL ?? 'http://127.0.0.1:18080/1sat').replace(/\/+$/, '');
const ARC_URL = (process.env.ARC_URL ?? 'https://arc.taal.com').replace(/\/+$/, '');
const HEADER_SERVICE_URL = (process.env.HEADER_SERVICE_URL ?? 'https://api.whatsonchain.com/v1/bsv/main').replace(/\/+$/, '');

const MIME = {
  '.html': 'text/html; charset=utf-8',
  '.mjs': 'application/javascript; charset=utf-8',
  '.js': 'application/javascript; charset=utf-8',
  '.json': 'application/json; charset=utf-8',
  '.css': 'text/css; charset=utf-8',
  '.svg': 'image/svg+xml',
};

function proxyRequest(req, res, upstreamBase, suffix) {
  let target;
  try {
    target = new URL(upstreamBase + suffix);
  } catch {
    res.writeHead(400, { 'content-type': 'application/json' });
    res.end(JSON.stringify({ error: 'invalid proxy target' }));
    return;
  }

  const client = target.protocol === 'https:' ? https : http;
  const outHeaders = { host: target.host };
  for (const key of [
    'accept', 'content-type', 'content-length', 'authorization',
    'x-callbackurl', 'x-callbacktoken', 'x-waitfor', 'last-event-id',
  ]) {
    if (req.headers[key] !== undefined) outHeaders[key] = req.headers[key];
  }

  const up = client.request(
    {
      protocol: target.protocol,
      hostname: target.hostname,
      port: target.port || (target.protocol === 'https:' ? 443 : 80),
      path: target.pathname + target.search,
      method: req.method,
      headers: outHeaders,
    },
    (upRes) => {
      const headers = {
        'content-type': upRes.headers['content-type'] ?? 'application/octet-stream',
        'access-control-allow-origin': '*',
        'cache-control': 'no-store',
      };
      if (upRes.headers['content-length']) headers['content-length'] = upRes.headers['content-length'];
      for (const name of ['retry-after', 'x-start-height', 'x-header-count']) {
        if (upRes.headers[name] !== undefined) headers[name] = upRes.headers[name];
      }
      res.writeHead(upRes.statusCode ?? 502, headers);
      upRes.pipe(res);
    },
  );

  up.on('error', (err) => {
    if (!res.headersSent) {
      res.writeHead(502, { 'content-type': 'application/json', 'access-control-allow-origin': '*' });
    }
    res.end(JSON.stringify({ error: `upstream unreachable (${target.origin}): ${err.message}` }));
  });

  req.on('aborted', () => {
    if (!up.destroyed) up.destroy();
  });

  if (req.method === 'GET' || req.method === 'HEAD') {
    up.end();
  } else {
    req.pipe(up);
  }
}

const server = http.createServer((req, res) => {
  const fullUrl = req.url || '/';
  const [urlPath, query = ''] = fullUrl.split('?');
  const qs = query ? `?${query}` : '';

  if (req.method === 'OPTIONS' && urlPath.startsWith('/proxy/')) {
    res.writeHead(204, {
      'access-control-allow-origin': '*',
      'access-control-allow-methods': 'GET, POST, OPTIONS',
      'access-control-allow-headers': 'content-type, authorization, x-callbackurl, x-callbacktoken, x-waitfor, last-event-id',
    });
    res.end();
    return;
  }

  if (urlPath === '/demo/config.json') {
    res.writeHead(200, { 'content-type': 'application/json; charset=utf-8', 'cache-control': 'no-store' });
    res.end(JSON.stringify({
      onesatStackUrl: ONESAT_STACK_URL,
      arcUrl: ARC_URL,
      headerServiceUrl: HEADER_SERVICE_URL,
    }));
    return;
  }

  if (urlPath.startsWith('/proxy/1sat')) {
    proxyRequest(req, res, ONESAT_STACK_URL, urlPath.slice('/proxy/1sat'.length) + qs);
    return;
  }
  if (urlPath.startsWith('/proxy/arc')) {
    proxyRequest(req, res, ARC_URL, urlPath.slice('/proxy/arc'.length) + qs);
    return;
  }
  if (urlPath.startsWith('/proxy/headers')) {
    proxyRequest(req, res, HEADER_SERVICE_URL, urlPath.slice('/proxy/headers'.length) + qs);
    return;
  }

  const rel = urlPath === '/' ? 'demo/index.html' : urlPath.replace(/^\/+/, '');
  const full = path.resolve(ROOT, rel);
  if (!full.startsWith(ROOT + path.sep) && full !== ROOT) {
    res.writeHead(403); res.end('Forbidden'); return;
  }
  if (!fs.existsSync(full) || fs.statSync(full).isDirectory()) {
    res.writeHead(404); res.end(`Not found: ${rel}`); return;
  }
  const ext = path.extname(full);
  res.writeHead(200, {
    'content-type': MIME[ext] ?? 'application/octet-stream',
    'cache-control': 'no-store',
  });
  fs.createReadStream(full).pipe(res);
});

server.listen(PORT, '127.0.0.1', () => {
  console.log(`BendBSV Live Browser Wallet Demo running at http://127.0.0.1:${PORT}/`);
  console.log(`  CORS proxy /proxy/1sat -> ${ONESAT_STACK_URL}`);
});
