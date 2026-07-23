#!/usr/bin/env node
/**
 * CampAlloc v2 — Local Development Server
 * =========================================
 * Zero npm dependencies. Uses Node.js built-ins only.
 *
 * Features
 *   • Auto-injects the correct WORKER_URL for the current git branch
 *   • Live-reload: saves to index.html / test.html / workers/worker.js
 *     instantly refresh the browser tab — no manual F5 needed
 *   • Serves every static file in the repo root
 *
 * Usage
 *   node dev-server.js                  # auto port from .env.<branch>
 *   node dev-server.js --port 4000      # override port
 *   WORKER_URL=http://... node dev-server.js
 *
 * Requires: Node.js 18+
 */

'use strict';

const http = require('http');
const fs   = require('fs');
const path = require('path');
const cp   = require('child_process');

// ── helpers ───────────────────────────────────────────────────────────────────
const ROOT = __dirname;

function readEnv(file) {
  if (!fs.existsSync(file)) return {};
  return Object.fromEntries(
    fs.readFileSync(file, 'utf8')
      .split('\n')
      .filter(l => l.trim() && !l.startsWith('#') && l.includes('='))
      .map(l => {
        const eq = l.indexOf('=');
        return [l.slice(0, eq).trim(), l.slice(eq + 1).trim()];
      })
  );
}

function branch() {
  try {
    return cp
      .execSync('git rev-parse --abbrev-ref HEAD', { stdio: ['pipe', 'pipe', 'ignore'] })
      .toString()
      .trim();
  } catch {
    return 'main';
  }
}

// ── load env (lowest → highest priority) ─────────────────────────────────────
const BRANCH = branch();
const env = {
  ...readEnv(path.join(ROOT, '.env')),
  ...readEnv(path.join(ROOT, `.env.${BRANCH}`)),
  ...readEnv(path.join(ROOT, '.env.local')),   // gitignored, for personal overrides
};

const WORKER_URL = process.env.WORKER_URL || env.WORKER_URL || (() => {
  if (BRANCH === 'develop') return 'http://localhost:8787';
  if (BRANCH === 'staging') return 'http://localhost:8788';
  return 'https://round-base-c41d.alvinkc.workers.dev';
})();

const argPort  = (() => { const i = process.argv.indexOf('--port'); return i !== -1 ? +process.argv[i + 1] : 0; })();
const PORT     = argPort || +process.env.PORT || +env.PORT || (BRANCH === 'staging' ? 3001 : 3000);

// ── mime types ────────────────────────────────────────────────────────────────
const MIME = {
  '.html' : 'text/html; charset=utf-8',
  '.js'   : 'application/javascript',
  '.css'  : 'text/css',
  '.json' : 'application/json',
  '.png'  : 'image/png',
  '.ico'  : 'image/x-icon',
  '.svg'  : 'image/svg+xml',
  '.woff' : 'font/woff',
  '.woff2': 'font/woff2',
  '.txt'  : 'text/plain',
};

// ── live-reload (Server-Sent Events) ─────────────────────────────────────────
const clients = new Set();

function broadcast() {
  for (const res of clients) {
    try { res.write('data: reload\n\n'); } catch (_) { clients.delete(res); }
  }
}

// files to watch for changes
const WATCH_TARGETS = [
  'index.html',
  'test.html',
  path.join('workers', 'worker.js'),
];

WATCH_TARGETS.forEach(rel => {
  const full = path.join(ROOT, rel);
  if (!fs.existsSync(full)) return;
  let debounce;
  fs.watch(full, () => {
    clearTimeout(debounce);
    debounce = setTimeout(() => {
      console.log(`\x1b[36m[reload]\x1b[0m ${rel} changed`);
      broadcast();
    }, 80);
  });
});

// ── HTML patching ─────────────────────────────────────────────────────────────
const LIVE_RELOAD_SNIPPET = `
<!-- dev-server live-reload -->
<script>
(function () {
  var es = new EventSource('/__lr');
  es.onmessage = function () {
    console.log('[dev] reloading…');
    location.reload();
  };
  es.onerror = function () {
    setTimeout(function () { location.reload(); }, 2000);
  };
  console.log('[dev] live-reload active on branch: ${BRANCH}');
})();
</script>`;

function patchHTML(src) {
  return src
    // inject WORKER_URL into the JS config object
    .replace(
      /WORKER_URL:\s*'[^']*'/,
      `WORKER_URL:  '${WORKER_URL}'`
    )
    // patch any value= attributes pointing to a workers.dev URL (test.html)
    .replace(
      /value="https?:\/\/[^"]*workers\.dev"/g,
      `value="${WORKER_URL}"`
    )
    // inject live-reload script just before </body>
    .replace('</body>', LIVE_RELOAD_SNIPPET + '\n</body>');
}

// ── request handler ───────────────────────────────────────────────────────────
const server = http.createServer((req, res) => {
  const urlPath = new URL(req.url, `http://localhost`).pathname;

  // ── SSE endpoint ──────────────────────────────────────────────────────────
  if (urlPath === '/__lr') {
    res.writeHead(200, {
      'Content-Type' : 'text/event-stream',
      'Cache-Control': 'no-cache',
      'Connection'   : 'keep-alive',
    });
    res.write('data: connected\n\n');
    clients.add(res);
    req.on('close', () => clients.delete(res));
    return;
  }

  // ── static file ───────────────────────────────────────────────────────────
  let filePath = path.join(ROOT, urlPath === '/' ? 'index.html' : urlPath);

  // directory → index.html
  if (fs.existsSync(filePath) && fs.statSync(filePath).isDirectory()) {
    filePath = path.join(filePath, 'index.html');
  }
  // no extension → try .html
  if (!path.extname(filePath) && !fs.existsSync(filePath)) {
    filePath += '.html';
  }

  if (!fs.existsSync(filePath)) {
    res.writeHead(404, { 'Content-Type': 'text/plain' });
    res.end('404 Not Found: ' + urlPath);
    return;
  }

  const ext  = path.extname(filePath).toLowerCase();
  const mime = MIME[ext] || 'application/octet-stream';
  let   body = fs.readFileSync(filePath);

  if (ext === '.html') {
    body = patchHTML(body.toString());
  }

  res.writeHead(200, { 'Content-Type': mime, 'Cache-Control': 'no-store' });
  res.end(body);
});

// ── start ─────────────────────────────────────────────────────────────────────
server.listen(PORT, () => {
  const watching = WATCH_TARGETS.filter(f => fs.existsSync(path.join(ROOT, f)));
  const line = '─'.repeat(54);
  console.log(`\n\x1b[36m${line}\x1b[0m`);
  console.log(`\x1b[1m  🏕  CampAlloc v2 — Dev Server\x1b[0m`);
  console.log(`\x1b[36m${line}\x1b[0m`);
  console.log(`  Branch    \x1b[33m${BRANCH}\x1b[0m`);
  console.log(`  Local     \x1b[32mhttp://localhost:${PORT}\x1b[0m`);
  console.log(`  Worker    \x1b[35m${WORKER_URL}\x1b[0m`);
  console.log(`  Watching  ${watching.join(', ')}`);
  console.log(`\x1b[36m${line}\x1b[0m`);
  console.log(`  Save any watched file → browser auto-reloads ✓`);
  console.log(`\x1b[36m${line}\x1b[0m\n`);
});
