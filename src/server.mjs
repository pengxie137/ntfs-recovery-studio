#!/usr/bin/env node
// D:\recovery\engine\src\server.mjs
// Local loopback (127.0.0.1) HTTP + SSE Workbench Server for NTFS Recovery Studio v3.0.
import http from 'node:http';
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { Worker } from 'node:worker_threads';
import { execFile, spawn } from 'node:child_process';

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);
const UI_DIR = path.resolve(__dirname, '../ui');

const args = process.argv.slice(2);
const getArg = (name, def = null) => {
  const idx = args.indexOf(`--${name}`);
  return idx >= 0 && args[idx + 1] ? args[idx + 1] : def;
};
const PORT = Number(getArg('port', 0)); // 0 => OS assigns clean ephemeral port (or explicit port)
const AUTO_OPEN = args.includes('--open');
const APP_WINDOW = args.includes('--app-window');
const EXIT_ON_IDLE = args.includes('--exit-on-close') || APP_WINDOW;

let hadFirstClient = false;
let idleShutdownTimer = null;

// Shared atomic cancellation flag between HTTP thread and Worker thread
const cancelSab = new SharedArrayBuffer(4);
const cancelView = new Int32Array(cancelSab);

const worker = new Worker(new URL('./app-worker.mjs', import.meta.url), {
  workerData: { cancelSab },
});

let nextReqId = 1;
const pending = new Map();
const sseClients = new Set();

function broadcastSse(event, data) {
  const payload = `event: ${event}\ndata: ${JSON.stringify(data)}\n\n`;
  for (const res of sseClients) {
    try {
      res.write(payload);
    } catch {
      sseClients.delete(res);
    }
  }
}

worker.on('message', (msg) => {
  if (msg.type === 'progress') {
    broadcastSse('progress', { phase: msg.phase, ...msg.detail });
    return;
  }
  if (msg.type === 'response') {
    const entry = pending.get(msg.id);
    if (!entry) return;
    pending.delete(msg.id);
    if (msg.ok) entry.resolve(msg.data);
    else entry.reject(new Error(msg.error));
  }
});

worker.on('error', (err) => {
  console.error('[Worker Error]', err);
  broadcastSse('worker_error', { message: err.message });
});

function callWorker(action, payload = {}, resetCancel = false) {
  if (resetCancel) Atomics.store(cancelView, 0, 0);
  const id = nextReqId++;
  return new Promise((resolve, reject) => {
    pending.set(id, { resolve, reject });
    worker.postMessage({ id, action, payload });
  });
}

function readJsonBody(req) {
  return new Promise((resolve, reject) => {
    const chunks = [];
    let total = 0;
    req.on('data', (c) => {
      total += c.length;
      if (total > 16 * 1024 * 1024) {
        reject(new Error('Request payload too large'));
        req.destroy();
        return;
      }
      chunks.push(c);
    });
    req.on('end', () => {
      if (chunks.length === 0) return resolve({});
      try {
        resolve(JSON.parse(Buffer.concat(chunks).toString('utf8')));
      } catch (err) {
        reject(err);
      }
    });
    req.on('error', reject);
  });
}

function sendJson(res, statusCode, obj) {
  const body = JSON.stringify(obj);
  res.writeHead(statusCode, {
    'Content-Type': 'application/json; charset=utf-8',
    'Cache-Control': 'no-store',
  });
  res.end(body);
}

const MIME_TYPES = {
  '.html': 'text/html; charset=utf-8',
  '.css': 'text/css; charset=utf-8',
  '.mjs': 'text/javascript; charset=utf-8',
  '.js': 'text/javascript; charset=utf-8',
  '.svg': 'image/svg+xml',
  '.png': 'image/png',
  '.ico': 'image/x-icon',
};

function isAllowedLocalHost(hostHeader) {
  if (!hostHeader) return false;
  return /^(127\.0\.0\.1|localhost)(:\d+)?$/i.test(hostHeader.trim());
}

function isAllowedSameOrigin(req) {
  const origin = req.headers.origin;
  if (origin && !/^http:\/\/(127\.0\.0\.1|localhost)(:\d+)?$/i.test(origin)) {
    return false;
  }
  const secSite = req.headers['sec-fetch-site'];
  if (secSite && secSite !== 'same-origin' && secSite !== 'none') {
    return false;
  }
  return true;
}

function openNativeFolderDialog(initialDir = '') {
  return new Promise((resolve) => {
    const psScript = `
      Add-Type -AssemblyName System.Windows.Forms
      $f = New-Object System.Windows.Forms.FolderBrowserDialog
      $f.Description = '选择恢复输出目录（必须位于非源盘，例如 D:\\recovery\\recovered）'
      $f.ShowNewFolderButton = $true
      if (Test-Path '${String(initialDir).replace(/'/g, "''")}') {
        $f.SelectedPath = '${String(initialDir).replace(/'/g, "''")}'
      }
      $top = New-Object System.Windows.Forms.Form
      $top.TopMost = $true
      $res = $f.ShowDialog($top)
      if ($res -eq [System.Windows.Forms.DialogResult]::OK) {
        [Console]::Out.Write($f.SelectedPath)
      }
    `;
    execFile(
      'powershell.exe',
      ['-NoProfile', '-STA', '-WindowStyle', 'Hidden', '-Command', psScript],
      { encoding: 'utf8', timeout: 120000, windowsHide: true },
      (err, stdout) => {
        if (err) return resolve(null);
        resolve(stdout.trim() || null);
      }
    );
  });
}

const server = http.createServer(async (req, res) => {
  if (!isAllowedLocalHost(req.headers.host)) {
    return sendJson(res, 403, { ok: false, error: 'Forbidden Host header (DNS rebinding guard)' });
  }
  if (req.method === 'POST' && !isAllowedSameOrigin(req)) {
    return sendJson(res, 403, { ok: false, error: 'Forbidden cross-origin POST (CSRF guard)' });
  }

  const urlObj = new URL(req.url, 'http://127.0.0.1');
  const pathname = urlObj.pathname;

  try {
    // 1. Server-Sent Events stream for real-time progress
    if (req.method === 'GET' && pathname === '/api/events') {
      res.writeHead(200, {
        'Content-Type': 'text/event-stream; charset=utf-8',
        'Cache-Control': 'no-cache, no-transform',
        Connection: 'keep-alive',
      });
      res.write(`event: connected\ndata: {"ts":${Date.now()}}\n\n`);
      sseClients.add(res);
      hadFirstClient = true;
      if (idleShutdownTimer) {
        clearTimeout(idleShutdownTimer);
        idleShutdownTimer = null;
      }
      req.on('close', () => {
        sseClients.delete(res);
        if (EXIT_ON_IDLE && hadFirstClient && sseClients.size === 0) {
          idleShutdownTimer = setTimeout(() => {
            if (sseClients.size === 0) process.exit(0);
          }, 4500);
        }
      });
      return;
    }

    // 2. API Endpoints
    if (pathname === '/api/health' && req.method === 'GET') {
      return sendJson(res, 200, { ok: true, pid: process.pid, version: '3.0.0' });
    }

    if (pathname === '/api/volumes' && req.method === 'GET') {
      const volumes = await callWorker('list_volumes');
      return sendJson(res, 200, { ok: true, volumes });
    }

    if (pathname === '/api/session' && req.method === 'GET') {
      const status = await callWorker('session_status');
      return sendJson(res, 200, { ok: true, session: status });
    }

    if (pathname === '/api/scan' && req.method === 'POST') {
      const body = await readJsonBody(req);
      const data = await callWorker('scan_volume', body, true);
      return sendJson(res, 200, { ok: true, data });
    }

    if (pathname === '/api/regrade' && req.method === 'POST') {
      const body = await readJsonBody(req);
      const data = await callWorker('regrade_cutoff', body);
      return sendJson(res, 200, { ok: true, data });
    }

    if (pathname === '/api/tree' && req.method === 'GET') {
      const parentRec = urlObj.searchParams.get('parentRec') ?? '5';
      const items = await callWorker('browse_tree', { parentRec: Number(parentRec) });
      return sendJson(res, 200, { ok: true, items });
    }

    if (pathname === '/api/files' && req.method === 'POST') {
      const body = await readJsonBody(req);
      const result = await callWorker('query_files', body);
      return sendJson(res, 200, { ok: true, ...result });
    }

    if (pathname === '/api/preview' && req.method === 'GET') {
      const rec = Number(urlObj.searchParams.get('rec'));
      const preview = await callWorker('preview_file', { rec });
      return sendJson(res, 200, { ok: true, preview });
    }

    if (pathname === '/api/usn' && req.method === 'POST') {
      const body = await readJsonBody(req);
      const usn = await callWorker('scan_usn', body);
      return sendJson(res, 200, { ok: true, usn });
    }

    if (pathname === '/api/index-walk' && req.method === 'POST') {
      const body = await readJsonBody(req);
      const walk = await callWorker('index_walk', body);
      return sendJson(res, 200, { ok: true, walk });
    }

    if (pathname === '/api/extract' && req.method === 'POST') {
      const body = await readJsonBody(req);
      const report = await callWorker('extract_files', body, true);
      return sendJson(res, 200, { ok: true, report });
    }

    if (pathname === '/api/carve' && req.method === 'POST') {
      const body = await readJsonBody(req);
      const report = await callWorker('carve_free', body, true);
      return sendJson(res, 200, { ok: true, report });
    }

    if (pathname === '/api/cancel' && req.method === 'POST') {
      Atomics.store(cancelView, 0, 1);
      broadcastSse('progress', { phase: 'cancel', percent: 100, message: '已发送中止信号...' });
      return sendJson(res, 200, { ok: true, canceled: true });
    }

    if (pathname === '/api/pick-folder' && req.method === 'POST') {
      const body = await readJsonBody(req);
      const chosen = await openNativeFolderDialog(body.initialDir || '');
      return sendJson(res, 200, { ok: true, folder: chosen });
    }

    if (pathname === '/api/open-explorer' && req.method === 'POST') {
      const body = await readJsonBody(req);
      const target = body.path ? path.resolve(body.path) : null;
      if (!target || !fs.existsSync(target)) {
        return sendJson(res, 400, { ok: false, error: '目标目录不存在' });
      }
      spawn('explorer.exe', [target], { detached: true, stdio: 'ignore' }).unref();
      return sendJson(res, 200, { ok: true });
    }

    // 3. Serve Static UI files from ../ui
    const rel = pathname === '/' ? 'index.html' : pathname.replace(/^\/+/, '');
    const safeFile = path.resolve(UI_DIR, rel);
    if (!safeFile.startsWith(UI_DIR) || !fs.existsSync(safeFile) || fs.statSync(safeFile).isDirectory()) {
      res.writeHead(404, { 'Content-Type': 'text/plain; charset=utf-8' });
      return res.end('Not Found');
    }
    const ext = path.extname(safeFile).toLowerCase();
    res.writeHead(200, {
      'Content-Type': MIME_TYPES[ext] || 'application/octet-stream',
      'Cache-Control': 'no-cache',
    });
    fs.createReadStream(safeFile).pipe(res);
  } catch (err) {
    sendJson(res, 500, { ok: false, error: err.message || String(err) });
  }
});

server.listen(PORT, '127.0.0.1', () => {
  const addr = server.address();
  const url = `http://127.0.0.1:${addr.port}`;
  console.log(`NTFS_STUDIO_READY ${url}`);

  if (APP_WINDOW) {
    const edgePaths = [
      'C:\\Program Files (x86)\\Microsoft\\Edge\\Application\\msedge.exe',
      'C:\\Program Files\\Microsoft\\Edge\\Application\\msedge.exe',
    ];
    const edgeExe = edgePaths.find((p) => fs.existsSync(p));
    if (edgeExe) {
      const profileDir = path.resolve(__dirname, '../.studio-webview-profile');
      fs.mkdirSync(profileDir, { recursive: true });
      spawn(
        edgeExe,
        [
          `--app=${url}`,
          `--user-data-dir=${profileDir}`,
          '--window-size=1460,920',
          '--no-first-run',
          '--no-default-browser-check',
          '--disable-extensions',
        ],
        { detached: true, stdio: 'ignore' }
      ).unref();
      // Fallback: if window never connects within 45s, exit cleanly
      setTimeout(() => {
        if (EXIT_ON_IDLE && !hadFirstClient) process.exit(0);
      }, 45000).unref();
      return;
    }
  }

  if (AUTO_OPEN || APP_WINDOW) {
    spawn('cmd.exe', ['/c', 'start', '', url], { detached: true, stdio: 'ignore' }).unref();
  }
});
