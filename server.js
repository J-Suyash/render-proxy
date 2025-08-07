// server.js
// Render-deployable WebSocket -> TCP proxy compatible with your client (proxy.js)
// Expects headers:
//   Authorization: <token-or-Bearer token>
//   X-Proxy-Target: "<host>:<port>"  e.g., "example.com:22" or "[2001:db8::1]:443"
//
// Env vars:
//   AUTH_TOKEN             required or leave blank to disable auth
//   IDLE_TIMEOUT_MS        optional, default 600000 (10m)
//   ALLOWLIST              optional, comma-separated "host:port" entries, e.g. "example.com:22,redis.example.com:6379"
//   PORT                   provided by Render
//
// Notes:
// - Open proxy is dangerous. Use AUTH_TOKEN and/or ALLOWLIST.

import http from 'http';
import net from 'net';
import { WebSocketServer } from 'ws';

const PORT = process.env.PORT || 10000;
const AUTH_TOKEN = process.env.AUTH_TOKEN || '';
const IDLE_TIMEOUT_MS = parseInt(process.env.IDLE_TIMEOUT_MS || '600000', 10); // 10 minutes
const ALLOWLIST = (process.env.ALLOWLIST || '')
  .split(',')
  .map(s => s.trim())
  .filter(Boolean);

// Basic auth: allow exact token or "Bearer <token>"
function authorized(req) {
  if (!AUTH_TOKEN) return true;
  const hdr = req.headers['authorization'];
  if (!hdr) return false;
  if (hdr === AUTH_TOKEN) return true;
  if (hdr.toLowerCase().startsWith('bearer ') && hdr.slice(7) === AUTH_TOKEN) return true;
  return false;
}

// Parse X-Proxy-Target which should be "<host>:<port>".
// Supports IPv6 in brackets: "[2001:db8::1]:443"
function parseTargetHeader(req) {
  const header = req.headers['x-proxy-target'];
  if (!header || typeof header !== 'string') return null;

  let host = '';
  let portStr = '';

  const s = header.trim();
  if (!s) return null;

  if (s.startsWith('[')) {
    // IPv6 with brackets
    const idx = s.indexOf(']');
    if (idx < 0) return null;
    host = s.slice(1, idx);
    if (s[idx + 1] !== ':') return null;
    portStr = s.slice(idx + 2);
  } else {
    // IPv4 or hostname
    const lastColon = s.lastIndexOf(':');
    if (lastColon <= 0) return null;
    host = s.slice(0, lastColon);
    portStr = s.slice(lastColon + 1);
  }

  const port = parseInt(portStr, 10);
  if (!host || !Number.isFinite(port) || port < 1 || port > 65535) return null;

  return { host, port };
}

function allowed(host, port) {
  if (ALLOWLIST.length === 0) return true;
  return ALLOWLIST.includes(`${host}:${port}`);
}

const server = http.createServer((req, res) => {
  res.statusCode = 200;
  res.end('Render WebSocket TCP proxy is running.\n');
});

const wss = new WebSocketServer({ server });

wss.on('connection', (ws, req) => {
  // Expect client to be your proxy.js which sends X-Proxy-Target on connection
  if (!authorized(req)) {
    ws.close(1008, 'Unauthorized');
    return;
  }

  const target = parseTargetHeader(req);
  if (!target) {
    ws.close(1002, 'Missing or invalid X-Proxy-Target');
    return;
  }

  const { host, port } = target;
  if (!allowed(host, port)) {
    ws.close(1008, 'Target not allowed');
    return;
  }

  const tcp = new net.Socket();
  let wsOpen = true;

  const idleTimer = setTimeout(() => {
    try { ws.close(1000, 'Idle timeout'); } catch {}
    try { tcp.destroy(); } catch {}
  }, IDLE_TIMEOUT_MS);

  const cleanup = () => {
    clearTimeout(idleTimer);
    try { tcp.destroy(); } catch {}
    try { ws.terminate(); } catch {}
  };

  // TCP upstream events
  tcp.setNoDelay(true);
  tcp.connect(port, host, () => {
    // Connected: the client (proxy.js) will send its own initial bytes (HTTP or SOCKS5)
  });

  tcp.on('data', (chunk) => {
    if (wsOpen) {
      try { ws.send(chunk, { binary: true }); } catch {}
    }
  });

  tcp.on('close', () => {
    if (wsOpen) {
      try { ws.close(1000, 'Upstream closed'); } catch {}
    }
    cleanup();
  });

  tcp.on('error', (err) => {
    if (wsOpen) {
      try { ws.close(1011, `TCP error: ${err.message}`); } catch {}
    }
    cleanup();
  });

  // WebSocket events
  ws.on('message', (data) => {
    if (!tcp.destroyed) {
      try {
        const buf = Buffer.isBuffer(data) ? data : Buffer.from(data);
        tcp.write(buf);
      } catch {}
    }
  });

  ws.on('close', () => {
    wsOpen = false;
    try { tcp.end(); } catch {}
    cleanup();
  });

  ws.on('error', () => {
    wsOpen = false;
    try { tcp.destroy(); } catch {}
    cleanup();
  });
});

server.listen(PORT, () => {
  console.log(`WS TCP proxy listening on port ${PORT}`);
});
