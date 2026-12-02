#!/usr/bin/env node
// Simple Web Proxy — zero dependencies, Node.js 18+
// Run:  node server.js        then open http://localhost:8080
// Env:  PORT=8080  ALLOW_PRIVATE=1 (allow proxying to localhost/LAN addresses)

const http = require('http');
const dns = require('dns').promises;
const net = require('net');
const crypto = require('crypto');

const PORT = process.env.PORT || 8080;
const ALLOW_PRIVATE = process.env.ALLOW_PRIVATE === '1';
const PREFIX = '/go?url=';

// ---------- per-visitor cookie jar (in memory) ----------
const jars = new Map(); // sid -> Map(host -> Map(name -> value))
function getJar(req, res) {
  const m = /(?:^|;\s*)__proxy_sid=([a-f0-9]+)/.exec(req.headers.cookie || '');
  let sid = m && m[1];
  if (!sid || !jars.has(sid)) {
    sid = crypto.randomBytes(16).toString('hex');
    jars.set(sid, new Map());
    res.setHeader('Set-Cookie', `__proxy_sid=${sid}; Path=/; HttpOnly; SameSite=Lax`);
  }
  return jars.get(sid);
}
function baseDomain(host) { return host.split('.').slice(-2).join('.'); }
function cookieHeaderFor(jar, url) {
  const site = jar.get(baseDomain(url.hostname));
  if (!site) return '';
  return [...site].map(([k, v]) => `${k}=${v}`).join('; ');
}
function storeCookies(jar, url, setCookies) {
  const key = baseDomain(url.hostname);
  if (!jar.has(key)) jar.set(key, new Map());
  const site = jar.get(key);
  for (const sc of setCookies) {
    const [pair, ...attrs] = sc.split(';');
    const i = pair.indexOf('=');
    if (i < 1) continue;
    const name = pair.slice(0, i).trim(), value = pair.slice(i + 1).trim();
    const expired = attrs.some(a => /max-age=\s*(0|-)/i.test(a)) ||
      attrs.some(a => { const e = /expires=(.*)/i.exec(a); return e && Date.parse(e[1]) < Date.now(); });
    if (expired || value === '') site.delete(name); else site.set(name, value);
  }
}

// ---------- safety: block private/internal addresses ----------
function isPrivateIP(ip) {
  if (net.isIPv4(ip)) {
    const [a, b] = ip.split('.').map(Number);
    return a === 10 || a === 127 || a === 0 || (a === 169 && b === 254) ||
      (a === 172 && b >= 16 && b <= 31) || (a === 192 && b === 168) || (a === 100 && b >= 64 && b <= 127);
  }
  const l = ip.toLowerCase();
  return l === '::1' || l === '::' || l.startsWith('fc') || l.startsWith('fd') || l.startsWith('fe80') ||
    (l.startsWith('::ffff:') && isPrivateIP(l.slice(7)));
}
async function assertPublic(url) {
  if (ALLOW_PRIVATE) return;
  const addrs = net.isIP(url.hostname) ? [{ address: url.hostname }] : await dns.lookup(url.hostname, { all: true });
  if (addrs.some(a => isPrivateIP(a.address))) throw new Error('Blocked: private/internal address');
}

// ---------- URL rewriting ----------
function proxify(raw, base) {
  if (!raw) return raw;
  const s = raw.trim();
  if (/^(data:|blob:|javascript:|mailto:|tel:|#|about:)/i.test(s)) return raw;
  if (s.startsWith(PREFIX)) return raw;
  try {
    const abs = new URL(s.replace(/&amp;/g, '&'), base);
    if (!/^https?:$/.test(abs.protocol)) return raw;
    return PREFIX + encodeURIComponent(abs.href);
  } catch { return raw; }
}

function rewriteCSS(css, base) {
  return css
    .replace(/url\(\s*(['"]?)([^'")]+)\1\s*\)/gi, (m, q, u) => `url(${q}${proxify(u, base)}${q})`)
    .replace(/@import\s+(['"])([^'"]+)\1/gi, (m, q, u) => `@import ${q}${proxify(u, base)}${q}`);
}

function rewriteHTML(html, base) {
  // respect <base href>
  const bm = /<base[^>]+href\s*=\s*["']([^"']+)["']/i.exec(html);
  if (bm) { try { base = new URL(bm[1], base).href; } catch {} }

  html = html
    .replace(/<base[^>]*>/gi, '')
    .replace(/<meta[^>]+http-equiv\s*=\s*["']?content-security-policy[^>]*>/gi, '')
    .replace(/\s(integrity|nonce)\s*=\s*("[^"]*"|'[^']*')/gi, '')
    // href, src, action, poster, data-src, formaction
    .replace(/(\s(?:href|src|action|poster|data-src|formaction)\s*=\s*)(["'])(.*?)\2/gi,
      (m, a, q, u) => `${a}${q}${proxify(u, base)}${q}`)
    // unquoted attribute values
    .replace(/(\s(?:href|src|action)\s*=\s*)([^\s"'>]+)/gi, (m, a, u) => `${a}"${proxify(u, base)}"`)
    // srcset
    .replace(/(\ssrcset\s*=\s*)(["'])(.*?)\2/gi, (m, a, q, v) =>
      a + q + v.split(',').map(part => {
        const [u, ...d] = part.trim().split(/\s+/);
        return [proxify(u, base), ...d].join(' ');
      }).join(', ') + q)
    // meta refresh
    .replace(/(<meta[^>]+content\s*=\s*["']\s*\d+\s*;\s*url=)([^"']+)/gi, (m, a, u) => a + proxify(u, base))
    // inline styles and <style> blocks
    .replace(/(\sstyle\s*=\s*)(["'])(.*?)\2/gi, (m, a, q, c) => a + q + rewriteCSS(c, base) + q)
    .replace(/(<style[^>]*>)([\s\S]*?)(<\/style>)/gi, (m, o, c, e) => o + rewriteCSS(c, base) + e);

  const inject = `<script>(${clientScript.toString()})(${JSON.stringify(base)}, ${JSON.stringify(PREFIX)});</script>`;
  const bar = toolbar(base);
  if (/<head[^>]*>/i.test(html)) html = html.replace(/<head[^>]*>/i, m => m + inject);
  else html = inject + html;
  if (/<body[^>]*>/i.test(html)) html = html.replace(/<body[^>]*>/i, m => m + bar);
  else html = html + bar;
  return html;
}

// Runs inside proxied pages: routes JS-made requests and GET forms back through the proxy.
function clientScript(BASE, PREFIX) {
  const wrap = u => {
    try {
      if (typeof u !== 'string') u = String(u);
      if (u.startsWith(PREFIX) || /^(data:|blob:|javascript:|#)/i.test(u)) return u;
      const abs = new URL(u, BASE);
      if (abs.origin === location.origin) return u;
      return PREFIX + encodeURIComponent(abs.href);
    } catch { return u; }
  };
  const of = window.fetch;
  window.fetch = function (input, init) {
    if (input instanceof Request) input = new Request(wrap(input.url), input);
    else input = wrap(input);
    return of.call(this, input, init);
  };
  const oo = XMLHttpRequest.prototype.open;
  XMLHttpRequest.prototype.open = function (m, u, ...r) { return oo.call(this, m, wrap(u), ...r); };
  const ow = window.open;
  window.open = function (u, ...r) { return ow.call(this, u ? wrap(u) : u, ...r); };
  document.addEventListener('submit', e => {
    const f = e.target;
    if ((f.method || 'get').toLowerCase() !== 'get') return;
    e.preventDefault();
    let action = f.getAttribute('action') || BASE;
    if (action.startsWith(PREFIX)) action = decodeURIComponent(action.slice(PREFIX.length));
    const target = new URL(action, BASE);
    target.search = new URLSearchParams(new FormData(f)).toString();
    location.href = PREFIX + encodeURIComponent(target.href);
  }, true);
  // catch links added dynamically
  document.addEventListener('click', e => {
    const a = e.target.closest && e.target.closest('a[href]');
    if (!a) return;
    const h = a.getAttribute('href');
    if (!h || h.startsWith(PREFIX) || /^(#|javascript:|mailto:|tel:)/i.test(h)) return;
    a.setAttribute('href', wrap(h));
  }, true);
}

function escapeHtml(s) {
  return String(s).replace(/[&<>"']/g, c => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c]));
}

function toolbar(current) {
  return `<div id="__proxybar" style="all:initial;position:fixed;bottom:12px;right:12px;z-index:2147483647;font:13px system-ui,sans-serif;display:flex;gap:6px;background:#111827;padding:6px;border-radius:10px;box-shadow:0 4px 16px rgba(0,0,0,.35)">
<a href="/" style="all:initial;cursor:pointer;color:#fff;font:600 13px system-ui;padding:6px 8px">⌂</a>
<form action="/go" method="get" style="all:initial;display:flex;gap:6px" onsubmit="event.stopImmediatePropagation()">
<input name="url" value="${escapeHtml(current)}" style="all:initial;width:320px;background:#1f2937;color:#fff;font:13px system-ui;padding:6px 8px;border-radius:6px">
<button style="all:initial;cursor:pointer;background:#6366f1;color:#fff;font:600 13px system-ui;padding:6px 10px;border-radius:6px">Go</button>
</form>
<button onclick="this.parentNode.remove()" style="all:initial;cursor:pointer;color:#9ca3af;font:13px system-ui;padding:6px">✕</button></div>`;
}

const HOME = `<!DOCTYPE html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>Web Proxy</title><style>
*{box-sizing:border-box}body{margin:0;min-height:100vh;display:grid;place-items:center;font-family:system-ui,sans-serif;
background:radial-gradient(circle at 30% 20%,#312e81,#0f172a 60%);color:#e5e7eb}
main{width:min(640px,92vw);text-align:center}h1{font-size:2.4rem;margin:0 0 .3rem}p{color:#9ca3af;margin:0 0 2rem}
form{display:flex;gap:8px;background:#1e293b;padding:8px;border-radius:14px;box-shadow:0 10px 40px rgba(0,0,0,.4)}
input{flex:1;border:0;outline:0;background:transparent;color:#fff;font-size:1.05rem;padding:12px}
button{border:0;border-radius:10px;background:#6366f1;color:#fff;font-weight:600;font-size:1rem;padding:0 22px;cursor:pointer}
button:hover{background:#4f46e5}.q{margin-top:1.5rem;display:flex;gap:8px;justify-content:center;flex-wrap:wrap}
.q a{color:#c7d2fe;text-decoration:none;background:#1e293b;padding:6px 12px;border-radius:999px;font-size:.9rem}
.q a:hover{background:#334155}small{display:block;margin-top:2rem;color:#64748b}
</style></head><body><main>
<h1>🌐 Web Proxy</h1><p>Enter a URL or search term to browse through this server.</p>
<form action="/go" method="get"><input name="url" placeholder="example.com or search words" autofocus required><button>Go</button></form>
<div class="q"><a href="/go?url=https%3A%2F%2Fwikipedia.org">Wikipedia</a><a href="/go?url=https%3A%2F%2Fduckduckgo.com%2Fhtml%2F">DuckDuckGo</a><a href="/go?url=https%3A%2F%2Fnews.ycombinator.com">Hacker News</a></div>
<small>Pages load through this server. Heavy JavaScript apps and logins may not work fully.</small>
</main></body></html>`;

function normalizeInput(input) {
  input = input.trim();
  if (/^https?:\/\//i.test(input)) return input;
  if (/^[\w-]+(\.[\w-]+)+(:\d+)?(\/.*)?$/.test(input)) return 'https://' + input;
  return 'https://duckduckgo.com/html/?q=' + encodeURIComponent(input);
}

function errorPage(res, code, msg) {
  res.writeHead(code, { 'content-type': 'text/html; charset=utf-8' });
  res.end(`<!DOCTYPE html><body style="font-family:system-ui;background:#0f172a;color:#e5e7eb;display:grid;place-items:center;min-height:100vh;margin:0">
<div style="text-align:center"><h2>Couldn't load that page</h2><p style="color:#94a3b8">${escapeHtml(msg)}</p><a href="/" style="color:#a5b4fc">← Back home</a></div></body>`);
}

// ---------- server ----------
const STRIP_RES = new Set(['content-security-policy', 'content-security-policy-report-only', 'x-frame-options',
  'content-encoding', 'content-length', 'transfer-encoding', 'connection', 'strict-transport-security',
  'set-cookie', 'location', 'cross-origin-embedder-policy', 'cross-origin-opener-policy', 'cross-origin-resource-policy']);

const server = http.createServer(async (req, res) => {
  const here = new URL(req.url, 'http://localhost');
  if (here.pathname === '/' ) { res.writeHead(200, { 'content-type': 'text/html; charset=utf-8' }); return res.end(HOME); }
  if (here.pathname !== '/go') {
    // A page asked for a root-relative path we didn't rewrite: resolve it against the page it came from.
    const ref = req.headers.referer && new URL(req.headers.referer).searchParams.get('url');
    if (ref) { res.writeHead(302, { location: PREFIX + encodeURIComponent(new URL(here.pathname + here.search, ref).href) }); return res.end(); }
    return errorPage(res, 404, 'Not found');
  }

  const raw = here.searchParams.get('url');
  if (!raw) { res.writeHead(302, { location: '/' }); return res.end(); }
  let target;
  try { target = new URL(normalizeInput(raw)); } catch { return errorPage(res, 400, 'Invalid URL'); }
  if (!/^https?:$/.test(target.protocol)) return errorPage(res, 400, 'Only http and https are supported');
  if (target.href !== raw) { res.writeHead(302, { location: PREFIX + encodeURIComponent(target.href) }); return res.end(); }

  try { await assertPublic(target); } catch (e) { return errorPage(res, 403, e.message); }

  const jar = getJar(req, res);
  const headers = {
    'user-agent': req.headers['user-agent'] || 'Mozilla/5.0',
    'accept': req.headers['accept'] || '*/*',
    'accept-language': req.headers['accept-language'] || 'en-US,en;q=0.9',
  };
  if (req.headers['content-type']) headers['content-type'] = req.headers['content-type'];
  const ck = cookieHeaderFor(jar, target);
  if (ck) headers.cookie = ck;
  const refUrl = req.headers.referer && (() => { try { return new URL(req.headers.referer).searchParams.get('url'); } catch {} })();
  if (refUrl) headers.referer = refUrl;

  let body;
  if (!['GET', 'HEAD'].includes(req.method)) {
    const chunks = []; for await (const c of req) chunks.push(c); body = Buffer.concat(chunks);
  }

  let upstream;
  try {
    upstream = await fetch(target, { method: req.method, headers, body, redirect: 'manual', signal: AbortSignal.timeout(20000) });
  } catch (e) { return errorPage(res, 502, `Could not reach ${target.hostname} (${e.cause?.code || e.message})`); }

  const setCookies = upstream.headers.getSetCookie ? upstream.headers.getSetCookie() : [];
  if (setCookies.length) storeCookies(jar, target, setCookies);

  const outHeaders = {};
  upstream.headers.forEach((v, k) => { if (!STRIP_RES.has(k)) outHeaders[k] = v; });
  outHeaders['access-control-allow-origin'] = '*';

  const loc = upstream.headers.get('location');
  if (loc && upstream.status >= 300 && upstream.status < 400) {
    outHeaders.location = proxify(loc, target.href);
    const prev = res.getHeader('set-cookie');
    res.writeHead(upstream.status, prev ? { ...outHeaders, 'set-cookie': prev } : outHeaders);
    return res.end();
  }

  const ct = upstream.headers.get('content-type') || '';
  const prevCookie = res.getHeader('set-cookie');
  if (prevCookie) outHeaders['set-cookie'] = prevCookie;

  if (/text\/html|application\/xhtml/i.test(ct)) {
    const html = rewriteHTML(await upstream.text(), upstream.url || target.href);
    res.writeHead(upstream.status, { ...outHeaders, 'content-type': 'text/html; charset=utf-8' });
    return res.end(html);
  }
  if (/text\/css/i.test(ct)) {
    const css = rewriteCSS(await upstream.text(), target.href);
    res.writeHead(upstream.status, outHeaders);
    return res.end(css);
  }
  // everything else (images, JS, video, JSON...) streams straight through
  res.writeHead(upstream.status, outHeaders);
  if (!upstream.body || req.method === 'HEAD') return res.end();
  const reader = upstream.body.getReader();
  try {
    for (;;) { const { done, value } = await reader.read(); if (done) break; if (!res.write(value)) await new Promise(r => res.once('drain', r)); }
  } catch {}
  res.end();
});

server.listen(PORT, () => console.log(`Web proxy running → http://localhost:${PORT}`));
