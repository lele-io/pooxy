// Simple web proxy: open the site, type a URL, browse through it.
// Run locally: node server.js   (then open http://localhost:3000)
// Set a password with the PASSWORD environment variable.

const http = require('http');
const net = require('net');
const tls = require('tls');
const crypto = require('crypto');
const { URL } = require('url');

const PORT = process.env.PORT || 3000;
const PASSWORD = process.env.PASSWORD || '';
const TOKEN = crypto.createHash('sha256').update('wp:' + PASSWORD).digest('hex');

// ---------- helpers ----------

function cookies(req) {
  const out = {};
  (req.headers.cookie || '').split(';').forEach((c) => {
    const i = c.indexOf('=');
    if (i > 0) out[c.slice(0, i).trim()] = decodeURIComponent(c.slice(i + 1).trim());
  });
  return out;
}

function loggedIn(req) {
  return !PASSWORD || cookies(req).wp_auth === TOKEN;
}

function send(res, status, html) {
  res.writeHead(status, { 'Content-Type': 'text/html; charset=utf-8' });
  res.end(html);
}

const STYLE = `
<style>
  body{font-family:system-ui,sans-serif;background:#0f1115;color:#eee;display:flex;
       min-height:100vh;align-items:center;justify-content:center;margin:0}
  form{display:flex;gap:8px;width:min(560px,90vw)}
  input{flex:1;padding:12px 14px;border-radius:10px;border:1px solid #333;
        background:#1a1d24;color:#eee;font-size:16px}
  button{padding:12px 18px;border-radius:10px;border:0;background:#4f7cff;color:#fff;
         font-size:16px;cursor:pointer}
  .box{text-align:center} h1{font-weight:600;margin-bottom:20px}
  .err{color:#ff6b6b;margin-top:12px}
</style>`;

function homePage() {
  return `<!doctype html><html><head><meta name="viewport" content="width=device-width,initial-scale=1">
<title>Web Proxy</title>${STYLE}</head><body><div class="box"><h1>Web Proxy</h1>
<form action="/go" method="get"><input name="url" placeholder="Type a website, e.g. wikipedia.org" autofocus>
<button>Go</button></form></div></body></html>`;
}

function loginPage(error) {
  return `<!doctype html><html><head><meta name="viewport" content="width=device-width,initial-scale=1">
<title>Web Proxy</title>${STYLE}</head><body><div class="box"><h1>Password</h1>
<form action="/login" method="post"><input type="password" name="password" autofocus>
<button>Enter</button></form>${error ? '<div class="err">Wrong password</div>' : ''}</div></body></html>`;
}

function isPrivateHost(host) {
  return /^(localhost|127\.|10\.|192\.168\.|169\.254\.|172\.(1[6-9]|2\d|3[01])\.|0\.|\[?::1\]?$)/i.test(host);
}

function proxify(value, base) {
  if (!value) return value;
  const v = value.trim();
  if (/^(data:|blob:|javascript:|mailto:|tel:|#|about:)/i.test(v)) return value;
  try {
    return '/p?url=' + encodeURIComponent(new URL(v.replace(/&amp;/g, '&'), base).href);
  } catch {
    return value;
  }
}

function rewriteCss(css, base) {
  return css.replace(/url\(\s*(['"]?)(.*?)\1\s*\)/gi, (m, q, u) => `url(${q}${proxify(u, base)}${q})`);
}

// Small script added to every page: makes search forms work and adds a URL bar.
const INJECT = `
<script>
document.addEventListener('submit', function (e) {
  var f = e.target;
  if ((f.method || 'get').toLowerCase() !== 'get') return;
  e.preventDefault();
  var a = new URL(f.action, location.href);
  var t = new URL(a.searchParams.get('url') || new URL(location.href).searchParams.get('url'));
  t.search = new URLSearchParams(new FormData(f)).toString();
  location.href = '/p?url=' + encodeURIComponent(t.href);
}, true);
</script>
<div style="position:fixed;bottom:12px;right:12px;z-index:2147483647;font:14px system-ui">
  <a href="/" style="background:#4f7cff;color:#fff;padding:8px 12px;border-radius:8px;text-decoration:none">Proxy home</a>
</div>`;

// Script added to the top of every page: sends the page's own requests
// (fetch, XHR, WebSocket) through the proxy instead of straight to the site.
const HEAD_INJECT = `
<script>
(function () {
  var BASE;
  try { BASE = new URL(new URLSearchParams(location.search).get('url')); } catch (e) { return; }
  function px(u) {
    try {
      u = String(u);
      if (u.indexOf('/p?url=') === 0) return u;
      var a = new URL(u, BASE);
      if (a.origin === location.origin || !/^https?:$/.test(a.protocol)) return u;
      return '/p?url=' + encodeURIComponent(a.href);
    } catch (e) { return u; }
  }
  var of = window.fetch;
  if (of) window.fetch = function (input, init) {
    if (input instanceof Request) input = new Request(px(input.url), input);
    else input = px(input);
    return of.call(this, input, init);
  };
  var oo = XMLHttpRequest.prototype.open;
  XMLHttpRequest.prototype.open = function (m, u) {
    arguments[1] = px(u);
    return oo.apply(this, arguments);
  };
  var W = window.WebSocket;
  if (W) {
    var P = function (u, p) {
      var a = new URL(String(u), BASE.href.replace(/^http/, 'ws'));
      var url = (location.protocol === 'https:' ? 'wss:' : 'ws:') + '//' + location.host +
        '/ws?url=' + encodeURIComponent(a.href);
      return p === undefined ? new W(url) : new W(url, p);
    };
    P.prototype = W.prototype;
    P.CONNECTING = 0; P.OPEN = 1; P.CLOSING = 2; P.CLOSED = 3;
    window.WebSocket = P;
  }
})();
</script>`;

function rewriteHtml(html, base) {
  html = html.replace(/\s(?:srcset|integrity)\s*=\s*(["']).*?\1/gi, '');
  html = html.replace(/<meta[^>]+http-equiv\s*=\s*["']?content-security-policy[^>]*>/gi, '');
  html = html.replace(/(\s(?:href|src|action|poster)\s*=\s*)(["'])(.*?)\2/gi,
    (m, pre, q, val) => pre + q + proxify(val, base) + q);
  html = rewriteCss(html, base);
  if (/<head(\s[^>]*)?>/i.test(html)) html = html.replace(/<head(\s[^>]*)?>/i, (m) => m + HEAD_INJECT);
  else html = HEAD_INJECT + html;
  if (/<\/body>/i.test(html)) return html.replace(/<\/body>/i, INJECT + '</body>');
  return html + INJECT;
}

function readBody(req) {
  return new Promise((resolve) => {
    const chunks = [];
    req.on('data', (c) => chunks.push(c));
    req.on('end', () => resolve(Buffer.concat(chunks)));
  });
}

// ---------- the proxy itself ----------

async function proxy(req, res, target) {
  let url;
  try {
    url = new URL(target);
    if (!/^https?:$/.test(url.protocol)) throw new Error();
  } catch {
    return send(res, 400, 'Invalid URL');
  }
  if (isPrivateHost(url.hostname)) return send(res, 403, 'Not allowed');

  const headers = {
    'user-agent': req.headers['user-agent'] || 'Mozilla/5.0',
    'accept': req.headers['accept'] || '*/*',
    'accept-language': req.headers['accept-language'] || 'en-US,en;q=0.9',
  };
  let body;
  if (req.method !== 'GET' && req.method !== 'HEAD') {
    body = await readBody(req);
    if (req.headers['content-type']) headers['content-type'] = req.headers['content-type'];
  }

  let upstream;
  try {
    upstream = await fetch(url.href, { method: req.method, headers, body, redirect: 'follow' });
  } catch (e) {
    return send(res, 502, 'Could not load that site: ' + e.message);
  }

  const finalUrl = upstream.url || url.href;
  const type = upstream.headers.get('content-type') || 'application/octet-stream';
  let data = Buffer.from(await upstream.arrayBuffer());

  if (type.includes('text/html')) {
    data = Buffer.from(rewriteHtml(data.toString('utf8'), finalUrl));
  } else if (type.includes('text/css')) {
    data = Buffer.from(rewriteCss(data.toString('utf8'), finalUrl));
  }

  res.writeHead(upstream.status, { 'Content-Type': type, 'Cache-Control': 'no-store' });
  res.end(data);
}

// ---------- routes ----------

const server = http.createServer(async (req, res) => {
  const here = new URL(req.url, 'http://local');

  if (here.pathname === '/login' && req.method === 'POST') {
    const pw = new URLSearchParams((await readBody(req)).toString()).get('password');
    if (pw === PASSWORD) {
      res.writeHead(302, {
        'Set-Cookie': `wp_auth=${TOKEN}; Path=/; HttpOnly; SameSite=Lax; Max-Age=2592000`,
        Location: '/',
      });
      return res.end();
    }
    return send(res, 401, loginPage(true));
  }

  if (!loggedIn(req)) return send(res, 401, loginPage(false));

  if (here.pathname === '/') return send(res, 200, homePage());

  if (here.pathname === '/go') {
    let u = (here.searchParams.get('url') || '').trim();
    if (!u) return res.writeHead(302, { Location: '/' }).end();
    if (!/^https?:\/\//i.test(u)) u = 'https://' + u;
    return res.writeHead(302, { Location: '/p?url=' + encodeURIComponent(u) }).end();
  }

  if (here.pathname === '/p') return proxy(req, res, here.searchParams.get('url'));

  // A page script asked for a path on our server (e.g. "/api/x"):
  // work out which site it meant from the page it came from.
  const ref = req.headers.referer;
  if (ref) {
    try {
      const origin = new URL(new URL(ref).searchParams.get('url'));
      const target = new URL(here.pathname + here.search, origin).href;
      return res.writeHead(307, { Location: '/p?url=' + encodeURIComponent(target) }).end();
    } catch {}
  }
  send(res, 404, 'Not found');
});

// WebSocket connections (live games, chat): tunnel them to the real site.
server.on('upgrade', (req, socket) => {
  socket.on('error', () => socket.destroy());
  const here = new URL(req.url, 'http://local');
  if (here.pathname !== '/ws' || !loggedIn(req)) return socket.destroy();
  let target;
  try {
    target = new URL(here.searchParams.get('url'));
    if (!/^wss?:$/.test(target.protocol) || isPrivateHost(target.hostname)) throw new Error();
  } catch {
    return socket.destroy();
  }
  const secure = target.protocol === 'wss:';
  const port = Number(target.port) || (secure ? 443 : 80);
  const onConnect = () => {
    const keep = ['sec-websocket-key', 'sec-websocket-version', 'sec-websocket-protocol',
      'sec-websocket-extensions', 'user-agent'];
    let head = `GET ${target.pathname}${target.search} HTTP/1.1\r\n` +
      `Host: ${target.host}\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n` +
      `Origin: ${secure ? 'https' : 'http'}://${target.host}\r\n`;
    keep.forEach((h) => { if (req.headers[h]) head += `${h}: ${req.headers[h]}\r\n`; });
    upstream.write(head + '\r\n');
    upstream.pipe(socket);
    socket.pipe(upstream);
  };
  const upstream = secure
    ? tls.connect({ host: target.hostname, port, servername: target.hostname }, onConnect)
    : net.connect(port, target.hostname, onConnect);
  upstream.on('error', () => socket.destroy());
  socket.on('close', () => upstream.destroy());
});

server.listen(PORT,() => console.log('Web proxy running on port ' + PORT));
