const http = require('http');
const crypto = require('crypto');
const fs = require('fs');
const path = require('path');

const CONFIG_PATH = fs.existsSync('/opt/ddos-shield/config.json')
  ? '/opt/ddos-shield/config.json'
  : path.join(__dirname, 'config.json');

let config = JSON.parse(fs.readFileSync(CONFIG_PATH, 'utf8'));
if (!config.secret) {
  config.secret = crypto.randomBytes(32).toString('hex');
  fs.writeFileSync(CONFIG_PATH, JSON.stringify(config, null, 2));
}

let isProtected = false;
let maxReq = 4;
let pendingVerified = 0;
let pendingBlocked = 0;

const ipHits = new Map();
setInterval(() => {
  const cutoff = Date.now() - 2000;
  if (ipHits.size > 50000) ipHits.clear();
  for (const [ip, times] of ipHits.entries()) {
    const recent = times.filter(t => t > cutoff);
    if (recent.length === 0) ipHits.delete(ip);
    else ipHits.set(ip, recent);
  }
}, 15000);

function sign(data) {
  return crypto.createHmac('sha256', config.secret).update(data).digest('hex');
}

function safeEqual(a, b) {
  const ba = Buffer.from(String(a || ''));
  const bb = Buffer.from(String(b || ''));
  if (ba.length !== bb.length) return false;
  return crypto.timingSafeEqual(ba, bb);
}

function getClientIp(req) {
  return (req.headers['x-forwarded-for'] || req.socket.remoteAddress || '')
    .split(',')[0]
    .trim();
}

function parseCookies(cookieHeader) {
  const out = {};
  if (!cookieHeader) return out;
  for (const part of cookieHeader.split(';')) {
    const idx = part.indexOf('=');
    if (idx > -1) {
      out[part.slice(0, idx).trim()] = decodeURIComponent(part.slice(idx + 1).trim());
    }
  }
  return out;
}

function isHumanVerified(req, ip) {
  const cookies = parseCookies(req.headers.cookie);
  const raw = cookies.__human_pass;
  if (!raw || !raw.includes('.')) return false;
  const [expStr, sig] = raw.split('.');
  const exp = Number(expStr);
  if (!exp || Date.now() > exp) return false;
  const ua = req.headers['user-agent'] || '';
  return safeEqual(sig, sign(`${ip}|${ua}|${expStr}`));
}

function renderVerifyPage(req, ip) {
  const ts = String(Date.now());
  const nonce = crypto.randomBytes(8).toString('hex');
  const ua = req.headers['user-agent'] || '';
  const csig = sign(`${ip}|${ua}|${ts}|${nonce}`);
  const ret = req.url && req.url.startsWith('/') && !req.url.startsWith('//') ? req.url : '/';

  return `<!DOCTYPE html>
<html>
<head>
  <meta charset="utf-8">
  <meta name="viewport" content="width=device-width,initial-scale=1">
  <title>Security Check</title>
  <style>
    body{margin:0;min-height:100vh;display:flex;align-items:center;justify-content:center;background:#0f172a;color:#e2e8f0;font-family:system-ui,sans-serif;padding:16px}
    .box{background:#1e293b;border:1px solid #334155;border-radius:14px;padding:28px;max-width:380px;width:100%;text-align:center;box-shadow:0 12px 30px rgba(0,0,0,.4)}
    h2{margin:0 0 8px;font-size:20px}
    p{margin:0 0 20px;color:#94a3b8;font-size:14px}
    button{width:100%;padding:13px;border:none;border-radius:8px;font-size:15px;font-weight:700;background:#2563eb;color:#fff;cursor:pointer}
    button:disabled{background:#475569;cursor:not-allowed}
    .foot{margin-top:16px;font-size:11px;color:#64748b;letter-spacing:1px}
  </style>
</head>
<body>
  <div class="box">
    <h2>Verify You Are Human</h2>
    <p id="msg">Browser check chal raha hai...</p>
    <form method="POST" action="/__shield_verify">
      <input type="hidden" name="ts" value="${ts}">
      <input type="hidden" name="nonce" value="${nonce}">
      <input type="hidden" name="csig" value="${csig}">
      <input type="hidden" name="ret" value="${ret.replace(/"/g, '&quot;')}">
      <input type="hidden" id="hflag" name="human" value="0">
      <button id="btn" type="submit" disabled>Checking...</button>
    </form>
    <div class="foot">PAID ANSH DDOS PROTECTION</div>
  </div>
  <script>
    setTimeout(function(){
      document.getElementById('hflag').value = '1';
      document.getElementById('msg').textContent = 'Aage badhne ke liye neeche button par click karein.';
      var b = document.getElementById('btn');
      b.disabled = false;
      b.textContent = 'I am Human - Continue';
    }, 1000);
  </script>
</body>
</html>`;
}

function proxyToLocal(req, res, ip) {
  const headers = { ...req.headers, 'x-forwarded-for': ip };
  const proxyReq = http.request(
    {
      hostname: '127.0.0.1',
      port: Number(config.targetPort) || 8080,
      path: req.url,
      method: req.method,
      headers
    },
    proxyRes => {
      res.writeHead(proxyRes.statusCode || 502, proxyRes.headers);
      proxyRes.pipe(res);
    }
  );

  proxyReq.on('error', () => {
    if (!res.headersSent) {
      res.writeHead(502, { 'Content-Type': 'text/html' });
      res.end('<h2>502 - Local website offline hai (port ' + config.targetPort + ').</h2>');
    }
  });

  req.pipe(proxyReq);
}

const server = http.createServer((req, res) => {
  const ip = getClientIp(req);

  // Silent Bypass: Protection OFF ya login change hone par website normal chalti rahegi
  if (!isProtected) {
    return proxyToLocal(req, res, ip);
  }

  // Layer 1: Rate Limit (Default 4 req/sec per IP)
  const now = Date.now();
  const times = (ipHits.get(ip) || []).filter(t => now - t < 1000);
  if (times.length >= maxReq) {
    pendingBlocked++;
    res.writeHead(429, { 'Content-Type': 'text/html' });
    return res.end('<h1>429 - Too Many Requests</h1><p>DDoS Protection active hai. Kripya thoda ruk kar try karein.</p>');
  }
  times.push(now);
  ipHits.set(ip, times);

  // Layer 2: Human Verification Submit
  if (req.method === 'POST' && req.url === '/__shield_verify') {
    let body = '';
    req.on('data', chunk => {
      body += chunk;
      if (body.length > 4096) req.destroy();
    });
    req.on('end', () => {
      const params = new URLSearchParams(body);
      const ts = params.get('ts') || '';
      const nonce = params.get('nonce') || '';
      const csig = params.get('csig') || '';
      const human = params.get('human') || '';
      let ret = params.get('ret') || '/';
      if (!ret.startsWith('/') || ret.startsWith('//')) ret = '/';

      const ua = req.headers['user-agent'] || '';
      const expected = sign(`${ip}|${ua}|${ts}|${nonce}`);
      const age = Date.now() - Number(ts);

      if (human === '1' && age >= 800 && age <= 120000 && safeEqual(csig, expected)) {
        const exp = String(Date.now() + 3600 * 1000); // Exact 1 Hour Pass
        const token = `${exp}.${sign(`${ip}|${ua}|${exp}`)}`;
        pendingVerified++;
        res.writeHead(302, {
          'Set-Cookie': `__human_pass=${encodeURIComponent(token)}; Path=/; Max-Age=3600; HttpOnly; SameSite=Lax`,
          'Location': ret,
          'Cache-Control': 'no-store'
        });
        return res.end();
      }

      res.writeHead(403, { 'Content-Type': 'text/html', 'Cache-Control': 'no-store' });
      return res.end(renderVerifyPage(req, ip));
    });
    return;
  }

  // Layer 3: 1-Hour Human Pass Check
  if (!isHumanVerified(req, ip)) {
    res.writeHead(200, { 'Content-Type': 'text/html', 'Cache-Control': 'no-store' });
    return res.end(renderVerifyPage(req, ip));
  }

  proxyToLocal(req, res, ip);
});

async function syncWithPanel() {
  const vDelta = pendingVerified;
  const bDelta = pendingBlocked;
  pendingVerified = 0;
  pendingBlocked = 0;

  try {
    const r = await fetch(`${config.panelUrl.replace(/\/$/, '')}/api/sync`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        siteId: config.siteId || '',
        username: config.username,
        password: config.password,
        verifiedDelta: vDelta,
        blockedDelta: bDelta
      })
    });
    const data = await r.json();

    if (data.ok) {
      if (data.siteId && config.siteId !== data.siteId) {
        config.siteId = data.siteId;
        fs.writeFileSync(CONFIG_PATH, JSON.stringify(config, null, 2));
      }
      isProtected = Boolean(data.ddosEnabled);
      maxReq = Number(data.maxReq) || 4;
    } else {
      isProtected = false;
    }
  } catch {
    pendingVerified += vDelta;
    pendingBlocked += bDelta;
  }
}

setInterval(syncWithPanel, 5000);
syncWithPanel();

const listenPort = Number(config.listenPort) || 80;
server.listen(listenPort, () => {
  console.log(`PAID ANSH DDOS PROTECTION running on port ${listenPort} -> local port ${config.targetPort}`);
});
