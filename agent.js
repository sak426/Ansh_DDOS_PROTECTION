/**
 * PAID ANSH DDOS PROTECTION — VPS Reverse Proxy Agent
 * Zero external npm dependencies (Pure Node.js)
 * Features:
 * - Direct 24/7 Firebase Realtime Database Sync
 * - Cloudflare-Style Human Verification (Auto Light/Dark Theme)
 * - 1-Hour Signed Human Pass Cookie
 * - Configurable Per-IP Rate Limit (Default 4 req/sec)
 * - Automatic Silent Bypass when credentials change or shield is OFF
 */

const http = require("http");
const https = require("https");
const crypto = require("crypto");
const net = require("net");

const FIREBASE_DB_URL = (process.env.FIREBASE_DB_URL || "https://ansh-ddos-protection-default-rtdb.asia-southeast1.firebasedatabase.app").replace(/\/$/, "");
const ANSH_USER = process.env.ANSH_USER || "";
const ANSH_PASS = process.env.ANSH_PASS || "";
const LISTEN_PORT = Number(process.env.LISTEN_PORT || 80);
const TARGET_HOST = process.env.TARGET_HOST || "127.0.0.1";
const TARGET_PORT = Number(process.env.TARGET_PORT || 3000);
const DEFAULT_DOMAIN = process.env.SITE_DOMAIN || "Protected Website";

if (!ANSH_USER || !ANSH_PASS) {
  console.error("[ANSH-AGENT] Missing ANSH_USER or ANSH_PASS environment variables.");
  process.exit(1);
}

const CRED_KEY = crypto.createHash("sha256").update(`${ANSH_USER}:${ANSH_PASS}`).digest("hex");
const SERVER_SECRET = crypto.createHash("sha256").update(CRED_KEY + ":" + crypto.randomBytes(16).toString("hex")).digest("hex");

// Live synced state (starts in Silent Bypass until Firebase confirms protectionOn = true)
let state = {
  connected: false,
  protectionOn: false,
  domain: DEFAULT_DOMAIN,
  rateLimit: 4,
  passDuration: 3600
};

let stats = {
  totalRequests: 0,
  blockedRequests: 0,
  verifiedHumans: 0
};

// In-memory rate limiter per IP
const ipHits = new Map();
setInterval(() => {
  const now = Date.now();
  for (const [ip, rec] of ipHits.entries()) {
    if (now - rec.windowStart > 10000) ipHits.delete(ip);
  }
}, 15000);

function getClientIp(req) {
  const xff = req.headers["x-forwarded-for"];
  if (xff) return String(xff).split(",")[0].trim();
  return (req.socket.remoteAddress || "0.0.0.0").replace(/^::ffff:/, "");
}

function ipHash(ip) {
  return crypto.createHash("sha256").update(ip + ":" + SERVER_SECRET).digest("hex").slice(0, 16);
}

function signData(payload) {
  return crypto.createHmac("sha256", SERVER_SECRET).update(payload).digest("hex").slice(0, 32);
}

function parseCookies(req) {
  const list = {};
  const rc = req.headers.cookie;
  if (!rc) return list;
  rc.split(";").forEach((c) => {
    const idx = c.indexOf("=");
    if (idx > 0) list[c.slice(0, idx).trim()] = decodeURIComponent(c.slice(idx + 1).trim());
  });
  return list;
}

function hasValidHumanPass(req, ip) {
  const cookies = parseCookies(req);
  const raw = cookies.__ansh_pass;
  if (!raw) return false;
  const parts = raw.split(".");
  if (parts.length !== 3) return false;
  const [expStr, iHash, sig] = parts;
  const exp = Number(expStr);
  if (!exp || Date.now() > exp) return false;
  if (iHash !== ipHash(ip)) return false;
  const expected = signData(`${expStr}.${iHash}`);
  return sig === expected;
}

function createHumanPassCookie(ip) {
  const exp = Date.now() + state.passDuration * 1000;
  const iHash = ipHash(ip);
  const sig = signData(`${exp}.${iHash}`);
  const val = `${exp}.${iHash}.${sig}`;
  return `__ansh_pass=${val}; Max-Age=${state.passDuration}; Path=/; HttpOnly; SameSite=Lax`;
}

function createChallengeToken(ip) {
  const ts = Date.now();
  const nonce = crypto.randomBytes(6).toString("hex");
  const iHash = ipHash(ip);
  const sig = signData(`chal.${ts}.${nonce}.${iHash}`);
  return `${ts}.${nonce}.${iHash}.${sig}`;
}

function fnv1a(str) {
  let h = 2166136261;
  for (let i = 0; i < str.length; i++) {
    h ^= str.charCodeAt(i);
    h = Math.imul(h, 16777619);
  }
  return (h >>> 0).toString(16);
}

function verifyChallengeToken(token, proof, ip) {
  if (!token || !proof) return false;
  const parts = String(token).split(".");
  if (parts.length !== 4) return false;
  const [tsStr, nonce, iHash, sig] = parts;
  const ts = Number(tsStr);
  if (!ts || Date.now() - ts > 120000) return false; // 2 min max challenge age
  if (iHash !== ipHash(ip)) return false;
  if (sig !== signData(`chal.${tsStr}.${nonce}.${iHash}`)) return false;
  const expectedProof = fnv1a(`${nonce}:PAID_ANSH:${tsStr}`);
  return proof === expectedProof;
}

function checkRateLimit(ip, isVerified) {
  const now = Date.now();
  let rec = ipHits.get(ip);
  if (!rec || now - rec.windowStart >= 1000) {
    rec = { windowStart: now, count: 0 };
    ipHits.set(ip, rec);
  }
  rec.count++;
  // Strict panel rateLimit (default 4 req/sec) for unverified visitors;
  // allow normal asset bursts (10x) for already-verified humans so CSS/JS/images load smoothly.
  const limit = isVerified ? Math.max(20, state.rateLimit * 10) : state.rateLimit;
  return rec.count <= limit;
}

function escHtml(s) {
  return String(s || "").replace(/[&<>"']/g, (m) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" }[m]));
}

// CLOUDFLARE-STYLE HUMAN VERIFICATION PAGE (AUTO LIGHT/DARK THEME)
function renderCloudflareChallenge(host, ip, token, originalUrl) {
  const rayId = crypto.randomBytes(8).toString("hex");
  const displayDomain = escHtml(host || state.domain);
  const safeNext = escHtml(originalUrl || "/");
  return `<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="UTF-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1.0" />
  <title>Just a moment...</title>
  <style>
    :root {
      --bg: #ffffff;
      --text: #313131;
      --muted: #595959;
      --box-bg: #fafafa;
      --box-border: #e0e0e0;
      --chk-border: #6d6d6d;
      --chk-bg: #ffffff;
      --divider: #e5e5e5;
      --accent: #0051c3;
      --green: #038127;
    }
    @media (prefers-color-scheme: dark) {
      :root {
        --bg: #1c1c1c;
        --text: #d9d9d9;
        --muted: #a6a6a6;
        --box-bg: #232323;
        --box-border: #3d3d3d;
        --chk-border: #8a8a8a;
        --chk-bg: #1c1c1c;
        --divider: #333333;
        --accent: #38bdf8;
        --green: #22c55e;
      }
    }
    * { box-sizing: border-box; margin: 0; padding: 0; font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, Helvetica, Arial, sans-serif; }
    body {
      background: var(--bg);
      color: var(--text);
      min-height: 100vh;
      display: flex;
      flex-direction: column;
      justify-content: space-between;
    }
    .main-wrap {
      width: 100%;
      max-width: 780px;
      margin: 7.5rem auto 2rem;
      padding: 0 24px;
    }
    .domain-title {
      font-size: 2rem;
      font-weight: 600;
      line-height: 1.25;
      margin-bottom: 10px;
      word-break: break-word;
    }
    .subtitle {
      font-size: 1.05rem;
      font-weight: 500;
      color: var(--text);
      margin-bottom: 24px;
    }
    .cf-box {
      display: flex;
      align-items: center;
      justify-content: space-between;
      width: 100%;
      max-width: 320px;
      min-height: 68px;
      padding: 12px 16px;
      background: var(--box-bg);
      border: 1px solid var(--box-border);
      border-radius: 4px;
      margin-bottom: 24px;
      user-select: none;
    }
    .cf-left {
      display: flex;
      align-items: center;
      gap: 12px;
      cursor: pointer;
    }
    .cb-wrap {
      width: 28px;
      height: 28px;
      display: flex;
      align-items: center;
      justify-content: center;
    }
    .cb-box {
      width: 24px;
      height: 24px;
      border: 2px solid var(--chk-border);
      border-radius: 3px;
      background: var(--chk-bg);
      transition: border-color 0.15s;
    }
    .cf-left:hover .cb-box { border-color: var(--accent); }
    .spinner {
      width: 24px;
      height: 24px;
      border: 3px solid rgba(56, 189, 248, 0.25);
      border-top-color: var(--accent);
      border-radius: 50%;
      animation: spin 0.8s linear infinite;
      display: none;
    }
    .check-ok {
      width: 26px;
      height: 26px;
      border-radius: 50%;
      background: var(--green);
      color: #fff;
      display: none;
      align-items: center;
      justify-content: center;
      font-size: 15px;
      font-weight: 900;
    }
    @keyframes spin { to { transform: rotate(360deg); } }
    .cb-label {
      font-size: 0.92rem;
      font-weight: 500;
      color: var(--text);
    }
    .cf-brand {
      display: flex;
      flex-direction: column;
      align-items: flex-end;
      text-align: right;
      gap: 2px;
    }
    .cf-brand-top {
      display: flex;
      align-items: center;
      gap: 5px;
      font-size: 0.78rem;
      font-weight: 800;
      letter-spacing: 0.5px;
      color: var(--text);
    }
    .cf-brand-sub {
      font-size: 0.65rem;
      color: var(--muted);
    }
    .note {
      font-size: 0.94rem;
      color: var(--muted);
      line-height: 1.5;
    }
    footer {
      width: 100%;
      max-width: 780px;
      margin: 0 auto;
      padding: 18px 24px 28px;
      border-top: 1px solid var(--divider);
      font-size: 0.8rem;
      color: var(--muted);
      text-align: center;
    }
    .ray { font-family: monospace; margin-bottom: 6px; }
    .powered strong { color: var(--text); letter-spacing: 0.4px; }
    @media (max-width: 520px) {
      .main-wrap { margin-top: 4rem; }
      .domain-title { font-size: 1.6rem; }
    }
  </style>
</head>
<body>
  <main class="main-wrap">
    <h1 class="domain-title">${displayDomain}</h1>
    <p class="subtitle">Verify you are human by completing the action below.</p>

    <div class="cf-box" id="verifyBox">
      <div class="cf-left" id="verifyTrigger" role="button" tabindex="0" aria-label="Verify you are human">
        <div class="cb-wrap">
          <div class="cb-box" id="cbBox"></div>
          <div class="spinner" id="cbSpin"></div>
          <div class="check-ok" id="cbOk">&#10003;</div>
        </div>
        <span class="cb-label" id="cbLabel">Verify you are human</span>
      </div>
      <div class="cf-brand">
        <div class="cf-brand-top">
          <svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.2" stroke-linecap="round" stroke-linejoin="round" style="color:var(--accent)">
            <path d="M12 22s8-4 8-10V5l-8-3-8 3v7c0 6 8 10 8 10z"></path>
            <path d="M9 12l2 2 4-4"></path>
          </svg>
          <span>PAID ANSH</span>
        </div>
        <div class="cf-brand-sub">DDoS Protection</div>
      </div>
    </div>

    <p class="note">${displayDomain} needs to review the security of your connection before proceeding.</p>
  </main>

  <footer>
    <div class="ray">Ray ID: <code>${rayId}</code> &bull; Your IP: <code>${escHtml(ip)}</code></div>
    <div class="powered">Performance &amp; security by <strong>PAID ANSH DDOS PROTECTION</strong></div>
  </footer>

  <script>
    (function () {
      var token = ${JSON.stringify(token)};
      var nextUrl = ${JSON.stringify(safeNext)};
      var busy = false;

      function fnv1a(str) {
        var h = 2166136261;
        for (var i = 0; i < str.length; i++) {
          h ^= str.charCodeAt(i);
          h = Math.imul(h, 16777619);
        }
        return (h >>> 0).toString(16);
      }

      function runCheck() {
        if (busy) return;
        busy = true;
        document.getElementById("cbBox").style.display = "none";
        document.getElementById("cbSpin").style.display = "block";
        document.getElementById("cbLabel").textContent = "Verifying...";

        var parts = token.split(".");
        var proof = fnv1a(parts[1] + ":PAID_ANSH:" + parts[0]);

        setTimeout(function () {
          fetch("/__ansh_verify", {
            method: "POST",
            headers: { "Content-Type": "application/json" },
            body: JSON.stringify({ token: token, proof: proof })
          })
          .then(function (r) {
            if (!r.ok) throw new Error("Failed");
            document.getElementById("cbSpin").style.display = "none";
            document.getElementById("cbOk").style.display = "flex";
            document.getElementById("cbLabel").textContent = "Success!";
            setTimeout(function () {
              window.location.replace(nextUrl);
            }, 450);
          })
          .catch(function () {
            busy = false;
            document.getElementById("cbSpin").style.display = "none";
            document.getElementById("cbBox").style.display = "block";
            document.getElementById("cbLabel").textContent = "Retry verification";
          });
        }, 900);
      }

      var trigger = document.getElementById("verifyTrigger");
      trigger.addEventListener("click", runCheck);
      trigger.addEventListener("keydown", function (e) {
        if (e.key === "Enter" || e.key === " ") { e.preventDefault(); runCheck(); }
      });
    })();
  </script>
</body>
</html>`;
}

// PROXY REQUEST TO ORIGIN SERVER
function proxyRequest(req, res) {
  const options = {
    hostname: TARGET_HOST,
    port: TARGET_PORT,
    path: req.url,
    method: req.method,
    headers: {
      ...req.headers,
      "x-forwarded-for": getClientIp(req)
    }
  };

  const proxyReq = http.request(options, (proxyRes) => {
    res.writeHead(proxyRes.statusCode || 502, proxyRes.headers);
    proxyRes.pipe(res, { end: true });
  });

  proxyReq.on("error", () => {
    if (!res.headersSent) {
      res.writeHead(502, { "Content-Type": "text/plain" });
      res.end("502 Bad Gateway — Origin server unreachable (" + TARGET_HOST + ":" + TARGET_PORT + ")");
    }
  });

  req.pipe(proxyReq, { end: true });
}

// FIREBASE SYNC (EVERY 5 SECONDS)
function firebaseRequest(method, path, bodyObj) {
  return new Promise((resolve) => {
    const urlObj = new URL(FIREBASE_DB_URL + path);
    const payload = bodyObj ? JSON.stringify(bodyObj) : null;
    const req = https.request({
      hostname: urlObj.hostname,
      path: urlObj.pathname + urlObj.search,
      method,
      headers: payload ? {
        "Content-Type": "application/json",
        "Content-Length": Buffer.byteLength(payload)
      } : {}
    }, (res) => {
      let data = "";
      res.on("data", (chunk) => { data += chunk; });
      res.on("end", () => {
        if (res.statusCode >= 200 && res.statusCode < 300) {
          try { resolve(JSON.parse(data)); } catch { resolve(null); }
        } else {
          resolve(null);
        }
      });
    });
    req.on("error", () => resolve(null));
    req.setTimeout(4500, () => { req.destroy(); resolve(null); });
    if (payload) req.write(payload);
    req.end();
  });
}

let syncTick = 0;
async function syncWithFirebase() {
  const data = await firebaseRequest("GET", `/sync/${CRED_KEY}.json`);
  if (!data || !data.siteId) {
    // Credentials changed or site removed -> SILENT BYPASS
    if (state.connected || state.protectionOn) {
      console.log("[ANSH-AGENT] Credentials invalid/changed or site removed -> Entering SILENT BYPASS.");
    }
    state.connected = false;
    state.protectionOn = false;
    return;
  }

  state.connected = true;
  state.protectionOn = Boolean(data.protectionOn);
  state.domain = data.domain || DEFAULT_DOMAIN;
  state.rateLimit = Math.max(1, Number(data.rateLimit) || 4);
  state.passDuration = Math.max(60, Number(data.passDuration) || 3600);

  // Report live stats every 2nd tick (10 seconds)
  syncTick++;
  if (syncTick % 2 === 1) {
    await firebaseRequest("PUT", `/sync/${CRED_KEY}/stats.json`, {
      lastSeen: Date.now(),
      totalRequests: stats.totalRequests,
      blockedRequests: stats.blockedRequests,
      verifiedHumans: stats.verifiedHumans,
      status: "online"
    });
  }
}

syncWithFirebase();
setInterval(syncWithFirebase, 5000);

// HTTP SERVER
const server = http.createServer((req, res) => {
  stats.totalRequests++;
  const ip = getClientIp(req);

  // SILENT BYPASS MODE (when shield OFF or credentials changed)
  if (!state.protectionOn) {
    return proxyRequest(req, res);
  }

  // VERIFICATION ENDPOINT
  if (req.url === "/__ansh_verify" && req.method === "POST") {
    let body = "";
    req.on("data", (chunk) => {
      body += chunk;
      if (body.length > 4096) req.destroy();
    });
    req.on("end", () => {
      try {
        const parsed = JSON.parse(body);
        if (verifyChallengeToken(parsed.token, parsed.proof, ip)) {
          stats.verifiedHumans++;
          res.writeHead(200, {
            "Content-Type": "application/json",
            "Set-Cookie": createHumanPassCookie(ip)
          });
          return res.end(JSON.stringify({ ok: true }));
        }
      } catch {}
      stats.blockedRequests++;
      res.writeHead(403, { "Content-Type": "application/json" });
      res.end(JSON.stringify({ ok: false }));
    });
    return;
  }

  const verified = hasValidHumanPass(req, ip);

  // RATE LIMIT CHECK
  if (!checkRateLimit(ip, verified)) {
    stats.blockedRequests++;
    res.writeHead(429, { "Content-Type": "text/plain" });
    return res.end("429 Too Many Requests — Blocked by PAID ANSH DDOS PROTECTION");
  }

  // HUMAN PASS CHECK
  if (!verified) {
    const token = createChallengeToken(ip);
    const html = renderCloudflareChallenge(req.headers.host || state.domain, ip, token, req.url || "/");
    res.writeHead(403, {
      "Content-Type": "text/html; charset=utf-8",
      "Cache-Control": "no-store, no-cache, must-revalidate"
    });
    return res.end(html);
  }

  return proxyRequest(req, res);
});

// WEBSOCKET UPGRADE SUPPORT
server.on("upgrade", (req, socket, head) => {
  const ip = getClientIp(req);
  if (state.protectionOn && !hasValidHumanPass(req, ip)) {
    socket.write("HTTP/1.1 403 Forbidden\r\n\r\n");
    socket.destroy();
    return;
  }
  const targetSocket = net.connect(TARGET_PORT, TARGET_HOST, () => {
    let rawHeaders = `${req.method} ${req.url} HTTP/${req.httpVersion}\r\n`;
    for (let i = 0; i < req.rawHeaders.length; i += 2) {
      rawHeaders += `${req.rawHeaders[i]}: ${req.rawHeaders[i + 1]}\r\n`;
    }
    rawHeaders += "\r\n";
    targetSocket.write(rawHeaders);
    if (head && head.length) targetSocket.write(head);
    targetSocket.pipe(socket);
    socket.pipe(targetSocket);
  });
  targetSocket.on("error", () => socket.destroy());
  socket.on("error", () => targetSocket.destroy());
});

server.listen(LISTEN_PORT, "0.0.0.0", () => {
  console.log("==================================================");
  console.log("          PAID ANSH DDOS PROTECTION AGENT         ");
  console.log("==================================================");
  console.log(`Listening on : 0.0.0.0:${LISTEN_PORT}`);
  console.log(`Forwarding to: ${TARGET_HOST}:${TARGET_PORT}`);
  console.log(`Domain       : ${DEFAULT_DOMAIN}`);
  console.log("Status       : Syncing with Firebase (24/7)...");
});
