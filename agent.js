const http = require("http");
const https = require("https");
const net = require("net");
const crypto = require("crypto");

// Config from /opt/ansh-ddos-agent/config.env
const FIREBASE_DB_URL = (process.env.FIREBASE_DB_URL || process.env.FIREBASE_URL || "").replace(/\/+$/, "");
const ANSH_USER = (process.env.ANSH_USER || "").trim();
const ANSH_PASS = (process.env.ANSH_PASS || "").trim();
const LISTEN_PORT = Number(process.env.LISTEN_PORT || 8081);
const TARGET_HOST = (process.env.TARGET_HOST || "127.0.0.1").trim();
const TARGET_PORT = Number(process.env.TARGET_PORT || 80);
const SITE_DOMAIN = (process.env.SITE_DOMAIN || process.env.ANSH_DOMAIN || "Protected Site").trim();

const CRED_KEY = crypto.createHash("sha256").update(`${ANSH_USER}:${ANSH_PASS}`).digest("hex");
const COOKIE_SECRET = crypto.createHash("sha256").update(`ansh-shield:${ANSH_USER}:${ANSH_PASS}:v2`).digest("hex");
const COOKIE_NAME = "__ansh_shield";

const MAX_CONN_PER_IP = 40;
const BAN_DURATION_MS = 5 * 60 * 1000;
const COOKIE_TTL_SEC = 1800; // 30 min
const POW_PREFIX = "000";

let shieldOn = true;
let rateLimit = 4;

const stats = {
  totalRequests: 0,
  blockedRequests: 0,
  verifiedHumans: 0
};

const activeConns = new Map();
const rateMap = new Map();
const strikeMap = new Map();
const bannedIps = new Map();

const BAD_UA_REGEX = /(curl\/|wget\/|python-requests|python-urllib|go-http-client|scrapy|libwww-perl|apachebench|wrk\/|siege|hulk|slowloris|masscan|zgrab|nikto|sqlmap)/i;

// Deterministic fast hash (works identically in browser on HTTP & HTTPS)
function anshHash(str) {
  let h1 = 0xdeadbeef ^ str.length;
  let h2 = 0x41c6ce57 ^ str.length;
  for (let i = 0; i < str.length; i++) {
    const ch = str.charCodeAt(i);
    h1 = Math.imul(h1 ^ ch, 2654435761);
    h2 = Math.imul(h2 ^ ch, 1597334677);
  }
  h1 = Math.imul(h1 ^ (h1 >>> 16), 2246822507) ^ Math.imul(h2 ^ (h2 >>> 13), 3266489909);
  h2 = Math.imul(h2 ^ (h2 >>> 16), 2246822507) ^ Math.imul(h1 ^ (h1 >>> 13), 3266489909);
  return (h2 >>> 0).toString(16).padStart(8, "0") + (h1 >>> 0).toString(16).padStart(8, "0");
}

function hmacHex(data) {
  return crypto.createHmac("sha256", COOKIE_SECRET).update(data).digest("hex");
}

function getClientIp(req) {
  const cf = req.headers["cf-connecting-ip"];
  if (cf && typeof cf === "string") return cf.trim().replace(/^::ffff:/, "");
  const xff = req.headers["x-forwarded-for"];
  if (xff && typeof xff === "string") return xff.split(",")[0].trim().replace(/^::ffff:/, "");
  return String(req.socket?.remoteAddress || "0.0.0.0").replace(/^::ffff:/, "");
}

function parseCookies(cookieHeader) {
  const out = {};
  if (!cookieHeader) return out;
  for (const part of cookieHeader.split(";")) {
    const idx = part.indexOf("=");
    if (idx > 0) {
      out[part.slice(0, idx).trim()] = decodeURIComponent(part.slice(idx + 1).trim());
    }
  }
  return out;
}

function makeShieldCookie(ip, ua) {
  const exp = Math.floor(Date.now() / 1000) + COOKIE_TTL_SEC;
  const uaHash = anshHash(String(ua || ""));
  const sig = hmacHex(`${exp}:${ip}:${uaHash}`).slice(0, 32);
  return `${exp}.${sig}`;
}

function isValidShieldCookie(req, ip) {
  const cookies = parseCookies(req.headers.cookie);
  const val = cookies[COOKIE_NAME];
  if (!val) return false;
  const parts = val.split(".");
  if (parts.length !== 2) return false;
  const exp = Number(parts[0]);
  if (!exp || exp < Math.floor(Date.now() / 1000)) return false;
  const uaHash = anshHash(String(req.headers["user-agent"] || ""));
  const expected = hmacHex(`${exp}:${ip}:${uaHash}`).slice(0, 32);
  try {
    return crypto.timingSafeEqual(Buffer.from(parts[1]), Buffer.from(expected));
  } catch {
    return false;
  }
}

function makeChallengeNonce(ip) {
  const ts = Date.now();
  const rnd = crypto.randomBytes(6).toString("hex");
  const sig = hmacHex(`nonce:${ts}:${rnd}:${ip}`).slice(0, 24);
  return `${ts}.${rnd}.${sig}`;
}

function verifyChallenge(nonce, sol, ip) {
  if (typeof nonce !== "string" || typeof sol !== "string") return false;
  const parts = nonce.split(".");
  if (parts.length !== 3) return false;
  const ts = Number(parts[0]);
  if (!ts || Date.now() - ts > 5 * 60 * 1000) return false;
  const expectedSig = hmacHex(`nonce:${ts}:${parts[1]}:${ip}`).slice(0, 24);
  if (parts[2] !== expectedSig) return false;
  return anshHash(`${nonce}:${sol}`).startsWith(POW_PREFIX);
}

function checkRateAndBan(ip) {
  const now = Date.now();
  const banUntil = bannedIps.get(ip);
  if (banUntil && now < banUntil) return "banned";

  let entry = rateMap.get(ip);
  if (!entry || now - entry.windowStart >= 1000) {
    entry = { count: 1, windowStart: now };
    rateMap.set(ip, entry);
    return "ok";
  }

  entry.count++;
  const limit = Math.max(1, Number(rateLimit) || 4);

  if (entry.count > limit * 3) {
    bannedIps.set(ip, now + BAN_DURATION_MS);
    return "banned";
  }

  if (entry.count > limit) {
    const strikes = (strikeMap.get(ip) || 0) + 1;
    strikeMap.set(ip, strikes);
    if (strikes >= 4) {
      bannedIps.set(ip, now + BAN_DURATION_MS);
      strikeMap.delete(ip);
      return "banned";
    }
    return "limited";
  }

  return "ok";
}

function challengeHtml(nonce, ip) {
  const rayId = crypto.randomBytes(4).toString("hex").toUpperCase();
  const safeDomain = SITE_DOMAIN.replace(/[<>&"']/g, "");
  return `<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="UTF-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1.0" />
  <title>Security Check - ${safeDomain}</title>
  <style>
    * { box-sizing: border-box; margin: 0; padding: 0; }
    body {
      min-height: 100vh; display: flex; align-items: center; justify-content: center;
      background: #0d1117; color: #e6edf3; padding: 16px;
      font-family: system-ui, -apple-system, BlinkMacSystemFont, "Segoe UI", sans-serif;
    }
    .card {
      background: #161b22; border: 1px solid #30363d; border-radius: 14px;
      padding: 28px; max-width: 420px; width: 100%;
      box-shadow: 0 20px 50px rgba(0,0,0,0.65);
    }
    .brand { font-size: 12px; letter-spacing: 1px; color: #58a6ff; font-weight: 800; margin-bottom: 8px; }
    h1 { font-size: 22px; margin-bottom: 8px; color: #fff; }
    p { font-size: 14px; color: #8b949e; margin-bottom: 20px; }
    .box-btn {
      display: flex; align-items: center; gap: 14px; background: #0d1117;
      border: 1px solid #30363d; border-radius: 10px; padding: 14px 16px;
      cursor: pointer; user-select: none;
    }
    .box-btn:hover { border-color: #58a6ff; }
    .sq {
      width: 24px; height: 24px; border: 2px solid #8b949e; border-radius: 6px;
      display: flex; align-items: center; justify-content: center; font-weight: 700;
    }
    .meta {
      margin-top: 18px; font-size: 12px; color: #6e7681;
      display: flex; justify-content: space-between; gap: 8px;
    }
  </style>
</head>
<body>
  <div class="card">
    <div class="brand">PAID ANSH DDOS PROTECTION</div>
    <h1>Verify you are human</h1>
    <p>${safeDomain} par jaane se pehle security check complete karein.</p>
    <div id="btn" class="box-btn" role="button" tabindex="0">
      <div id="sq" class="sq"></div>
      <span id="txt" style="font-size:15px;font-weight:600;">I am human</span>
    </div>
    <div class="meta">
      <span>IP: ${ip}</span>
      <span>Ray ID: ${rayId}</span>
    </div>
  </div>
  <script>
    (function () {
      const nonce = ${JSON.stringify(nonce)};
      const prefix = ${JSON.stringify(POW_PREFIX)};
      function anshHash(str) {
        let h1 = 0xdeadbeef ^ str.length;
        let h2 = 0x41c6ce57 ^ str.length;
        for (let i = 0; i < str.length; i++) {
          const ch = str.charCodeAt(i);
          h1 = Math.imul(h1 ^ ch, 2654435761);
          h2 = Math.imul(h2 ^ ch, 1597334677);
        }
        h1 = Math.imul(h1 ^ (h1 >>> 16), 2246822507) ^ Math.imul(h2 ^ (h2 >>> 13), 3266489909);
        h2 = Math.imul(h2 ^ (h2 >>> 16), 2246822507) ^ Math.imul(h1 ^ (h1 >>> 13), 3266489909);
        return (h2 >>> 0).toString(16).padStart(8, "0") + (h1 >>> 0).toString(16).padStart(8, "0");
      }
      let busy = false;
      const btn = document.getElementById("btn");
      const sq = document.getElementById("sq");
      const txt = document.getElementById("txt");

      btn.addEventListener("click", function () {
        if (busy) return;
        busy = true;
        sq.style.borderColor = "#58a6ff";
        sq.textContent = "...";
        txt.textContent = "Verifying browser...";

        setTimeout(async function () {
          let n = 0;
          while (!anshHash(nonce + ":" + n).startsWith(prefix)) { n++; }
          try {
            const res = await fetch("/__ansh_verify", {
              method: "POST",
              headers: { "Content-Type": "application/json" },
              body: JSON.stringify({ nonce: nonce, sol: String(n) })
            });
            const data = await res.json();
            if (data && data.ok) {
              sq.style.background = "#238636";
              sq.style.borderColor = "#238636";
              sq.style.color = "#fff";
              sq.textContent = "✓";
              txt.textContent = "Verified! Redirecting...";
              btn.style.borderColor = "#238636";
              setTimeout(() => location.reload(), 400);
            } else {
              throw new Error("failed");
            }
          } catch (e) {
            busy = false;
            sq.style.borderColor = "#f85149";
            sq.textContent = "!";
            txt.textContent = "Verification failed, try again";
          }
        }, 250);
      });
    })();
  </script>
</body>
</html>`;
}

function proxyToBackend(req, res, ip) {
  const headers = { ...req.headers };
  headers["x-forwarded-for"] = headers["x-forwarded-for"] ? `${headers["x-forwarded-for"]}, ${ip}` : ip;
  headers["x-real-ip"] = ip;

  const proxyReq = http.request(
    {
      hostname: TARGET_HOST,
      port: TARGET_PORT,
      path: req.url,
      method: req.method,
      headers
    },
    (proxyRes) => {
      res.writeHead(proxyRes.statusCode || 502, proxyRes.headers);
      proxyRes.pipe(res);
    }
  );

  proxyReq.on("error", () => {
    if (!res.headersSent) {
      res.writeHead(502, { "Content-Type": "text/plain" });
      res.end("502 Bad Gateway - Backend server unreachable");
    }
  });

  req.pipe(proxyReq);
}

const server = http.createServer((req, res) => {
  const ip = getClientIp(req);
  stats.totalRequests++;

  if (!shieldOn) {
    return proxyToBackend(req, res, ip);
  }

  // Handle server-side PoW verification POST
  if (req.method === "POST" && req.url === "/__ansh_verify") {
    let body = "";
    req.on("data", (chunk) => {
      body += chunk;
      if (body.length > 2048) req.destroy();
    });
    req.on("end", () => {
      try {
        const parsed = JSON.parse(body || "{}");
        if (verifyChallenge(parsed.nonce, parsed.sol, ip)) {
          const token = makeShieldCookie(ip, req.headers["user-agent"]);
          stats.verifiedHumans++;
          res.writeHead(200, {
            "Content-Type": "application/json",
            "Set-Cookie": `${COOKIE_NAME}=${encodeURIComponent(token)}; Path=/; Max-Age=${COOKIE_TTL_SEC}; HttpOnly; SameSite=Lax`,
            "Cache-Control": "no-store"
          });
          return res.end(JSON.stringify({ ok: true }));
        }
      } catch (_) {}
      stats.blockedRequests++;
      res.writeHead(403, { "Content-Type": "application/json" });
      res.end(JSON.stringify({ ok: false }));
    });
    return;
  }

  // 1) Rate limit & Auto-ban check
  const rlStatus = checkRateAndBan(ip);
  if (rlStatus !== "ok") {
    stats.blockedRequests++;
    res.writeHead(429, { "Content-Type": "text/plain", "Connection": "close", "Retry-After": "60" });
    return res.end(rlStatus === "banned" ? "429 IP Temporarily Banned by ANSH DDOS PROTECTION" : "429 Too Many Requests");
  }

  // 2) Already verified human -> forward to backend
  if (isValidShieldCookie(req, ip)) {
    return proxyToBackend(req, res, ip);
  }

  // 3) Drop obvious automated flood bots immediately
  const ua = String(req.headers["user-agent"] || "");
  if (!ua || ua.length < 10 || BAD_UA_REGEX.test(ua)) {
    stats.blockedRequests++;
    res.writeHead(403, { "Content-Type": "text/plain", "Connection": "close" });
    return res.end("403 Blocked by ANSH DDOS PROTECTION");
  }

  // 4) Serve Server-Side PoW Human Verification Gate (backend untouched)
  const nonce = makeChallengeNonce(ip);
  res.writeHead(200, {
    "Content-Type": "text/html; charset=utf-8",
    "Cache-Control": "no-store, no-cache, must-revalidate"
  });
  res.end(challengeHtml(nonce, ip));
});

// Slowloris & HTTP flood socket timeouts
server.headersTimeout = 5000;
server.requestTimeout = 15000;
server.keepAliveTimeout = 5000;

// Concurrent socket flood protection per IP
server.on("connection", (socket) => {
  const ip = String(socket.remoteAddress || "").replace(/^::ffff:/, "");
  if (ip && ip !== "127.0.0.1" && ip !== "::1") {
    const cur = (activeConns.get(ip) || 0) + 1;
    if (cur > MAX_CONN_PER_IP) {
      stats.blockedRequests++;
      socket.destroy();
      return;
    }
    activeConns.set(ip, cur);
    socket.on("close", () => {
      const left = (activeConns.get(ip) || 1) - 1;
      if (left <= 0) activeConns.delete(ip);
      else activeConns.set(ip, left);
    });
  }
});

// WebSocket proxy support (important for game/VPS panels)
server.on("upgrade", (req, clientSocket, head) => {
  const ip = getClientIp(req);
  if (shieldOn) {
    const banUntil = bannedIps.get(ip);
    if ((banUntil && Date.now() < banUntil) || !isValidShieldCookie(req, ip)) {
      stats.blockedRequests++;
      clientSocket.destroy();
      return;
    }
  }

  const targetSocket = net.connect(TARGET_PORT, TARGET_HOST, () => {
    let rawHeaders = `${req.method} ${req.url} HTTP/${req.httpVersion}\r\n`;
    for (let i = 0; i < req.rawHeaders.length; i += 2) {
      rawHeaders += `${req.rawHeaders[i]}: ${req.rawHeaders[i + 1]}\r\n`;
    }
    rawHeaders += "\r\n";
    targetSocket.write(rawHeaders);
    if (head && head.length) targetSocket.write(head);
    targetSocket.pipe(clientSocket);
    clientSocket.pipe(targetSocket);
  });

  targetSocket.on("error", () => clientSocket.destroy());
  clientSocket.on("error", () => targetSocket.destroy());
});

// Firebase Realtime DB HTTP helper
function fbRequest(method, path, payload) {
  return new Promise((resolve, reject) => {
    if (!FIREBASE_DB_URL) return reject(new Error("FIREBASE_DB_URL missing"));
    const u = new URL(`${FIREBASE_DB_URL}${path}`);
    const body = payload !== undefined ? JSON.stringify(payload) : null;
    const req = https.request(
      {
        hostname: u.hostname,
        path: u.pathname + u.search,
        method,
        headers: body ? { "Content-Type": "application/json", "Content-Length": Buffer.byteLength(body) } : {},
        timeout: 6000
      },
      (res) => {
        let data = "";
        res.on("data", (c) => (data += c));
        res.on("end", () => {
          try {
            resolve({ status: res.statusCode, json: data ? JSON.parse(data) : null });
          } catch {
            resolve({ status: res.statusCode, json: null });
          }
        });
      }
    );
    req.on("timeout", () => { req.destroy(); reject(new Error("Firebase timeout")); });
    req.on("error", reject);
    if (body) req.write(body);
    req.end();
  });
}

async function syncWithFirebase() {
  if (!FIREBASE_DB_URL || !ANSH_USER || !ANSH_PASS) return;
  try {
    const cfg = await fbRequest("GET", `/sync/${CRED_KEY}.json`);
    if (cfg.status === 200 && cfg.json && typeof cfg.json === "object") {
      if (cfg.json.protectionOn !== undefined) shieldOn = Boolean(cfg.json.protectionOn);
      else if (cfg.json.enabled !== undefined) shieldOn = Boolean(cfg.json.enabled);
      if (cfg.json.rateLimit) rateLimit = Math.max(1, Number(cfg.json.rateLimit) || 4);
    }

    await fbRequest("PUT", `/sync/${CRED_KEY}/stats.json`, {
      totalRequests: stats.totalRequests,
      blockedRequests: stats.blockedRequests,
      verifiedHumans: stats.verifiedHumans,
      bannedIps: bannedIps.size,
      listenPort: LISTEN_PORT,
      targetPort: TARGET_PORT,
      lastSeen: Date.now()
    });
  } catch (err) {
    console.error("[SYNC ERROR]", err.message);
  }
}

// Memory cleanup every 60s
setInterval(() => {
  const now = Date.now();
  for (const [ip, until] of bannedIps) if (now >= until) bannedIps.delete(ip);
  for (const [ip, entry] of rateMap) if (now - entry.windowStart > 10000) rateMap.delete(ip);
  if (strikeMap.size > 5000) strikeMap.clear();
}, 60000);

process.on("uncaughtException", (err) => console.error("[ERR]", err.message));
process.on("unhandledRejection", (err) => console.error("[REJ]", err?.message || err));

server.listen(LISTEN_PORT, "0.0.0.0", () => {
  console.log(`[ANSH SHIELD] Listening on :${LISTEN_PORT} -> ${TARGET_HOST}:${TARGET_PORT} (${SITE_DOMAIN})`);
  syncWithFirebase();
  setInterval(syncWithFirebase, 5000);
});
