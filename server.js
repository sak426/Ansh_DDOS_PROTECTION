const express = require('express');
const crypto = require('crypto');
const fs = require('fs');
const path = require('path');

const PORT = process.env.PORT || 3000;
const SUPER_OWNER_EMAIL = (process.env.OWNER_EMAIL || 'sakharepurva83@gmail.com').trim().toLowerCase();
const SUPER_OWNER_PASSWORD = process.env.OWNER_PASSWORD || 'OwnerPass123';
const FIREBASE_DB_URL = (process.env.FIREBASE_DB_URL || '').replace(/\/$/, '');
const DATA_FILE = path.join(__dirname, 'db.json');

const SESSION_SECRET = crypto
  .createHash('sha256')
  .update(SUPER_OWNER_EMAIL + ':' + SUPER_OWNER_PASSWORD + ':shield_v1')
  .digest('hex');

let db = { admins: [], sites: {} };

async function loadDb() {
  if (FIREBASE_DB_URL) {
    try {
      const r = await fetch(`${FIREBASE_DB_URL}/shield_db.json`);
      const remote = await r.json();
      if (remote && typeof remote === 'object') {
        db = {
          admins: Array.isArray(remote.admins) ? remote.admins.filter(Boolean) : [],
          sites: remote.sites && typeof remote.sites === 'object' ? remote.sites : {}
        };
        return;
      }
    } catch (e) {
      console.error('Firebase load failed, using local db:', e.message);
    }
  }
  if (fs.existsSync(DATA_FILE)) {
    const local = JSON.parse(fs.readFileSync(DATA_FILE, 'utf8'));
    db = {
      admins: Array.isArray(local.admins) ? local.admins : [],
      sites: local.sites && typeof local.sites === 'object' ? local.sites : {}
    };
  }
}

function saveDb() {
  fs.writeFileSync(DATA_FILE, JSON.stringify(db, null, 2));
  if (FIREBASE_DB_URL) {
    fetch(`${FIREBASE_DB_URL}/shield_db.json`, {
      method: 'PUT',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify(db)
    }).catch(() => {});
  }
}

function genHex(len) {
  return crypto.randomBytes(len).toString('hex').slice(0, len);
}

function signToken(payloadObj) {
  const data = Buffer.from(JSON.stringify(payloadObj)).toString('base64url');
  const sig = crypto.createHmac('sha256', SESSION_SECRET).update(data).digest('base64url');
  return `${data}.${sig}`;
}

function verifyToken(token) {
  if (!token || !token.includes('.')) return null;
  const [data, sig] = token.split('.');
  const expected = crypto.createHmac('sha256', SESSION_SECRET).update(data).digest('base64url');
  const ba = Buffer.from(sig);
  const bb = Buffer.from(expected);
  if (ba.length !== bb.length || !crypto.timingSafeEqual(ba, bb)) return null;
  try {
    const parsed = JSON.parse(Buffer.from(data, 'base64url').toString('utf8'));
    if (!parsed.exp || Date.now() > parsed.exp) return null;
    return parsed;
  } catch {
    return null;
  }
}

function getPanelUrl(req) {
  const proto = (req.headers['x-forwarded-proto'] || 'http').split(',')[0].trim();
  return `${proto}://${req.headers.host}`;
}

const app = express();
app.use(express.json());
app.use(express.static(path.join(__dirname, 'public')));

// ================= AUTH =================
app.post('/api/login', (req, res) => {
  const email = String(req.body.email || '').trim().toLowerCase();
  const password = String(req.body.password || '');

  if (email === SUPER_OWNER_EMAIL && password === SUPER_OWNER_PASSWORD) {
    const token = signToken({ email, role: 'owner', exp: Date.now() + 24 * 3600 * 1000 });
    return res.json({ ok: true, token, role: 'owner', email });
  }

  const admin = db.admins.find(a => a.email === email && a.password === password);
  if (admin) {
    const token = signToken({ email, role: 'admin', exp: Date.now() + 24 * 3600 * 1000 });
    return res.json({ ok: true, token, role: 'admin', email });
  }

  res.status(401).json({ error: 'Galat Gmail ya Password' });
});

function requireAuth(req, res, next) {
  const user = verifyToken(req.headers['x-auth-token']);
  if (!user) return res.status(401).json({ error: 'Session expired, dobara login karein' });

  if (user.role === 'admin') {
    const stillExists = db.admins.some(a => a.email === user.email);
    if (!stillExists) return res.status(401).json({ error: 'Aapka admin access hata diya gaya hai' });
  }

  req.user = user;
  next();
}

function requireSuperOwner(req, res, next) {
  if (req.user.role !== 'owner') {
    return res.status(403).json({ error: 'Sirf Super Owner yeh change kar sakta hai' });
  }
  next();
}

// ================= ADMIN MANAGEMENT (SUPER OWNER ONLY) =================
app.get('/api/admins', requireAuth, requireSuperOwner, (req, res) => {
  res.json({
    superOwner: SUPER_OWNER_EMAIL,
    admins: db.admins.map(a => ({ email: a.email, addedAt: a.addedAt }))
  });
});

app.post('/api/admins/add', requireAuth, requireSuperOwner, (req, res) => {
  const email = String(req.body.email || '').trim().toLowerCase();
  const password = String(req.body.password || '').trim();

  if (!email || !email.includes('@') || !password) {
    return res.status(400).json({ error: 'Valid Gmail aur Password dono daalein' });
  }
  if (email === SUPER_OWNER_EMAIL) {
    return res.status(400).json({ error: 'Super Owner pehle se main owner hai' });
  }

  const existing = db.admins.find(a => a.email === email);
  if (existing) {
    existing.password = password;
  } else {
    db.admins.push({ email, password, addedAt: Date.now() });
  }
  saveDb();
  res.json({ ok: true });
});

app.post('/api/admins/delete', requireAuth, requireSuperOwner, (req, res) => {
  const email = String(req.body.email || '').trim().toLowerCase();
  db.admins = db.admins.filter(a => a.email !== email);
  saveDb();
  res.json({ ok: true });
});

// ================= WEBSITES MANAGEMENT =================
app.get('/api/sites', requireAuth, (req, res) => {
  res.json({
    panelUrl: getPanelUrl(req),
    user: { email: req.user.email, role: req.user.role },
    sites: db.sites
  });
});

app.post('/api/sites/add', requireAuth, (req, res) => {
  const name = String(req.body.name || '').trim();
  const maxReq = Math.max(1, parseInt(req.body.maxReq, 10) || 4);
  if (!name) return res.status(400).json({ error: 'Website link ya naam daalein' });

  const id = 'site_' + genHex(8);
  db.sites[id] = {
    id,
    name,
    username: 'usr_' + genHex(6),
    password: 'P' + genHex(10),
    ddosEnabled: true,
    maxReq,
    verified: 0,
    blocked: 0,
    lastSeen: 0,
    lastAuthOk: false,
    addedBy: req.user.email
  };
  saveDb();
  res.json({ ok: true, site: db.sites[id] });
});

app.post('/api/sites/toggle', requireAuth, (req, res) => {
  const site = db.sites[req.body.id];
  if (!site) return res.status(404).json({ error: 'Site not found' });
  site.ddosEnabled = !site.ddosEnabled;
  saveDb();
  res.json({ ok: true });
});

app.post('/api/sites/creds', requireAuth, (req, res) => {
  const site = db.sites[req.body.id];
  const username = String(req.body.username || '').trim();
  const password = String(req.body.password || '').trim();
  if (!site) return res.status(404).json({ error: 'Site not found' });
  if (!username || !password) return res.status(400).json({ error: 'Username aur Password dono zaroori hain' });

  site.username = username;
  site.password = password;
  site.lastAuthOk = false; // Agle 5 sec mein VPS silent bypass par chala jayega
  saveDb();
  res.json({ ok: true });
});

app.post('/api/sites/delete', requireAuth, (req, res) => {
  delete db.sites[req.body.id];
  saveDb();
  res.json({ ok: true });
});

// ================= VPS AGENT SYNC =================
app.post('/api/sync', (req, res) => {
  const { siteId, username, password, verifiedDelta, blockedDelta } = req.body || {};

  let site = siteId ? db.sites[siteId] : null;
  if (!site && username && password) {
    site = Object.values(db.sites).find(s => s.username === username && s.password === password);
  }

  if (!site) return res.json({ ok: false, ddosEnabled: false });

  site.lastSeen = Date.now();

  if (site.username !== username || site.password !== password) {
    site.lastAuthOk = false;
    saveDb();
    return res.json({ ok: false, ddosEnabled: false });
  }

  site.lastAuthOk = true;
  site.verified = (site.verified || 0) + (Number(verifiedDelta) || 0);
  site.blocked = (site.blocked || 0) + (Number(blockedDelta) || 0);
  saveDb();

  res.json({
    ok: true,
    siteId: site.id,
    ddosEnabled: site.ddosEnabled,
    maxReq: site.maxReq
  });
});

// ================= VPS DOWNLOADABLE FILES =================
app.get('/agent.js', (req, res) => {
  res.setHeader('Content-Type', 'application/javascript');
  res.send(fs.readFileSync(path.join(__dirname, 'agent.js'), 'utf8'));
});

app.get('/install.sh', (req, res) => {
  const panelUrl = getPanelUrl(req);
  res.setHeader('Content-Type', 'text/plain');
  res.send(`#!/bin/bash
set -e
PANEL_URL="${panelUrl}"

clear || true
tput bold 2>/dev/null || true
tput setaf 6 2>/dev/null || true
cat << 'BANNER_EOF'
██████╗  █████╗ ██╗██████╗      █████╗ ███╗   ██╗███████╗██╗  ██╗
██╔══██╗██╔══██╗██║██╔══██╗    ██╔══██╗████╗  ██║██╔════╝██║  ██║
██████╔╝███████║██║██║  ██║    ███████║██╔██╗ ██║███████╗███████║
██╔═══╝ ██╔══██║██║██║  ██║    ██╔══██║██║╚██╗██║╚════██║██╔══██║
██║     ██║  ██║██║██████╔╝    ██║  ██║██║ ╚████║███████║██║  ██║
╚═╝     ╚═╝  ╚═╝╚═╝╚═════╝     ╚═╝  ╚═╝╚═╝  ╚═══╝╚══════╝╚═╝  ╚═╝
=================================================================
                ★  D D O S   P R O T E C T I O N  ★
=================================================================
BANNER_EOF
tput sgr0 2>/dev/null || true

if ! command -v node >/dev/null 2>&1; then
  echo "Node.js install ho raha hai..."
  curl -fsSL https://deb.nodesource.com/setup_20.x | bash -
  apt-get install -y nodejs
fi

mkdir -p /opt/ddos-shield
curl -fsSL "\$PANEL_URL/agent.js" -o /opt/ddos-shield/agent.js

read -p "Owner se mila Username daalein: " SHIELD_USER < /dev/tty
read -p "Owner se mila Password daalein: " SHIELD_PASS < /dev/tty
read -p "Aapki asli website kis local port par chal rahi hai (e.g. 8080): " TARGET_PORT < /dev/tty
read -p "Public Shield Port (default 80): " LISTEN_PORT < /dev/tty
LISTEN_PORT=\${LISTEN_PORT:-80}

node -e "const fs=require('fs');fs.writeFileSync('/opt/ddos-shield/config.json',JSON.stringify({panelUrl:process.argv[1],siteId:'',username:process.argv[2],password:process.argv[3],targetPort:Number(process.argv[4])||8080,listenPort:Number(process.argv[5])||80},null,2));" "\$PANEL_URL" "\$SHIELD_USER" "\$SHIELD_PASS" "\$TARGET_PORT" "\$LISTEN_PORT"

cat << 'LOGIN_EOF' > /usr/local/bin/shield-login
#!/bin/bash
read -p "Naya Username daalein: " NEW_USER < /dev/tty
read -p "Naya Password daalein: " NEW_PASS < /dev/tty
node -e "const fs=require('fs');const p='/opt/ddos-shield/config.json';const c=JSON.parse(fs.readFileSync(p,'utf8'));c.username=process.argv[1];c.password=process.argv[2];c.siteId='';fs.writeFileSync(p,JSON.stringify(c,null,2));" "\$NEW_USER" "\$NEW_PASS"
systemctl restart ddos-shield
echo "Naya login save ho gaya! DDoS Shield restart ho chuka hai."
LOGIN_EOF
chmod +x /usr/local/bin/shield-login

cat << 'SVC_EOF' > /etc/systemd/system/ddos-shield.service
[Unit]
Description=Paid Ansh DDoS Protection Agent
After=network.target

[Service]
ExecStart=/usr/bin/node /opt/ddos-shield/agent.js
Restart=always
RestartSec=3
WorkingDirectory=/opt/ddos-shield

[Install]
WantedBy=multi-user.target
SVC_EOF

systemctl daemon-reload
systemctl enable ddos-shield
systemctl restart ddos-shield

echo ""
echo "Setup Complete! PAID ANSH DDOS PROTECTION port \$LISTEN_PORT par chalu ho gaya hai."
echo "Owner agar kabhi username/password badle, toh run karein: sudo shield-login"
`);
});

loadDb().then(() => {
  app.listen(PORT, () => {
    console.log(`Owner Panel live on port ${PORT} | Super Owner: ${SUPER_OWNER_EMAIL}`);
  });
});
