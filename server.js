const http = require('http');
const fs = require('fs');
const path = require('path');
const crypto = require('crypto');
const vm = require('vm');

const PORT = Number(process.env.PORT) || 3000;
const HOST = process.env.HOST || '0.0.0.0';
const ROOT_DIR = __dirname;
const DATA_DIR = path.join(ROOT_DIR, 'data');
const BACKUP_DIR = path.join(DATA_DIR, 'backups');
const DB_FILE = path.join(DATA_DIR, 'crm_db.json');
const SECRET_FILE = path.join(DATA_DIR, '.session_secret');
const INDEX_FILE = path.join(ROOT_DIR, 'index.html');

fs.mkdirSync(BACKUP_DIR, { recursive: true });

function getSessionSecret() {
  if (process.env.SESSION_SECRET) return process.env.SESSION_SECRET;
  if (fs.existsSync(SECRET_FILE)) return fs.readFileSync(SECRET_FILE, 'utf8').trim();
  const generated = crypto.randomBytes(32).toString('hex');
  fs.writeFileSync(SECRET_FILE, generated, 'utf8');
  return generated;
}
const SESSION_SECRET = getSessionSecret();

function extractSeedFromIndexHtml() {
  if (!fs.existsSync(INDEX_FILE)) {
    return { employees: [], contacts: [], companies: [], deals: [], quotations: [], tasks: [], products: [], orders: [], vouchers: [], receipts: [], accounts: [], journalEntries: [], tickets: [], amcContracts: [], prodJobs: [], workflowOrders: [], integrations: [], auditLogs: [] };
  }
  const html = fs.readFileSync(INDEX_FILE, 'utf8');
  const m = html.match(/function\s+getSeedData\s*\(\)\s*\{([\s\S]*?)\n\s{4}\}/);
  if (!m) throw new Error('Could not locate getSeedData() in index.html');
  const ctx = {};
  vm.createContext(ctx);
  vm.runInContext(`function getSeedData() {${m[1]}\n}`, ctx);
  return ctx.getSeedData();
}

function loadDb() {
  if (!fs.existsSync(DB_FILE)) {
    const seed = extractSeedFromIndexHtml();
    seed._meta = { updatedAt: new Date().toISOString(), version: 1 };
    writeDbAtomic(seed);
    return seed;
  }
  return JSON.parse(fs.readFileSync(DB_FILE, 'utf8'));
}

function writeDbAtomic(db) {
  db._meta = db._meta || {};
  db._meta.updatedAt = new Date().toISOString();
  db._meta.version = (Number(db._meta.version) || 0) + 1;
  const tmp = DB_FILE + '.tmp';
  fs.writeFileSync(tmp, JSON.stringify(db, null, 2), 'utf8');
  fs.renameSync(tmp, DB_FILE);

  const day = new Date().toISOString().slice(0, 10);
  const backupPath = path.join(BACKUP_DIR, `crm_backup_${day}.json`);
  if (!fs.existsSync(backupPath)) {
    fs.writeFileSync(backupPath, JSON.stringify(db, null, 2), 'utf8');
  }
}

function signToken(payload) {
  const body = Buffer.from(JSON.stringify(payload)).toString('base64url');
  const sig = crypto.createHmac('sha256', SESSION_SECRET).update(body).digest('base64url');
  return `${body}.${sig}`;
}

function verifyToken(token) {
  if (!token || typeof token !== 'string' || !token.includes('.')) return null;
  const [body, sig] = token.split('.');
  const expected = crypto.createHmac('sha256', SESSION_SECRET).update(body).digest('base64url');
  if (!crypto.timingSafeEqual(Buffer.from(sig), Buffer.from(expected))) return null;
  try {
    const payload = JSON.parse(Buffer.from(body, 'base64url').toString('utf8'));
    if (payload.exp && Date.now() > payload.exp) return null;
    return payload;
  } catch {
    return null;
  }
}

function sanitizeEmployees(employees) {
  return (employees || []).map(({ password, ...rest }) => rest);
}

function sanitizeState(db) {
  const clone = JSON.parse(JSON.stringify(db));
  clone.employees = sanitizeEmployees(clone.employees);
  return clone;
}

function sendJson(res, status, data) {
  res.writeHead(status, {
    'Content-Type': 'application/json; charset=utf-8',
    'Access-Control-Allow-Origin': '*',
    'Access-Control-Allow-Methods': 'GET, POST, PUT, OPTIONS',
    'Access-Control-Allow-Headers': 'Content-Type, Authorization, x-api-key'
  });
  res.end(JSON.stringify(data));
}

function readBody(req, maxBytes = 10 * 1024 * 1024) {
  return new Promise((resolve, reject) => {
    let size = 0;
    const chunks = [];
    req.on('data', chunk => {
      size += chunk.length;
      if (size > maxBytes) {
        reject(new Error('Payload too large'));
        req.destroy();
        return;
      }
      chunks.push(chunk);
    });
    req.on('end', () => {
      try {
        const raw = Buffer.concat(chunks).toString('utf8');
        resolve(raw ? JSON.parse(raw) : {});
      } catch {
        reject(new Error('Invalid JSON'));
      }
    });
    req.on('error', reject);
  });
}

function authenticate(req, db) {
  const auth = req.headers.authorization || '';
  const token = auth.startsWith('Bearer ') ? auth.slice(7).trim() : '';
  const payload = verifyToken(token);
  if (!payload) return null;
  return (db.employees || []).find(e => e.id === payload.userId) || null;
}

const server = http.createServer(async (req, res) => {
  const urlObj = new URL(req.url, `http://${req.headers.host || 'localhost'}`);
  const pathname = urlObj.pathname;

  if (req.method === 'OPTIONS') {
    res.writeHead(204, {
      'Access-Control-Allow-Origin': '*',
      'Access-Control-Allow-Methods': 'GET, POST, PUT, OPTIONS',
      'Access-Control-Allow-Headers': 'Content-Type, Authorization, x-api-key'
    });
    res.end();
    return;
  }

  if (req.method === 'GET' && (pathname === '/' || pathname === '/index.html')) {
    if (!fs.existsSync(INDEX_FILE)) {
      res.writeHead(404, { 'Content-Type': 'text/plain' });
      res.end('index.html not found');
      return;
    }
    res.writeHead(200, { 'Content-Type': 'text/html; charset=utf-8' });
    fs.createReadStream(INDEX_FILE).pipe(res);
    return;
  }

  if (req.method === 'GET' && pathname === '/api/health') {
    const db = loadDb();
    sendJson(res, 200, { ok: true, mode: 'multi-user-backend', updatedAt: db._meta?.updatedAt || null });
    return;
  }

  if (req.method === 'POST' && pathname === '/api/login') {
    try {
      const body = await readBody(req);
      const id = String(body.identifier || '').trim().toLowerCase();
      const pw = String(body.password || '');
      const db = loadDb();
      const user = (db.employees || []).find(e =>
        ((e.email || '').toLowerCase() === id || (e.name || '').toLowerCase() === id) && e.password === pw
      );
      if (!user) {
        sendJson(res, 401, { ok: false, error: 'Invalid username/email or password' });
        return;
      }
      const token = signToken({ userId: user.id, dept: user.dept, exp: Date.now() + 24 * 60 * 60 * 1000 });
      const { password, ...safeUser } = user;
      sendJson(res, 200, { ok: true, token, user: safeUser });
    } catch (e) {
      sendJson(res, 400, { ok: false, error: e.message });
    }
    return;
  }

  if (req.method === 'GET' && pathname === '/api/state') {
    const db = loadDb();
    const user = authenticate(req, db);
    if (!user) {
      sendJson(res, 401, { ok: false, error: 'Unauthorized' });
      return;
    }
    sendJson(res, 200, { ok: true, state: sanitizeState(db), updatedAt: db._meta?.updatedAt });
    return;
  }

  if (req.method === 'PUT' && pathname === '/api/state') {
    try {
      const db = loadDb();
      const user = authenticate(req, db);
      if (!user) {
        sendJson(res, 401, { ok: false, error: 'Unauthorized' });
        return;
      }
      const incoming = await readBody(req);
      if (!incoming || typeof incoming !== 'object' || !Array.isArray(incoming.contacts)) {
        sendJson(res, 400, { ok: false, error: 'Invalid CRM state payload' });
        return;
      }

      // Enforce server-side RBAC on employees & permissions: only Owner may alter employees
      if (user.dept === 'Owner' && Array.isArray(incoming.employees)) {
        const oldPassMap = new Map((db.employees || []).map(e => [e.id, e.password]));
        incoming.employees = incoming.employees.map(emp => ({
          ...emp,
          password: emp.password || oldPassMap.get(emp.id) || '1234'
        }));
      } else {
        incoming.employees = db.employees;
      }

      incoming._meta = db._meta || {};
      writeDbAtomic(incoming);
      sendJson(res, 200, { ok: true, updatedAt: incoming._meta.updatedAt, version: incoming._meta.version });
    } catch (e) {
      sendJson(res, 400, { ok: false, error: e.message });
    }
    return;
  }

  if (req.method === 'POST' && pathname.startsWith('/api/webhook/')) {
    try {
      const portalId = decodeURIComponent(pathname.slice('/api/webhook/'.length));
      const db = loadDb();
      const portal = (db.integrations || []).find(p => p.id === portalId || p.name.toLowerCase() === portalId.toLowerCase());
      if (!portal || !portal.active) {
        sendJson(res, 404, { ok: false, error: 'Active integration source not found' });
        return;
      }
      const apiKey = req.headers['x-api-key'] || urlObj.searchParams.get('key') || '';
      if (portal.apiKey && apiKey !== portal.apiKey) {
        sendJson(res, 403, { ok: false, error: 'Invalid API key' });
        return;
      }
      const body = await readBody(req);
      const email = String(body.email || '').trim().toLowerCase();
      const phone = String(body.phone || '').replace(/\D/g, '').slice(-10);
      const dup = (db.contacts || []).find(c =>
        (email && (c.email || '').toLowerCase() === email) ||
        (phone && String(c.phone || '').replace(/\D/g, '').slice(-10) === phone)
      );
      if (dup) {
        sendJson(res, 200, { ok: true, deduplicated: true, contactId: dup.id });
        return;
      }
      const newId = 'c_' + Date.now();
      const today = new Date().toISOString().slice(0, 10);
      db.contacts.unshift({
        id: newId,
        name: String(body.name || 'Portal Enquiry').trim(),
        email: String(body.email || '').trim(),
        phone: String(body.phone || '').trim(),
        companyId: '',
        role: String(body.role || 'Buyer').trim(),
        status: 'Lead',
        source: portal.name,
        assignedTo: portal.defaultEmp || 'e1',
        productCode: String(body.productCode || '').trim(),
        reqQty: Number(body.reqQty) || 1,
        expectedValue: Number(body.expectedValue) || 0,
        priority: 'Warm',
        followUpDate: today,
        city: String(body.city || '').trim(),
        gstin: String(body.gstin || '').trim(),
        notes: String(body.notes || `Captured via ${portal.name} webhook`).trim(),
        createdAt: today
      });
      portal.lastSync = new Date().toISOString().slice(0, 16).replace('T', ' ');
      writeDbAtomic(db);
      sendJson(res, 201, { ok: true, deduplicated: false, contactId: newId });
    } catch (e) {
      sendJson(res, 400, { ok: false, error: e.message });
    }
    return;
  }

  sendJson(res, 404, { ok: false, error: 'Not found' });
});

server.listen(PORT, HOST, () => {
  console.log(`Preetemp CRM & ERP server running at http://localhost:${PORT}`);
});
