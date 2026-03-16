const express = require('express');
const Database = require('better-sqlite3');
const crypto = require('crypto');
const path = require('path');

const app = express();
const PORT = process.env.PORT || 3737;

// ========== Database Setup ==========
const db = new Database(path.join(__dirname, 'menuly.db'));
db.pragma('journal_mode = WAL');

db.exec(`
  CREATE TABLE IF NOT EXISTS access_codes (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    code TEXT UNIQUE NOT NULL,
    marketplace TEXT,
    max_uses INTEGER DEFAULT 1,
    used_count INTEGER DEFAULT 0,
    created_at TEXT DEFAULT (datetime('now')),
    notes TEXT
  );

  CREATE TABLE IF NOT EXISTS activations (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    access_code TEXT NOT NULL,
    license_key TEXT NOT NULL,
    buyer_name TEXT,
    buyer_email TEXT,
    marketplace TEXT,
    ip_address TEXT,
    activated_at TEXT DEFAULT (datetime('now')),
    FOREIGN KEY (access_code) REFERENCES access_codes(code)
  );

  CREATE TABLE IF NOT EXISTS admin_users (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    username TEXT UNIQUE NOT NULL,
    password_hash TEXT NOT NULL,
    created_at TEXT DEFAULT (datetime('now'))
  );

  CREATE TABLE IF NOT EXISTS licencas (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    chave_parcial TEXT NOT NULL UNIQUE,
    chave_completa TEXT,
    cliente_nome TEXT,
    status TEXT DEFAULT 'ativa' CHECK(status IN ('ativa', 'suspensa')),
    ultimo_checkin TEXT,
    ip_ultimo_checkin TEXT,
    criado_em TEXT DEFAULT (datetime('now')),
    activation_id INTEGER,
    FOREIGN KEY (activation_id) REFERENCES activations(id)
  );
`);

// Create default admin if none exists
const adminExists = db.prepare('SELECT COUNT(*) as count FROM admin_users').get();
if (adminExists.count === 0) {
  const defaultHash = crypto.createHash('sha256').update('menuly2024').digest('hex');
  db.prepare('INSERT INTO admin_users (username, password_hash) VALUES (?, ?)').run('admin', defaultHash);
  console.log('Admin padrao criado -> usuario: admin | senha: menuly2024');
}

// ========== Middleware ==========
app.use(express.json());
app.use(express.static(path.join(__dirname, 'public')));

// Simple rate limiting (in-memory)
const rateLimits = new Map();

function rateLimit(windowMs, maxRequests) {
  return (req, res, next) => {
    const ip = req.ip;
    const now = Date.now();
    const windowStart = now - windowMs;

    if (!rateLimits.has(ip)) rateLimits.set(ip, []);

    const timestamps = rateLimits.get(ip).filter(t => t > windowStart);
    rateLimits.set(ip, timestamps);

    if (timestamps.length >= maxRequests) {
      return res.status(429).json({ error: 'Muitas tentativas. Aguarde alguns minutos.' });
    }

    timestamps.push(now);
    next();
  };
}

// Admin auth middleware
function adminAuth(req, res, next) {
  const authHeader = req.headers.authorization;
  if (!authHeader || !authHeader.startsWith('Basic ')) {
    return res.status(401).json({ error: 'Autenticacao necessaria.' });
  }

  const decoded = Buffer.from(authHeader.split(' ')[1], 'base64').toString();
  const [username, password] = decoded.split(':');
  const passwordHash = crypto.createHash('sha256').update(password || '').digest('hex');

  const user = db.prepare('SELECT * FROM admin_users WHERE username = ? AND password_hash = ?').get(username, passwordHash);
  if (!user) {
    return res.status(401).json({ error: 'Credenciais invalidas.' });
  }

  next();
}

// ========== Key Generation (same algorithm as Dart keygen) ==========
function generateLicenseKey() {
  const chars = 'ABCDEFGHJKLMNPQRSTUVWXYZ23456789';
  const parts = [];
  for (let p = 0; p < 4; p++) {
    let segment = '';
    for (let c = 0; c < 4; c++) {
      const randomBytes = crypto.randomBytes(4);
      segment += chars[randomBytes.readUInt32BE(0) % chars.length];
    }
    parts.push(segment);
  }
  return parts.join('-');
}

// ========== API Routes ==========

// POST /api/validate — Validate access code and generate license key
app.post('/api/validate', rateLimit(15 * 60 * 1000, 10), (req, res) => {
  const { code, marketplace, name, email } = req.body;

  if (!code || !marketplace || !name) {
    return res.status(400).json({ error: 'Preencha todos os campos obrigatorios.' });
  }

  const cleanCode = code.trim().toUpperCase();

  // Check if code exists and has remaining uses
  const accessCode = db.prepare('SELECT * FROM access_codes WHERE code = ?').get(cleanCode);

  if (!accessCode) {
    return res.status(404).json({ error: 'Codigo de acesso invalido.' });
  }

  if (accessCode.used_count >= accessCode.max_uses) {
    return res.status(410).json({ error: 'Este codigo ja foi utilizado o numero maximo de vezes.' });
  }

  // Check if this code was already activated (return existing key)
  const existingActivation = db.prepare('SELECT * FROM activations WHERE access_code = ?').get(cleanCode);
  if (existingActivation) {
    return res.json({
      success: true,
      license_key: existingActivation.license_key,
      reused: true,
      message: 'Licenca ja gerada anteriormente para este codigo.'
    });
  }

  // Generate new key
  const licenseKey = generateLicenseKey();

  // Save activation
  const insertActivation = db.prepare(`
    INSERT INTO activations (access_code, license_key, buyer_name, buyer_email, marketplace, ip_address)
    VALUES (?, ?, ?, ?, ?, ?)
  `);

  const updateCode = db.prepare('UPDATE access_codes SET used_count = used_count + 1 WHERE code = ?');

  const transaction = db.transaction(() => {
    insertActivation.run(cleanCode, licenseKey, name.trim(), email?.trim() || null, marketplace, req.ip);
    updateCode.run(cleanCode);
  });

  transaction();

  // Create license record linked to activation
  const chavePartial = '****-' + licenseKey.split('-').pop();
  db.prepare(`
    INSERT INTO licencas (chave_parcial, chave_completa, cliente_nome, status, activation_id)
    VALUES (?, ?, ?, 'ativa', last_insert_rowid())
  `).run(chavePartial, licenseKey, name.trim());

  res.json({
    success: true,
    license_key: licenseKey,
    reused: false,
    message: 'Licenca gerada com sucesso!'
  });
});

// ========== License Validation API (consumed by Menuly PDV client) ==========

// GET /api/licenca/validar?chave_parcial=****-ABCD — Client heartbeat
app.get('/api/licenca/validar', (req, res) => {
  const { chave_parcial } = req.query;

  if (!chave_parcial) {
    return res.status(400).json({ error: 'Parametro chave_parcial obrigatorio.' });
  }

  const licenca = db.prepare('SELECT * FROM licencas WHERE chave_parcial = ?').get(chave_parcial.trim());

  if (!licenca) {
    return res.status(404).json({ error: 'Licenca nao encontrada.', status: 'invalida' });
  }

  // Update last checkin
  db.prepare(`
    UPDATE licencas SET ultimo_checkin = datetime('now'), ip_ultimo_checkin = ? WHERE id = ?
  `).run(req.ip, licenca.id);

  res.json({
    status: licenca.status,
    cliente_nome: licenca.cliente_nome,
    ultimo_checkin: new Date().toISOString()
  });
});

// POST /api/admin/suspender/:id — Suspend license
function suspenderHandler(req, res) {
  const result = db.prepare("UPDATE licencas SET status = 'suspensa' WHERE id = ?").run(req.params.id);
  if (result.changes === 0) return res.status(404).json({ error: 'Licenca nao encontrada.' });
  res.json({ success: true, message: 'Licenca suspensa.' });
}
app.post('/api/admin/suspender/:id', adminAuth, suspenderHandler);
app.post('/api/admin/licencas/suspender/:id', adminAuth, suspenderHandler);

// POST /api/admin/reativar/:id — Reactivate license
function reativarHandler(req, res) {
  const result = db.prepare("UPDATE licencas SET status = 'ativa' WHERE id = ?").run(req.params.id);
  if (result.changes === 0) return res.status(404).json({ error: 'Licenca nao encontrada.' });
  res.json({ success: true, message: 'Licenca reativada.' });
}
app.post('/api/admin/reativar/:id', adminAuth, reativarHandler);
app.post('/api/admin/licencas/reativar/:id', adminAuth, reativarHandler);

// GET /api/admin/licencas — List all licenses (admin)
app.get('/api/admin/licencas', adminAuth, (req, res) => {
  const licencas = db.prepare(`
    SELECT l.*, a.buyer_email, a.marketplace, a.activated_at
    FROM licencas l
    LEFT JOIN activations a ON l.activation_id = a.id
    ORDER BY l.criado_em DESC
  `).all();
  res.json(licencas);
});

// ========== Admin Routes ==========

// GET /api/admin/codes — List all access codes
app.get('/api/admin/codes', adminAuth, (req, res) => {
  const codes = db.prepare(`
    SELECT ac.*,
      (SELECT COUNT(*) FROM activations a WHERE a.access_code = ac.code) as activation_count
    FROM access_codes ac
    ORDER BY ac.created_at DESC
  `).all();
  res.json(codes);
});

// POST /api/admin/codes — Create new access code(s)
app.post('/api/admin/codes', adminAuth, (req, res) => {
  const { code, marketplace, max_uses, notes, quantity } = req.body;

  // Batch generation
  if (quantity && quantity > 1) {
    const codes = [];
    const insert = db.prepare('INSERT INTO access_codes (code, marketplace, max_uses, notes) VALUES (?, ?, ?, ?)');

    const transaction = db.transaction(() => {
      for (let i = 0; i < Math.min(quantity, 100); i++) {
        const generated = `MENULY-${new Date().getFullYear()}-${generateShortCode()}`;
        insert.run(generated, marketplace || null, max_uses || 1, notes || null);
        codes.push(generated);
      }
    });

    transaction();
    return res.json({ success: true, codes, count: codes.length });
  }

  // Single code
  const finalCode = code?.trim().toUpperCase() || `MENULY-${new Date().getFullYear()}-${generateShortCode()}`;

  try {
    db.prepare('INSERT INTO access_codes (code, marketplace, max_uses, notes) VALUES (?, ?, ?, ?)')
      .run(finalCode, marketplace || null, max_uses || 1, notes || null);
    res.json({ success: true, code: finalCode });
  } catch (err) {
    if (err.message.includes('UNIQUE')) {
      return res.status(409).json({ error: 'Este codigo ja existe.' });
    }
    throw err;
  }
});

// DELETE /api/admin/codes/:code — Remove access code
app.delete('/api/admin/codes/:code', adminAuth, (req, res) => {
  const result = db.prepare('DELETE FROM access_codes WHERE code = ?').run(req.params.code);
  if (result.changes === 0) return res.status(404).json({ error: 'Codigo nao encontrado.' });
  res.json({ success: true });
});

// GET /api/admin/activations — List all activations
app.get('/api/admin/activations', adminAuth, (req, res) => {
  const activations = db.prepare('SELECT * FROM activations ORDER BY activated_at DESC').all();
  res.json(activations);
});

// POST /api/admin/change-password — Change admin password
app.post('/api/admin/change-password', adminAuth, (req, res) => {
  const { new_password } = req.body;
  if (!new_password || new_password.length < 6) {
    return res.status(400).json({ error: 'Senha deve ter no minimo 6 caracteres.' });
  }
  const hash = crypto.createHash('sha256').update(new_password).digest('hex');
  db.prepare('UPDATE admin_users SET password_hash = ? WHERE username = ?').run(hash, 'admin');
  res.json({ success: true, message: 'Senha alterada.' });
});

// GET /api/admin/stats — Dashboard stats
app.get('/api/admin/stats', adminAuth, (req, res) => {
  const totalCodes = db.prepare('SELECT COUNT(*) as count FROM access_codes').get().count;
  const usedCodes = db.prepare('SELECT COUNT(*) as count FROM access_codes WHERE used_count > 0').get().count;
  const totalActivations = db.prepare('SELECT COUNT(*) as count FROM activations').get().count;
  const todayActivations = db.prepare("SELECT COUNT(*) as count FROM activations WHERE date(activated_at) = date('now')").get().count;

  const totalLicencas = db.prepare('SELECT COUNT(*) as count FROM licencas').get().count;
  const licencasAtivas = db.prepare("SELECT COUNT(*) as count FROM licencas WHERE status = 'ativa'").get().count;
  const licencasSuspensas = db.prepare("SELECT COUNT(*) as count FROM licencas WHERE status = 'suspensa'").get().count;

  res.json({
    totalCodes, usedCodes, availableCodes: totalCodes - usedCodes, totalActivations, todayActivations,
    totalLicencas, licencasAtivas, licencasSuspensas
  });
});

// ========== Helpers ==========
function generateShortCode() {
  const chars = 'ABCDEFGHJKLMNPQRSTUVWXYZ23456789';
  let code = '';
  for (let i = 0; i < 6; i++) {
    const bytes = crypto.randomBytes(4);
    code += chars[bytes.readUInt32BE(0) % chars.length];
  }
  return code;
}

// ========== Start ==========
app.listen(PORT, () => {
  console.log(`\n====================================`);
  console.log(` Menuly PDV - Servidor de Ativacao`);
  console.log(`====================================`);
  console.log(` Rodando em: http://localhost:${PORT}`);
  console.log(` Admin:      http://localhost:${PORT}/admin.html`);
  console.log(`====================================\n`);
});
