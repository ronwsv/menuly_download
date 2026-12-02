const express = require('express');
const { Pool } = require('pg');
const crypto = require('crypto');
const path = require('path');

const app = express();
const PORT = process.env.PORT || 3737;
app.set('trust proxy', true); // atras do proxy da Vercel, req.ip vem do X-Forwarded-For

// ========== Database Setup ==========
// Tabelas: ver schema.sql (rodar uma vez no SQL Editor do Supabase).
if (!process.env.DATABASE_URL) throw new Error('DATABASE_URL nao definida.');
const pool = new Pool({
  connectionString: process.env.DATABASE_URL,
  // shortcut: nao valida a cadeia do certificado (CA propria do Supabase); carregar o CA do painel se precisar de verificacao completa
  ssl: { rejectUnauthorized: false },
  max: 3,
});
const all = async (sql, params) => (await pool.query(sql, params)).rows;
const get = async (sql, params) => (await all(sql, params))[0];
const run = async (sql, params) => (await pool.query(sql, params)).rowCount;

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
async function adminAuth(req, res, next) {
  const authHeader = req.headers.authorization;
  if (!authHeader || !authHeader.startsWith('Basic ')) {
    return res.status(401).json({ error: 'Autenticacao necessaria.' });
  }

  const decoded = Buffer.from(authHeader.split(' ')[1], 'base64').toString();
  const [username, password] = decoded.split(':');
  const passwordHash = crypto.createHash('sha256').update(password || '').digest('hex');

  const user = await get('SELECT id FROM admin_users WHERE username = $1 AND password_hash = $2', [username, passwordHash]);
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
app.post('/api/validate', rateLimit(15 * 60 * 1000, 10), async (req, res) => {
  const { code, marketplace, name, email } = req.body;

  if (!code || !marketplace || !name) {
    return res.status(400).json({ error: 'Preencha todos os campos obrigatorios.' });
  }

  const cleanCode = code.trim().toUpperCase();

  // Check if code exists and has remaining uses
  const accessCode = await get('SELECT * FROM access_codes WHERE code = $1', [cleanCode]);

  if (!accessCode) {
    return res.status(404).json({ error: 'Codigo de acesso invalido.' });
  }

  if (accessCode.used_count >= accessCode.max_uses) {
    return res.status(410).json({ error: 'Este codigo ja foi utilizado o numero maximo de vezes.' });
  }

  // Check if this code was already activated (return existing key)
  const existingActivation = await get('SELECT * FROM activations WHERE access_code = $1', [cleanCode]);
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

  // Save activation, count the use and create the license record — one statement, so it is atomic
  const chavePartial = '****-' + licenseKey.split('-').pop();
  await run(`
    WITH a AS (
      INSERT INTO activations (access_code, license_key, buyer_name, buyer_email, marketplace, ip_address)
      VALUES ($1, $2, $3, $4, $5, $6)
      RETURNING id
    ), u AS (
      UPDATE access_codes SET used_count = used_count + 1 WHERE code = $1
    )
    INSERT INTO licencas (chave_parcial, chave_completa, cliente_nome, status, activation_id)
    SELECT $7, $2, $3, 'ativa', a.id FROM a
  `, [cleanCode, licenseKey, name.trim(), email?.trim() || null, marketplace, req.ip, chavePartial]);

  res.json({
    success: true,
    license_key: licenseKey,
    reused: false,
    message: 'Licenca gerada com sucesso!'
  });
});

// GET /api/health — diagnostico do banco; expoe so o codigo do erro, nunca a mensagem (pode conter host/usuario)
app.get('/api/health', async (req, res) => {
  try {
    await pool.query('SELECT 1 FROM licencas LIMIT 1');
    res.json({ ok: true });
  } catch (err) {
    res.status(500).json({ ok: false, code: err.code || 'unknown' });
  }
});

// ========== License Validation API (consumed by Menuly PDV client) ==========

// GET /api/licenca/validar?chave_parcial=****-ABCD — Client heartbeat
app.get('/api/licenca/validar', async (req, res) => {
  const { chave_parcial } = req.query;

  if (!chave_parcial) {
    return res.status(400).json({ error: 'Parametro chave_parcial obrigatorio.' });
  }

  // Look up and update last checkin in one round-trip
  const licenca = await get(`
    UPDATE licencas SET ultimo_checkin = now(), ip_ultimo_checkin = $1 WHERE chave_parcial = $2
    RETURNING status, cliente_nome
  `, [req.ip, String(chave_parcial).trim()]);

  if (!licenca) {
    return res.status(404).json({ error: 'Licenca nao encontrada.', status: 'invalida' });
  }

  res.json({
    status: licenca.status,
    cliente_nome: licenca.cliente_nome,
    ultimo_checkin: new Date().toISOString()
  });
});

// POST /api/admin/suspender/:id — Suspend license
async function suspenderHandler(req, res) {
  const changes = await run("UPDATE licencas SET status = 'suspensa' WHERE id = $1", [idParam(req)]);
  if (changes === 0) return res.status(404).json({ error: 'Licenca nao encontrada.' });
  res.json({ success: true, message: 'Licenca suspensa.' });
}
app.post('/api/admin/suspender/:id', adminAuth, suspenderHandler);
app.post('/api/admin/licencas/suspender/:id', adminAuth, suspenderHandler);

// POST /api/admin/reativar/:id — Reactivate license
async function reativarHandler(req, res) {
  const changes = await run("UPDATE licencas SET status = 'ativa' WHERE id = $1", [idParam(req)]);
  if (changes === 0) return res.status(404).json({ error: 'Licenca nao encontrada.' });
  res.json({ success: true, message: 'Licenca reativada.' });
}
app.post('/api/admin/reativar/:id', adminAuth, reativarHandler);
app.post('/api/admin/licencas/reativar/:id', adminAuth, reativarHandler);

// GET /api/admin/licencas — List all licenses (admin)
app.get('/api/admin/licencas', adminAuth, async (req, res) => {
  res.json(await all(`
    SELECT l.*, a.buyer_email, a.marketplace, a.activated_at
    FROM licencas l
    LEFT JOIN activations a ON l.activation_id = a.id
    ORDER BY l.criado_em DESC
  `));
});

// ========== Admin Routes ==========

// GET /api/admin/codes — List all access codes
app.get('/api/admin/codes', adminAuth, async (req, res) => {
  res.json(await all(`
    SELECT ac.*,
      (SELECT COUNT(*)::int FROM activations a WHERE a.access_code = ac.code) as activation_count
    FROM access_codes ac
    ORDER BY ac.created_at DESC
  `));
});

// POST /api/admin/codes — Create new access code(s)
app.post('/api/admin/codes', adminAuth, async (req, res) => {
  const { code, marketplace, max_uses, notes, quantity } = req.body;

  // Batch generation
  if (quantity && quantity > 1) {
    const codes = [];
    for (let i = 0; i < Math.min(quantity, 100); i++) {
      codes.push(`MENULY-${new Date().getFullYear()}-${generateShortCode()}`);
    }
    await run(
      'INSERT INTO access_codes (code, marketplace, max_uses, notes) SELECT c, $2, $3, $4 FROM unnest($1::text[]) c',
      [codes, marketplace || null, max_uses || 1, notes || null]
    );
    return res.json({ success: true, codes, count: codes.length });
  }

  // Single code
  const finalCode = code?.trim().toUpperCase() || `MENULY-${new Date().getFullYear()}-${generateShortCode()}`;

  try {
    await run('INSERT INTO access_codes (code, marketplace, max_uses, notes) VALUES ($1, $2, $3, $4)',
      [finalCode, marketplace || null, max_uses || 1, notes || null]);
    res.json({ success: true, code: finalCode });
  } catch (err) {
    if (err.code === '23505') { // unique_violation
      return res.status(409).json({ error: 'Este codigo ja existe.' });
    }
    throw err;
  }
});

// DELETE /api/admin/codes/:code — Remove access code
app.delete('/api/admin/codes/:code', adminAuth, async (req, res) => {
  const changes = await run('DELETE FROM access_codes WHERE code = $1', [req.params.code]);
  if (changes === 0) return res.status(404).json({ error: 'Codigo nao encontrado.' });
  res.json({ success: true });
});

// GET /api/admin/activations — List all activations
app.get('/api/admin/activations', adminAuth, async (req, res) => {
  res.json(await all('SELECT * FROM activations ORDER BY activated_at DESC'));
});

// POST /api/admin/change-password — Change admin password
app.post('/api/admin/change-password', adminAuth, async (req, res) => {
  const { new_password } = req.body;
  if (!new_password || new_password.length < 6) {
    return res.status(400).json({ error: 'Senha deve ter no minimo 6 caracteres.' });
  }
  const hash = crypto.createHash('sha256').update(new_password).digest('hex');
  await run('UPDATE admin_users SET password_hash = $1 WHERE username = $2', [hash, 'admin']);
  res.json({ success: true, message: 'Senha alterada.' });
});

// GET /api/admin/stats — Dashboard stats
app.get('/api/admin/stats', adminAuth, async (req, res) => {
  // "Hoje" segue o fuso do banco (UTC), como antes no SQLite
  const s = await get(`
    SELECT
      (SELECT COUNT(*)::int FROM access_codes) AS "totalCodes",
      (SELECT COUNT(*)::int FROM access_codes WHERE used_count > 0) AS "usedCodes",
      (SELECT COUNT(*)::int FROM activations) AS "totalActivations",
      (SELECT COUNT(*)::int FROM activations WHERE activated_at::date = current_date) AS "todayActivations",
      (SELECT COUNT(*)::int FROM licencas) AS "totalLicencas",
      (SELECT COUNT(*)::int FROM licencas WHERE status = 'ativa') AS "licencasAtivas",
      (SELECT COUNT(*)::int FROM licencas WHERE status = 'suspensa') AS "licencasSuspensas"
  `);
  res.json({ ...s, availableCodes: s.totalCodes - s.usedCodes });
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

// Postgres rejeita id nao numerico com erro (o SQLite so nao achava); NaN vira null -> 404
function idParam(req) {
  return Number.parseInt(req.params.id, 10) || null;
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
