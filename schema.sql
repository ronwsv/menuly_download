-- Rodar uma vez no SQL Editor do Supabase.

CREATE TABLE IF NOT EXISTS access_codes (
  id INTEGER GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
  code TEXT UNIQUE NOT NULL,
  marketplace TEXT,
  max_uses INTEGER DEFAULT 1,
  used_count INTEGER DEFAULT 0,
  created_at TIMESTAMPTZ DEFAULT now(),
  notes TEXT
);

CREATE TABLE IF NOT EXISTS activations (
  id INTEGER GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
  access_code TEXT NOT NULL REFERENCES access_codes(code),
  license_key TEXT NOT NULL,
  buyer_name TEXT,
  buyer_email TEXT,
  marketplace TEXT,
  ip_address TEXT,
  activated_at TIMESTAMPTZ DEFAULT now()
);

CREATE TABLE IF NOT EXISTS admin_users (
  id INTEGER GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
  username TEXT UNIQUE NOT NULL,
  password_hash TEXT NOT NULL,
  created_at TIMESTAMPTZ DEFAULT now()
);

CREATE TABLE IF NOT EXISTS licencas (
  id INTEGER GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
  chave_parcial TEXT NOT NULL UNIQUE,
  chave_completa TEXT,
  cliente_nome TEXT,
  status TEXT DEFAULT 'ativa' CHECK (status IN ('ativa', 'suspensa')),
  ultimo_checkin TIMESTAMPTZ,
  ip_ultimo_checkin TEXT,
  criado_em TIMESTAMPTZ DEFAULT now(),
  activation_id INTEGER REFERENCES activations(id)
);

-- Sem isto, a API publica do Supabase (chave anon) expoe as tabelas.
-- O servidor conecta como dono das tabelas e nao e afetado.
ALTER TABLE access_codes ENABLE ROW LEVEL SECURITY;
ALTER TABLE activations ENABLE ROW LEVEL SECURITY;
ALTER TABLE admin_users ENABLE ROW LEVEL SECURITY;
ALTER TABLE licencas ENABLE ROW LEVEL SECURITY;

-- Admin padrao: admin / menuly2024 — trocar a senha no painel apos o primeiro login.
INSERT INTO admin_users (username, password_hash)
VALUES ('admin', encode(sha256('menuly2024'::bytea), 'hex'))
ON CONFLICT (username) DO NOTHING;
