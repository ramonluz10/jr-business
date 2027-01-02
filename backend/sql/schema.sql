CREATE EXTENSION IF NOT EXISTS pgcrypto;

CREATE TABLE IF NOT EXISTS companies (
  id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
  name VARCHAR(160) NOT NULL,
  trading_name VARCHAR(160),
  legal_name VARCHAR(160),
  tax_id VARCHAR(32),
  state_registration VARCHAR(32),
  address TEXT,
  phone VARCHAR(40),
  email VARCHAR(180),
  logo_url TEXT,
  responsible_name VARCHAR(120),
  additional_info TEXT,
  status VARCHAR(20) NOT NULL DEFAULT 'active',
  created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE TABLE IF NOT EXISTS users (
  id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
  company_id UUID NOT NULL REFERENCES companies(id),
  name VARCHAR(120) NOT NULL,
  email VARCHAR(180) NOT NULL UNIQUE,
  password_hash TEXT NOT NULL,
  role VARCHAR(30) NOT NULL DEFAULT 'owner',
  created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);
CREATE INDEX IF NOT EXISTS users_company_idx ON users(company_id);

CREATE TABLE IF NOT EXISTS products (
  id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
  company_id UUID NOT NULL REFERENCES companies(id),
  name VARCHAR(180) NOT NULL,
  sku VARCHAR(80),
  price NUMERIC(12,2) NOT NULL CHECK (price >= 0),
  cost NUMERIC(12,2) NOT NULL DEFAULT 0 CHECK (cost >= 0),
  stock INTEGER NOT NULL DEFAULT 0 CHECK (stock >= 0),
  min_stock INTEGER NOT NULL DEFAULT 0 CHECK (min_stock >= 0),
  active BOOLEAN NOT NULL DEFAULT TRUE,
  created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
  UNIQUE(company_id, sku)
);
CREATE INDEX IF NOT EXISTS products_company_idx ON products(company_id);

CREATE TABLE IF NOT EXISTS customers (
  id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
  company_id UUID NOT NULL REFERENCES companies(id),
  name VARCHAR(180) NOT NULL,
  email VARCHAR(180),
  phone VARCHAR(40),
  active BOOLEAN NOT NULL DEFAULT TRUE,
  created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
  UNIQUE (id, company_id)
);
CREATE INDEX IF NOT EXISTS customers_company_idx ON customers(company_id);

CREATE TABLE IF NOT EXISTS sales (
  id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
  company_id UUID NOT NULL REFERENCES companies(id),
  customer_id UUID,
  user_id UUID NOT NULL REFERENCES users(id),
  total NUMERIC(12,2) NOT NULL CHECK (total >= 0),
  status VARCHAR(20) NOT NULL DEFAULT 'completed',
  created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
  FOREIGN KEY (customer_id, company_id) REFERENCES customers(id, company_id)
);
CREATE TABLE IF NOT EXISTS sale_items (
  id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
  sale_id UUID NOT NULL REFERENCES sales(id),
  product_id UUID NOT NULL REFERENCES products(id),
  product_name VARCHAR(180) NOT NULL,
  quantity INTEGER NOT NULL CHECK (quantity > 0),
  unit_price NUMERIC(12,2) NOT NULL CHECK (unit_price >= 0),
  subtotal NUMERIC(12,2) NOT NULL CHECK (subtotal >= 0)
);
CREATE INDEX IF NOT EXISTS sales_company_date_idx ON sales(company_id, created_at DESC);

ALTER TABLE companies ADD COLUMN IF NOT EXISTS trading_name VARCHAR(160);
ALTER TABLE companies ADD COLUMN IF NOT EXISTS legal_name VARCHAR(160);
ALTER TABLE companies ADD COLUMN IF NOT EXISTS tax_id VARCHAR(32);
ALTER TABLE companies ADD COLUMN IF NOT EXISTS state_registration VARCHAR(32);
ALTER TABLE companies ADD COLUMN IF NOT EXISTS address TEXT;
ALTER TABLE companies ADD COLUMN IF NOT EXISTS phone VARCHAR(40);
ALTER TABLE companies ADD COLUMN IF NOT EXISTS email VARCHAR(180);
ALTER TABLE companies ADD COLUMN IF NOT EXISTS logo_url TEXT;
ALTER TABLE companies ADD COLUMN IF NOT EXISTS responsible_name VARCHAR(120);
ALTER TABLE companies ADD COLUMN IF NOT EXISTS additional_info TEXT;
ALTER TABLE companies ADD COLUMN IF NOT EXISTS status VARCHAR(20) NOT NULL DEFAULT 'active';

ALTER TABLE users ADD COLUMN IF NOT EXISTS active BOOLEAN NOT NULL DEFAULT TRUE;
ALTER TABLE users ADD COLUMN IF NOT EXISTS blocked BOOLEAN NOT NULL DEFAULT FALSE;
ALTER TABLE users ADD COLUMN IF NOT EXISTS department VARCHAR(120);
ALTER TABLE users ADD COLUMN IF NOT EXISTS branch_id UUID;
ALTER TABLE users ADD COLUMN IF NOT EXISTS failed_login_attempts INTEGER NOT NULL DEFAULT 0;
ALTER TABLE users ADD COLUMN IF NOT EXISTS locked_until TIMESTAMPTZ;
ALTER TABLE users ADD COLUMN IF NOT EXISTS last_login_at TIMESTAMPTZ;
ALTER TABLE users ADD COLUMN IF NOT EXISTS updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW();
ALTER TABLE users ADD COLUMN IF NOT EXISTS mfa_secret_encrypted TEXT;
ALTER TABLE users ADD COLUMN IF NOT EXISTS mfa_enabled BOOLEAN NOT NULL DEFAULT FALSE;
ALTER TABLE products ADD COLUMN IF NOT EXISTS branch_id UUID;
ALTER TABLE customers ADD COLUMN IF NOT EXISTS branch_id UUID;
ALTER TABLE sales ADD COLUMN IF NOT EXISTS branch_id UUID;
ALTER TABLE customers ADD COLUMN IF NOT EXISTS active BOOLEAN NOT NULL DEFAULT TRUE;

CREATE TABLE IF NOT EXISTS branches (
  id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
  company_id UUID NOT NULL REFERENCES companies(id) ON DELETE CASCADE,
  name VARCHAR(160) NOT NULL,
  code VARCHAR(40),
  address TEXT,
  phone VARCHAR(40),
  email VARCHAR(180),
  active BOOLEAN NOT NULL DEFAULT TRUE,
  created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
  updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
  UNIQUE(company_id, code)
);
CREATE INDEX IF NOT EXISTS branches_company_idx ON branches(company_id);
DO $$ BEGIN
  IF NOT EXISTS (
    SELECT 1 FROM pg_constraint
    WHERE conname='branches_id_company_unique'
      AND conrelid='branches'::regclass
  ) THEN
    ALTER TABLE branches ADD CONSTRAINT branches_id_company_unique UNIQUE(id, company_id);
  END IF;
END $$;

DO $$ BEGIN
  ALTER TABLE users ADD CONSTRAINT users_branch_company_fk
    FOREIGN KEY (branch_id, company_id) REFERENCES branches(id, company_id);
EXCEPTION WHEN duplicate_object THEN NULL;
END $$;

DO $$ BEGIN
  ALTER TABLE products ADD CONSTRAINT products_branch_company_fk
    FOREIGN KEY (branch_id, company_id) REFERENCES branches(id, company_id);
EXCEPTION WHEN duplicate_object THEN NULL;
END $$;
DO $$ BEGIN
  ALTER TABLE customers ADD CONSTRAINT customers_branch_company_fk
    FOREIGN KEY (branch_id, company_id) REFERENCES branches(id, company_id);
EXCEPTION WHEN duplicate_object THEN NULL;
END $$;
DO $$ BEGIN
  ALTER TABLE sales ADD CONSTRAINT sales_branch_company_fk
    FOREIGN KEY (branch_id, company_id) REFERENCES branches(id, company_id);
EXCEPTION WHEN duplicate_object THEN NULL;
END $$;

CREATE TABLE IF NOT EXISTS role_permissions (
  company_id UUID NOT NULL REFERENCES companies(id) ON DELETE CASCADE,
  role VARCHAR(30) NOT NULL,
  module VARCHAR(60) NOT NULL,
  permissions JSONB NOT NULL DEFAULT '{}'::jsonb,
  updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
  PRIMARY KEY(company_id, role, module)
);

CREATE TABLE IF NOT EXISTS user_permissions (
  user_id UUID NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  company_id UUID NOT NULL REFERENCES companies(id) ON DELETE CASCADE,
  module VARCHAR(60) NOT NULL,
  permissions JSONB NOT NULL DEFAULT '{}'::jsonb,
  updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
  PRIMARY KEY(user_id, company_id, module)
);

INSERT INTO role_permissions(company_id, role, module, permissions)
SELECT c.id, defaults.role, defaults.module, defaults.permissions
FROM companies c
CROSS JOIN (
  VALUES
    ('owner','*','{"view":true,"create":true,"edit":true,"delete":true,"approve":true,"export":true}'::jsonb),
    ('administrator','*','{"view":true,"create":true,"edit":true,"delete":true,"approve":true,"export":true}'::jsonb),
    ('admin','*','{"view":true,"create":true,"edit":true,"delete":true,"approve":true,"export":true}'::jsonb),
    ('manager','products','{"view":true,"create":true,"edit":true,"delete":false,"approve":true,"export":true}'::jsonb),
    ('manager','customers','{"view":true,"create":true,"edit":true,"delete":false,"approve":true,"export":true}'::jsonb),
    ('manager','sales','{"view":true,"create":true,"edit":true,"delete":false,"approve":true,"export":true}'::jsonb),
    ('seller','products','{"view":true,"create":false,"edit":false,"delete":false,"approve":false,"export":false}'::jsonb),
    ('seller','customers','{"view":true,"create":true,"edit":true,"delete":false,"approve":false,"export":false}'::jsonb),
    ('seller','sales','{"view":true,"create":true,"edit":false,"delete":false,"approve":false,"export":false}'::jsonb),
    ('stock','products','{"view":true,"create":true,"edit":true,"delete":false,"approve":false,"export":true}'::jsonb),
    ('stock','customers','{"view":true,"create":false,"edit":false,"delete":false,"approve":false,"export":false}'::jsonb),
    ('stock','sales','{"view":true,"create":false,"edit":false,"delete":false,"approve":false,"export":false}'::jsonb),
    ('finance','products','{"view":true,"create":false,"edit":false,"delete":false,"approve":false,"export":true}'::jsonb),
    ('finance','customers','{"view":true,"create":false,"edit":false,"delete":false,"approve":false,"export":true}'::jsonb),
    ('finance','sales','{"view":true,"create":false,"edit":true,"delete":false,"approve":true,"export":true}'::jsonb),
    ('employee','products','{"view":true,"create":false,"edit":false,"delete":false,"approve":false,"export":false}'::jsonb),
    ('employee','customers','{"view":true,"create":false,"edit":false,"delete":false,"approve":false,"export":false}'::jsonb),
    ('employee','sales','{"view":true,"create":false,"edit":false,"delete":false,"approve":false,"export":false}'::jsonb)
) AS defaults(role,module,permissions)
ON CONFLICT(company_id,role,module) DO NOTHING;

CREATE TABLE IF NOT EXISTS company_preferences (
  company_id UUID PRIMARY KEY REFERENCES companies(id) ON DELETE CASCADE,
  theme VARCHAR(10) NOT NULL DEFAULT 'dark',
  primary_color VARCHAR(20) NOT NULL DEFAULT '#168bd8',
  accent_color VARCHAR(20) NOT NULL DEFAULT '#29a8ff',
  display_name VARCHAR(160),
  density VARCHAR(20) NOT NULL DEFAULT 'comfortable',
  menu_preference VARCHAR(20) NOT NULL DEFAULT 'expanded',
  logo_url TEXT,
  updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE TABLE IF NOT EXISTS audit_logs (
  id BIGSERIAL PRIMARY KEY,
  company_id UUID NOT NULL REFERENCES companies(id) ON DELETE CASCADE,
  branch_id UUID,
  user_id UUID,
  operation_type VARCHAR(80) NOT NULL,
  description TEXT NOT NULL,
  affected_table VARCHAR(80),
  affected_id VARCHAR(160),
  result VARCHAR(20) NOT NULL,
  metadata JSONB NOT NULL DEFAULT '{}'::jsonb,
  ip_address VARCHAR(80),
  created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);
CREATE INDEX IF NOT EXISTS audit_company_date_idx ON audit_logs(company_id, created_at DESC);
CREATE INDEX IF NOT EXISTS audit_operation_idx ON audit_logs(operation_type);

CREATE TABLE IF NOT EXISTS user_sessions (
  id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
  company_id UUID NOT NULL REFERENCES companies(id) ON DELETE CASCADE,
  user_id UUID NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  token_hash VARCHAR(64) NOT NULL,
  ip_address VARCHAR(80),
  user_agent TEXT,
  active BOOLEAN NOT NULL DEFAULT TRUE,
  created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
  expires_at TIMESTAMPTZ NOT NULL,
  ended_at TIMESTAMPTZ
);
CREATE INDEX IF NOT EXISTS sessions_user_idx ON user_sessions(user_id, active);

CREATE TABLE IF NOT EXISTS login_attempts (
  id BIGSERIAL PRIMARY KEY,
  company_id UUID,
  email VARCHAR(180) NOT NULL,
  success BOOLEAN NOT NULL,
  ip_address VARCHAR(80),
  created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);
CREATE INDEX IF NOT EXISTS login_attempt_email_idx ON login_attempts(email, created_at DESC);

CREATE TABLE IF NOT EXISTS password_reset_tokens (
  id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
  company_id UUID NOT NULL REFERENCES companies(id) ON DELETE CASCADE,
  user_id UUID NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  token_hash VARCHAR(64) NOT NULL UNIQUE,
  expires_at TIMESTAMPTZ NOT NULL,
  used_at TIMESTAMPTZ,
  created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE TABLE IF NOT EXISTS backups (
  id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
  company_id UUID NOT NULL REFERENCES companies(id) ON DELETE CASCADE,
  requested_by UUID,
  status VARCHAR(20) NOT NULL DEFAULT 'pending',
  file_name VARCHAR(255),
  file_path TEXT,
  file_content BYTEA,
  file_size BIGINT,
  sha256 VARCHAR(64),
  created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
  completed_at TIMESTAMPTZ
);
CREATE INDEX IF NOT EXISTS backups_company_idx ON backups(company_id, created_at DESC);
ALTER TABLE backups ADD COLUMN IF NOT EXISTS file_content BYTEA;

CREATE TABLE IF NOT EXISTS integrations (
  id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
  company_id UUID NOT NULL REFERENCES companies(id) ON DELETE CASCADE,
  provider VARCHAR(60) NOT NULL,
  name VARCHAR(160) NOT NULL,
  status VARCHAR(20) NOT NULL DEFAULT 'not_configured',
  config JSONB NOT NULL DEFAULT '{}'::jsonb,
  credentials_encrypted TEXT,
  active BOOLEAN NOT NULL DEFAULT FALSE,
  created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
  updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
  UNIQUE(company_id, provider)
);

CREATE TABLE IF NOT EXISTS platform_plans (
  id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
  name VARCHAR(80) NOT NULL UNIQUE,
  modules JSONB NOT NULL DEFAULT '[]'::jsonb,
  max_users INTEGER,
  max_branches INTEGER,
  active BOOLEAN NOT NULL DEFAULT TRUE,
  created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

ALTER TABLE companies ADD COLUMN IF NOT EXISTS plan_id UUID REFERENCES platform_plans(id);

CREATE TABLE IF NOT EXISTS platform_admins (
  user_id UUID PRIMARY KEY REFERENCES users(id) ON DELETE CASCADE,
  created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE TABLE IF NOT EXISTS platform_audit_logs (
  id BIGSERIAL PRIMARY KEY,
  actor_user_id UUID NOT NULL REFERENCES platform_admins(user_id),
  operation_type VARCHAR(80) NOT NULL,
  description TEXT NOT NULL,
  affected_type VARCHAR(80),
  affected_id VARCHAR(160),
  metadata JSONB NOT NULL DEFAULT '{}'::jsonb,
  created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);
CREATE INDEX IF NOT EXISTS platform_audit_date_idx ON platform_audit_logs(created_at DESC);
