import express from 'express';
import cors from 'cors';
import helmet from 'helmet';
import rateLimit from 'express-rate-limit';
import jwt from 'jsonwebtoken';
import { z } from 'zod';
import dotenv from 'dotenv';
import crypto from 'node:crypto';
import cookieParser from 'cookie-parser';
import { TOTP } from 'otpauth';
import { pathToFileURL } from 'node:url';
import { pool } from './db.js';
import { authenticate } from './middleware.js';
import { requirePermission,requirePlanModule } from './middleware.js';
import { settingsRouter } from './settings.js';
import { hashPassword, verifyPassword, passwordValid, encryptSensitive, decryptSensitive, setSessionCookies, clearSessionCookies, requireCsrf, SESSION_TTL_SECONDS } from './security.js';

dotenv.config();
if (!process.env.JWT_SECRET || process.env.JWT_SECRET.length < 32) {
  throw new Error('Configure JWT_SECRET com pelo menos 32 caracteres no .env');
}
const app = express();
app.set('trust proxy',1);
app.disable('x-powered-by');
app.use(helmet({
  contentSecurityPolicy: {
    directives: {
      defaultSrc: ["'self'"],
      scriptSrc: ["'self'"],
      styleSrc: ["'self'", "'unsafe-inline'"],
      imgSrc: ["'self'", 'data:', 'https:'],
      connectSrc: ["'self'", process.env.CLIENT_ORIGIN || 'http://localhost:5173']
    }
  }
}));
const allowedOrigins = (process.env.CLIENT_ORIGIN || 'http://localhost:5173')
  .split(',')
  .map(origin => origin.trim())
  .filter(Boolean);
app.use(cors({ origin(origin, callback) {
  if (!origin || allowedOrigins.includes(origin)) return callback(null, true);
  return callback(new Error('Origem CORS não autorizada.'));
}, credentials: true, methods: ['GET','POST','PUT','PATCH','DELETE','OPTIONS'] }));
app.use(cookieParser());
app.use(express.json({ limit: '1mb' }));
app.use(requireCsrf);
app.use('/api', rateLimit({ windowMs: 15 * 60 * 1000, limit: 300 }));
app.use('/api/auth/login',rateLimit({windowMs:15*60*1000,limit:10,standardHeaders:true,legacyHeaders:false}));
app.use('/api/auth/register',rateLimit({windowMs:60*60*1000,limit:5,standardHeaders:true,legacyHeaders:false}));
const asyncRoute = fn => (req,res,next) => Promise.resolve(fn(req,res,next)).catch(next);
async function audit(req,type,description,options={}) {
  await pool.query(
    `INSERT INTO audit_logs(company_id,branch_id,user_id,operation_type,description,affected_table,affected_id,result,metadata,ip_address)
     VALUES($1,$2,$3,$4,$5,$6,$7,$8,$9,$10)`,
    [req.user.companyId,options.branchId||null,req.user.id,type,description,options.table||null,
     options.id||null,options.result||'success',options.metadata||{},req.ip||req.socket.remoteAddress||null]
  );
}

const registerSchema = z.object({
  companyName: z.string().trim().min(2).max(160),
  name: z.string().trim().min(2).max(120),
  email: z.string().trim().email().max(180).transform(v => v.toLowerCase()),
  password: z.string().min(10).max(100).refine(
    value=>/[A-Z]/.test(value)&&/[a-z]/.test(value)&&/\d/.test(value)&&/[^A-Za-z0-9]/.test(value),
    'A senha precisa conter maiúscula, minúscula, número e símbolo.'
  )
});
const loginSchema = z.object({
  email: z.string().trim().email().transform(v => v.toLowerCase()),
  password: z.string().min(1).max(100),
  mfaCode: z.string().trim().regex(/^\d{6}$/).optional()
});
const productSchema = z.object({
  name: z.string().trim().min(2).max(180),
  sku: z.string().trim().max(80).optional().nullable(),
  price: z.coerce.number().min(0),
  cost: z.coerce.number().min(0).default(0),
  stock: z.coerce.number().int().min(0).default(0),
  minStock: z.coerce.number().int().min(0).default(0),
  branchId: z.string().uuid().nullable().optional()
});
const customerSchema = z.object({
  name: z.string().trim().min(2).max(180),
  email: z.string().trim().email().optional().or(z.literal('')),
  phone: z.string().trim().max(40).optional(),
  branchId: z.string().uuid().nullable().optional()
});

function issueToken(user) {
  return jwt.sign(
    { companyId: user.company_id, role: user.role, name: user.name },
    process.env.JWT_SECRET,
    { subject: user.id, expiresIn: SESSION_TTL_SECONDS, issuer: 'sem-nome', audience: 'sem-nome-web', algorithm: 'HS256' }
  );
}

app.get('/api/health', (req,res) => res.json({ status: 'ok', app: 'SEM NOME API' }));

app.use('/api/settings', settingsRouter);

app.post('/api/auth/register', asyncRoute(async (req,res) => {
  const parsed = registerSchema.safeParse(req.body);
  if (!parsed.success) return res.status(400).json({ error: parsed.error.issues[0].message });
  const { companyName, name, email, password } = parsed.data;
  const client = await pool.connect();
  try {
    await client.query('BEGIN');
    const existing = await client.query('SELECT id FROM users WHERE email=$1', [email]);
    if (existing.rowCount) {
      await client.query('ROLLBACK');
      return res.status(409).json({ error: 'Este e-mail já está cadastrado.' });
    }
    const company = await client.query('INSERT INTO companies(name) VALUES($1) RETURNING id,name', [companyName]);
    const hash = await hashPassword(password);
    const result = await client.query(
      `INSERT INTO users(company_id,name,email,password_hash,role)
       VALUES($1,$2,$3,$4,'owner') RETURNING id,company_id,name,email,role`,
      [company.rows[0].id, name, email, hash]
    );
    await client.query('INSERT INTO company_preferences(company_id) VALUES($1) ON CONFLICT(company_id) DO NOTHING',[company.rows[0].id]);
    await client.query(
      `INSERT INTO role_permissions(company_id,role,module,permissions)
       SELECT $1,role,module,permissions FROM (VALUES
         ('owner','*','{"view":true,"create":true,"edit":true,"delete":true,"approve":true,"export":true}'::jsonb),
         ('administrator','*','{"view":true,"create":true,"edit":true,"delete":true,"approve":true,"export":true}'::jsonb),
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
       ON CONFLICT(company_id,role,module) DO NOTHING`,
      [company.rows[0].id]
    );
    await client.query(
      `INSERT INTO audit_logs(company_id,user_id,operation_type,description,result)
       VALUES($1,$2,'company.create','Empresa cadastrada','success')`,
      [company.rows[0].id,result.rows[0].id]
    );
    const user = result.rows[0];
    const token=issueToken(user);
    const csrf=setSessionCookies(res,token);
    await client.query(
      `INSERT INTO user_sessions(company_id,user_id,token_hash,ip_address,user_agent,expires_at)
       VALUES($1,$2,$3,$4,$5,NOW()+($6 * INTERVAL '1 second'))`,
      [user.company_id,user.id,crypto.createHash('sha256').update(token).digest('hex'),req.ip||req.socket.remoteAddress||null,req.headers['user-agent']||null,SESSION_TTL_SECONDS]
    );
    await client.query('COMMIT');
    res.status(201).json({ token, csrfToken:csrf, user: { id:user.id,name:user.name,email:user.email,role:user.role }, company: company.rows[0] });
  } catch (e) {
    await client.query('ROLLBACK'); throw e;
  } finally { client.release(); }
}));

app.post('/api/auth/login', asyncRoute(async (req,res) => {
  const parsed = loginSchema.safeParse(req.body);
  if (!parsed.success) return res.status(400).json({ error: 'Informe e-mail e senha válidos.' });
  const { email,password,mfaCode } = parsed.data;
  const ip=req.ip||req.socket.remoteAddress||null;
  const originAttempts=await pool.query(
    `SELECT COUNT(*)::int AS count FROM login_attempts
     WHERE ip_address=$1 AND success=false AND created_at>NOW()-INTERVAL '15 minutes'`,
    [ip]
  );
  if (originAttempts.rows[0].count >= 20) {
    return res.status(429).json({error:'Muitas tentativas originadas deste dispositivo. Tente novamente mais tarde.'});
  }
  const result = await pool.query(
    `SELECT u.id,u.company_id,u.name,u.email,u.role,u.password_hash,u.active,u.blocked,u.locked_until,u.mfa_enabled,u.mfa_secret_encrypted,c.name AS company_name,c.status AS company_status
     FROM users u JOIN companies c ON c.id=u.company_id WHERE u.email=$1`,
    [email]
  );
  const user = result.rows[0];
  if (!user) {
    await pool.query('INSERT INTO login_attempts(email,success,ip_address) VALUES($1,false,$2)',[email,req.ip||req.socket.remoteAddress||null]);
    return res.status(401).json({ error: 'E-mail ou senha incorretos.' });
  }
  if (user.company_status==='suspended') {
    await pool.query('INSERT INTO login_attempts(company_id,email,success,ip_address) VALUES($1,$2,false,$3)',[user.company_id,email,req.ip||req.socket.remoteAddress||null]);
    return res.status(423).json({error:'A conta da empresa está suspensa.'});
  }
  if (user.active===false || user.blocked===true || (user.locked_until && new Date(user.locked_until)>new Date())) {
    await pool.query('INSERT INTO login_attempts(company_id,email,success,ip_address) VALUES($1,$2,false,$3)',[user.company_id,email,req.ip||req.socket.remoteAddress||null]);
    return res.status(423).json({error:'Conta bloqueada ou temporariamente inativa.'});
  }
  if (!(await verifyPassword(password,user.password_hash))) {
    const attempts=await pool.query(
      `UPDATE users SET failed_login_attempts=failed_login_attempts+1,
       locked_until=CASE WHEN failed_login_attempts+1>=5 THEN NOW()+INTERVAL '15 minutes' ELSE locked_until END
       WHERE id=$1 RETURNING failed_login_attempts,locked_until`,
      [user.id]
    );
    await pool.query('INSERT INTO login_attempts(company_id,email,success,ip_address) VALUES($1,$2,false,$3)',[user.company_id,email,req.ip||req.socket.remoteAddress||null]);
    const locked=attempts.rows[0].locked_until && new Date(attempts.rows[0].locked_until)>new Date();
    if (attempts.rows[0].failed_login_attempts >= 3) {
      await new Promise(resolve => setTimeout(resolve, Math.min(2000, attempts.rows[0].failed_login_attempts * 250)));
    }
    return res.status(locked?423:401).json({ error: locked?'Conta bloqueada por 15 minutos após tentativas excessivas.':'E-mail ou senha incorretos.' });
  }
  if (user.mfa_enabled) {
    if (!mfaCode) return res.status(401).json({ error:'Informe o código MFA.' });
    try {
      const secret=decryptSensitive(user.mfa_secret_encrypted);
      const valid=TOTP.validate({ secret, token:mfaCode, window:1 }) !== null;
      if (!valid) return res.status(401).json({error:'Código MFA inválido.'});
    } catch {
      return res.status(503).json({error:'MFA indisponível. Configure a chave de criptografia.'});
    }
  }
  await pool.query('UPDATE users SET failed_login_attempts=0,locked_until=NULL,last_login_at=NOW() WHERE id=$1',[user.id]);
  await pool.query('INSERT INTO login_attempts(company_id,email,success,ip_address) VALUES($1,$2,true,$3)',[user.company_id,email,req.ip||req.socket.remoteAddress||null]);
  const token=issueToken(user);
  const csrf=setSessionCookies(res,token);
  await pool.query(
    `INSERT INTO user_sessions(company_id,user_id,token_hash,ip_address,user_agent,expires_at)
     VALUES($1,$2,$3,$4,$5,NOW()+($6 * INTERVAL '1 second'))`,
    [user.company_id,user.id,crypto.createHash('sha256').update(token).digest('hex'),req.ip||req.socket.remoteAddress||null,req.headers['user-agent']||null,SESSION_TTL_SECONDS]
  );
  await pool.query(
    `INSERT INTO audit_logs(company_id,user_id,operation_type,description,result,ip_address)
     VALUES($1,$2,'auth.login','Login realizado','success',$3)`,
    [user.company_id,user.id,req.ip||req.socket.remoteAddress||null]
  );
  res.json({ token, csrfToken:csrf, user: { id:user.id,name:user.name,email:user.email,role:user.role }, company: { id:user.company_id,name:user.company_name } });
}));

app.post('/api/auth/forgot-password', asyncRoute(async (req,res) => {
  const parsed=z.object({email:z.string().trim().email().max(180).transform(v=>v.toLowerCase())}).safeParse(req.body);
  if (parsed.success) {
    const found=await pool.query('SELECT id,company_id FROM users WHERE email=$1 AND active=true',[parsed.data.email]);
    if (found.rowCount) {
      const token=crypto.randomBytes(32).toString('base64url');
      const tokenHash=crypto.createHash('sha256').update(token).digest('hex');
      await pool.query(
        `INSERT INTO password_reset_tokens(company_id,user_id,token_hash,expires_at)
         VALUES($1,$2,$3,NOW()+INTERVAL '30 minutes')`,
        [found.rows[0].company_id,found.rows[0].id,tokenHash]
      );
      if (process.env.NODE_ENV !== 'test') console.log(`Password reset token generated for ${parsed.data.email}`);
    }
  }
  res.json({message:'Se o e-mail estiver cadastrado, enviaremos instruções de recuperação.'});
}));

app.post('/api/auth/reset-password', asyncRoute(async (req,res) => {
  const parsed=z.object({
    token:z.string().min(32).max(128),
    password:z.string().min(10).max(100)
  }).safeParse(req.body);
  if (!parsed.success) return res.status(400).json({error:'Dados de recuperação inválidos.'});
  if (!passwordValid(parsed.data.password)) return res.status(400).json({error:'A senha deve ter 10 caracteres e incluir maiúscula, minúscula, número e símbolo.'});
  const tokenHash=crypto.createHash('sha256').update(parsed.data.token).digest('hex');
  const reset=await pool.query(
    `SELECT id,company_id,user_id FROM password_reset_tokens
     WHERE token_hash=$1 AND used_at IS NULL AND expires_at>NOW()
     LIMIT 1`,
    [tokenHash]
  );
  if (!reset.rowCount) return res.status(400).json({error:'Token inválido ou expirado.'});
  const hash=await hashPassword(parsed.data.password);
  await pool.query('UPDATE users SET password_hash=$1,failed_login_attempts=0,locked_until=NULL,updated_at=NOW() WHERE id=$2 AND company_id=$3',[hash,reset.rows[0].user_id,reset.rows[0].company_id]);
  await pool.query('UPDATE password_reset_tokens SET used_at=NOW() WHERE id=$1',[reset.rows[0].id]);
  await pool.query('UPDATE user_sessions SET active=false,ended_at=NOW() WHERE user_id=$1 AND company_id=$2',[reset.rows[0].user_id,reset.rows[0].company_id]);
  res.json({message:'Senha redefinida. Faça login novamente.'});
}));

app.get('/api/me', authenticate, asyncRoute(async (req,res) => {
  const r = await pool.query(
    'SELECT u.id,u.name,u.email,u.role,c.name AS company_name FROM users u JOIN companies c ON c.id=u.company_id WHERE u.id=$1 AND u.company_id=$2',
    [req.user.id,req.user.companyId]
  );
  if (!r.rowCount) return res.status(404).json({ error: 'Usuário não encontrado.' });
  res.json(r.rows[0]);
}));

app.get('/api/dashboard', authenticate, requirePlanModule('dashboard'), asyncRoute(async (req,res) => {
  const companyId = req.user.companyId;
  const [products,customers,sales,low,latest] = await Promise.all([
    pool.query('SELECT COUNT(*)::int AS total FROM products WHERE company_id=$1 AND active=true',[companyId]),
    pool.query('SELECT COUNT(*)::int AS total FROM customers WHERE company_id=$1',[companyId]),
    pool.query(`SELECT COUNT(*)::int AS count, COALESCE(SUM(total),0)::numeric(12,2) AS revenue
                FROM sales WHERE company_id=$1 AND status='completed' AND created_at >= date_trunc('month',NOW())`,[companyId]),
    pool.query('SELECT COUNT(*)::int AS total FROM products WHERE company_id=$1 AND active=true AND stock <= min_stock',[companyId]),
    pool.query('SELECT id,total,created_at FROM sales WHERE company_id=$1 ORDER BY created_at DESC LIMIT 5',[companyId])
  ]);
  res.json({ products:products.rows[0].total, customers:customers.rows[0].total,
    sales:sales.rows[0].count, revenue:Number(sales.rows[0].revenue),
    lowStock:low.rows[0].total, latestSales:latest.rows });
}));

app.get('/api/products', authenticate, requirePlanModule('products'), requirePermission('products','view'), asyncRoute(async (req,res) => {
  const branchId=typeof req.query.branchId==='string'?req.query.branchId:null;
  if(branchId&&!z.string().uuid().safeParse(branchId).success)return res.status(400).json({error:'Filial inválida.'});
  const r = await pool.query('SELECT id,name,sku,price,cost,stock,min_stock AS "minStock",branch_id AS "branchId",created_at FROM products WHERE company_id=$1 AND active=true AND ($2::uuid IS NULL OR branch_id=$2) ORDER BY created_at DESC',[req.user.companyId,branchId]);
  res.json(r.rows);
}));
app.post('/api/products', authenticate, requirePlanModule('products'), requirePermission('products','create'), asyncRoute(async (req,res) => {
  const p = productSchema.safeParse(req.body);
  if (!p.success) return res.status(400).json({ error:p.error.issues[0].message });
  const d=p.data;
  if(d.branchId){
    const b=await pool.query('SELECT id FROM branches WHERE id=$1 AND company_id=$2',[d.branchId,req.user.companyId]);
    if(!b.rowCount)return res.status(400).json({error:'Filial inválida.'});
  }
  const r=await pool.query(
    `INSERT INTO products(company_id,branch_id,name,sku,price,cost,stock,min_stock)
     VALUES($1,$2,$3,$4,$5,$6,$7,$8)
     RETURNING id,name,sku,price,cost,stock,min_stock AS "minStock"`,
    [req.user.companyId,d.branchId||null,d.name,d.sku || null,d.price,d.cost,d.stock,d.minStock]
  );
  await audit(req,'product.create','Produto cadastrado',{table:'products',id:r.rows[0].id,branchId:d.branchId});
  res.status(201).json(r.rows[0]);
}));
app.put('/api/products/:id', authenticate, requirePlanModule('products'), requirePermission('products','edit'), asyncRoute(async (req,res) => {
  const p=productSchema.safeParse(req.body);
  if (!p.success) return res.status(400).json({ error:p.error.issues[0].message });
  const d=p.data;
  if(d.branchId){
    const b=await pool.query('SELECT id FROM branches WHERE id=$1 AND company_id=$2',[d.branchId,req.user.companyId]);
    if(!b.rowCount)return res.status(400).json({error:'Filial inválida.'});
  }
  const r=await pool.query(
    `UPDATE products SET branch_id=$1,name=$2,sku=$3,price=$4,cost=$5,stock=$6,min_stock=$7
     WHERE id=$8 AND company_id=$9 AND active=true
     RETURNING id,name,sku,price,cost,stock,min_stock AS "minStock"`,
    [d.branchId||null,d.name,d.sku || null,d.price,d.cost,d.stock,d.minStock,req.params.id,req.user.companyId]
  );
  if (!r.rowCount) return res.status(404).json({error:'Produto não encontrado.'});
  await audit(req,'product.update','Produto editado',{table:'products',id:req.params.id,branchId:d.branchId});
  res.json(r.rows[0]);
}));
app.delete('/api/products/:id', authenticate, requirePlanModule('products'), requirePermission('products','delete'), asyncRoute(async (req,res) => {
  const r=await pool.query('UPDATE products SET active=false WHERE id=$1 AND company_id=$2 RETURNING id',[req.params.id,req.user.companyId]);
  if (!r.rowCount) return res.status(404).json({error:'Produto não encontrado.'});
  await audit(req,'product.delete','Produto arquivado',{table:'products',id:req.params.id});
  res.json({message:'Produto arquivado.'});
}));

app.get('/api/customers', authenticate, requirePlanModule('customers'), requirePermission('customers','view'), asyncRoute(async (req,res) => {
  const branchId=typeof req.query.branchId==='string'?req.query.branchId:null;
  if(branchId&&!z.string().uuid().safeParse(branchId).success)return res.status(400).json({error:'Filial inválida.'});
  const r=await pool.query('SELECT id,name,email,phone,branch_id AS "branchId",created_at FROM customers WHERE company_id=$1 AND active=true AND ($2::uuid IS NULL OR branch_id=$2) ORDER BY created_at DESC',[req.user.companyId,branchId]);
  res.json(r.rows);
}));
app.post('/api/customers', authenticate, requirePlanModule('customers'), requirePermission('customers','create'), asyncRoute(async (req,res) => {
  const p=customerSchema.safeParse(req.body);
  if (!p.success) return res.status(400).json({error:p.error.issues[0].message});
  const d=p.data;
  if(d.branchId){
    const b=await pool.query('SELECT id FROM branches WHERE id=$1 AND company_id=$2',[d.branchId,req.user.companyId]);
    if(!b.rowCount)return res.status(400).json({error:'Filial inválida.'});
  }
  const r=await pool.query(
    'INSERT INTO customers(company_id,branch_id,name,email,phone) VALUES($1,$2,$3,$4,$5) RETURNING id,name,email,phone,created_at',
    [req.user.companyId,d.branchId||null,d.name,d.email || null,d.phone || null]
  );
  await audit(req,'customer.create','Cliente cadastrado',{table:'customers',id:r.rows[0].id,branchId:d.branchId});
  res.status(201).json(r.rows[0]);
}));
app.put('/api/customers/:id', authenticate, requirePlanModule('customers'), requirePermission('customers','edit'), asyncRoute(async (req,res) => {
  const p=customerSchema.safeParse(req.body);
  if(!p.success)return res.status(400).json({error:p.error.issues[0].message});
  const d=p.data;
  if(d.branchId){
    const branch=await pool.query('SELECT id FROM branches WHERE id=$1 AND company_id=$2',[d.branchId,req.user.companyId]);
    if(!branch.rowCount)return res.status(400).json({error:'Filial inválida.'});
  }
  const r=await pool.query(
    `UPDATE customers SET name=$1,email=$2,phone=$3,branch_id=$4
     WHERE id=$5 AND company_id=$6 AND active=true
     RETURNING id,name,email,phone,branch_id AS "branchId",created_at`,
    [d.name,d.email||null,d.phone||null,d.branchId||null,req.params.id,req.user.companyId]
  );
  if(!r.rowCount)return res.status(404).json({error:'Cliente não encontrado.'});
  await audit(req,'customer.update','Cliente editado',{table:'customers',id:req.params.id,branchId:d.branchId});
  res.json(r.rows[0]);
}));
app.delete('/api/customers/:id', authenticate, requirePlanModule('customers'), requirePermission('customers','delete'), asyncRoute(async (req,res) => {
  const r=await pool.query(
    'UPDATE customers SET active=false WHERE id=$1 AND company_id=$2 AND active=true RETURNING id',
    [req.params.id,req.user.companyId]
  );
  if(!r.rowCount)return res.status(404).json({error:'Cliente não encontrado.'});
  await audit(req,'customer.delete','Cliente arquivado',{table:'customers',id:req.params.id});
  res.json({message:'Cliente arquivado.'});
}));

app.post('/api/sales', authenticate, requirePlanModule('sales'), requirePermission('sales','create'), asyncRoute(async (req,res) => {
  const schema=z.object({ customerId:z.string().uuid().nullable().optional(), branchId:z.string().uuid().nullable().optional(), items:z.array(z.object({productId:z.string().uuid(),quantity:z.number().int().positive()})).min(1) });
  const parsed=schema.safeParse(req.body);
  if (!parsed.success) return res.status(400).json({error:'Informe ao menos um item válido.'});
  const client=await pool.connect();
  try {
    await client.query('BEGIN');
    const companyId=req.user.companyId;
    if(parsed.data.branchId){
      const branch=await client.query('SELECT id FROM branches WHERE id=$1 AND company_id=$2',[parsed.data.branchId,companyId]);
      if(!branch.rowCount){await client.query('ROLLBACK');return res.status(400).json({error:'Filial inválida.'});}
    }
    if (parsed.data.customerId) {
      const c=await client.query('SELECT id,branch_id FROM customers WHERE id=$1 AND company_id=$2',[parsed.data.customerId,companyId]);
      if (!c.rowCount) { await client.query('ROLLBACK'); return res.status(400).json({error:'Cliente inválido.'}); }
      if(c.rows[0].branch_id&&c.rows[0].branch_id!==parsed.data.branchId){await client.query('ROLLBACK');return res.status(400).json({error:'O cliente pertence a outra filial.'});}
    }
    let total=0; const items=[];
    for (const item of parsed.data.items) {
      const pr=await client.query(
        'SELECT id,name,price,stock,branch_id FROM products WHERE id=$1 AND company_id=$2 AND active=true FOR UPDATE',
        [item.productId,companyId]
      );
      if (!pr.rowCount) { await client.query('ROLLBACK'); return res.status(400).json({error:'Produto não encontrado.'}); }
      const product=pr.rows[0];
      if(product.branch_id&&product.branch_id!==parsed.data.branchId){await client.query('ROLLBACK');return res.status(400).json({error:`O produto ${product.name} pertence a outra filial.`});}
      if (product.stock < item.quantity) { await client.query('ROLLBACK'); return res.status(400).json({error:`Estoque insuficiente para ${product.name}.`}); }
      const unitPrice=Number(product.price), subtotal=unitPrice*item.quantity;
      total+=subtotal; items.push({...item,product,unitPrice,subtotal});
    }
    const sale=await client.query(
      'INSERT INTO sales(company_id,branch_id,customer_id,user_id,total) VALUES($1,$2,$3,$4,$5) RETURNING id,total,created_at',
      [companyId,parsed.data.branchId||null,parsed.data.customerId || null,req.user.id,total]
    );
    for (const item of items) {
      await client.query('UPDATE products SET stock=stock-$1 WHERE id=$2 AND company_id=$3',[item.quantity,item.product.id,companyId]);
      await client.query(
        'INSERT INTO sale_items(sale_id,product_id,product_name,quantity,unit_price,subtotal) VALUES($1,$2,$3,$4,$5,$6)',
        [sale.rows[0].id,item.product.id,item.product.name,item.quantity,item.unitPrice,item.subtotal]
      );
    }
    await client.query('COMMIT');
    await audit(req,'sale.create','Venda registrada e estoque atualizado',{table:'sales',id:sale.rows[0].id,branchId:parsed.data.branchId,metadata:{total}});
    res.status(201).json({...sale.rows[0],items:items.map(i=>({name:i.product.name,quantity:i.quantity,subtotal:i.subtotal}))});
  } catch(e) { await client.query('ROLLBACK'); throw e; }
  finally { client.release(); }
}));

app.get('/api/sales', authenticate, requirePlanModule('sales'), requirePermission('sales','view'), asyncRoute(async (req,res) => {
  const branchId=typeof req.query.branchId==='string'?req.query.branchId:null;
  if(branchId&&!z.string().uuid().safeParse(branchId).success)return res.status(400).json({error:'Filial inválida.'});
  const r=await pool.query(
    `SELECT s.id,s.total,s.status,s.created_at,s.branch_id AS branch_id,c.name AS customer_name
     FROM sales s LEFT JOIN customers c ON c.id=s.customer_id AND c.company_id=s.company_id
     WHERE s.company_id=$1 AND ($2::uuid IS NULL OR s.branch_id=$2) ORDER BY s.created_at DESC LIMIT 100`,
    [req.user.companyId,branchId]
  );
  res.json(r.rows);
}));

app.put('/api/sales/:id/cancel', authenticate, requirePlanModule('sales'), requirePermission('sales','approve'), asyncRoute(async (req,res) => {
  const client=await pool.connect();
  try {
    await client.query('BEGIN');
    const sale=await client.query(
      `SELECT id,status,branch_id FROM sales WHERE id=$1 AND company_id=$2 FOR UPDATE`,
      [req.params.id,req.user.companyId]
    );
    if(!sale.rowCount){await client.query('ROLLBACK');return res.status(404).json({error:'Venda não encontrada.'});}
    if(sale.rows[0].status!=='completed'){await client.query('ROLLBACK');return res.status(409).json({error:'A venda não está concluída e não pode ser cancelada.'});}
    const items=await client.query(
      `SELECT si.product_id,si.quantity FROM sale_items si
       JOIN sales s ON s.id=si.sale_id WHERE s.id=$1 AND s.company_id=$2`,
      [req.params.id,req.user.companyId]
    );
    for(const item of items.rows){
      await client.query(
        'UPDATE products SET stock=stock+$1 WHERE id=$2 AND company_id=$3',
        [item.quantity,item.product_id,req.user.companyId]
      );
    }
    await client.query('UPDATE sales SET status=$1 WHERE id=$2 AND company_id=$3',['cancelled',req.params.id,req.user.companyId]);
    await client.query('COMMIT');
    await audit(req,'sale.cancel','Venda cancelada e estoque devolvido',{table:'sales',id:req.params.id,branchId:sale.rows[0].branch_id});
    res.json({message:'Venda cancelada; quantidades devolvidas ao estoque.',id:req.params.id});
  } catch(error){await client.query('ROLLBACK');throw error}
  finally{client.release()}
}));

app.use((req,res)=>res.status(404).json({error:'Rota não encontrada.'}));
app.use((err,req,res,next)=>{
  console.error(err);
  if(err.type==='entity.too.large') return res.status(413).json({error:'O corpo da solicitação excede o limite permitido.'});
  if(err.type==='entity.parse.failed') return res.status(400).json({error:'JSON inválido.'});
  if (err.code==='23505') return res.status(409).json({error:'Já existe um registro com esses dados.'});
  if (err.code==='23503') return res.status(400).json({error:'A referência informada não pertence a um registro válido desta empresa.'});
  res.status(500).json({error:'Erro interno. Consulte os logs do servidor.'});
});
const port=Number(process.env.PORT || 3001);
export default app;
if(process.argv[1]&&pathToFileURL(process.argv[1]).href===import.meta.url){
  app.listen(port,()=>console.log(`SEM NOME API rodando em http://localhost:${port}`));
}
