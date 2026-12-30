import express from 'express';
import cors from 'cors';
import helmet from 'helmet';
import rateLimit from 'express-rate-limit';
import bcrypt from 'bcryptjs';
import jwt from 'jsonwebtoken';
import { z } from 'zod';
import dotenv from 'dotenv';
import { pool } from './db.js';
import { authenticate } from './middleware.js';

dotenv.config();
if (!process.env.JWT_SECRET || process.env.JWT_SECRET.length < 32) {
  throw new Error('Configure JWT_SECRET com pelo menos 32 caracteres no .env');
}
const app = express();
app.use(helmet());
app.use(cors({ origin: process.env.CLIENT_ORIGIN || 'http://localhost:5173' }));
app.use(express.json({ limit: '1mb' }));
app.use('/api', rateLimit({ windowMs: 15 * 60 * 1000, limit: 300 }));
const asyncRoute = fn => (req,res,next) => Promise.resolve(fn(req,res,next)).catch(next);

const registerSchema = z.object({
  companyName: z.string().trim().min(2).max(160),
  name: z.string().trim().min(2).max(120),
  email: z.string().trim().email().max(180).transform(v => v.toLowerCase()),
  password: z.string().min(10).max(100)
});
const loginSchema = z.object({
  email: z.string().trim().email().transform(v => v.toLowerCase()),
  password: z.string().min(1).max(100)
});
const productSchema = z.object({
  name: z.string().trim().min(2).max(180),
  sku: z.string().trim().max(80).optional().nullable(),
  price: z.coerce.number().min(0),
  cost: z.coerce.number().min(0).default(0),
  stock: z.coerce.number().int().min(0).default(0),
  minStock: z.coerce.number().int().min(0).default(0)
});
const customerSchema = z.object({
  name: z.string().trim().min(2).max(180),
  email: z.string().trim().email().optional().or(z.literal('')),
  phone: z.string().trim().max(40).optional()
});

function issueToken(user) {
  return jwt.sign(
    { companyId: user.company_id, role: user.role, name: user.name },
    process.env.JWT_SECRET,
    { subject: user.id, expiresIn: '8h', issuer: 'sem-nome' }
  );
}

app.get('/api/health', (req,res) => res.json({ status: 'ok', app: 'SEM NOME API' }));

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
    const hash = await bcrypt.hash(password, 12);
    const result = await client.query(
      `INSERT INTO users(company_id,name,email,password_hash,role)
       VALUES($1,$2,$3,$4,'owner') RETURNING id,company_id,name,email,role`,
      [company.rows[0].id, name, email, hash]
    );
    await client.query('COMMIT');
    const user = result.rows[0];
    res.status(201).json({ token: issueToken(user), user: { id:user.id,name:user.name,email:user.email,role:user.role }, company: company.rows[0] });
  } catch (e) {
    await client.query('ROLLBACK'); throw e;
  } finally { client.release(); }
}));

app.post('/api/auth/login', asyncRoute(async (req,res) => {
  const parsed = loginSchema.safeParse(req.body);
  if (!parsed.success) return res.status(400).json({ error: 'Informe e-mail e senha válidos.' });
  const { email,password } = parsed.data;
  const result = await pool.query(
    `SELECT u.id,u.company_id,u.name,u.email,u.role,u.password_hash,c.name AS company_name
     FROM users u JOIN companies c ON c.id=u.company_id WHERE u.email=$1`,
    [email]
  );
  const user = result.rows[0];
  if (!user || !(await bcrypt.compare(password,user.password_hash))) {
    return res.status(401).json({ error: 'E-mail ou senha incorretos.' });
  }
  res.json({ token: issueToken(user), user: { id:user.id,name:user.name,email:user.email,role:user.role }, company: { id:user.company_id,name:user.company_name } });
}));

app.get('/api/me', authenticate, asyncRoute(async (req,res) => {
  const r = await pool.query(
    'SELECT u.id,u.name,u.email,u.role,c.name AS company_name FROM users u JOIN companies c ON c.id=u.company_id WHERE u.id=$1 AND u.company_id=$2',
    [req.user.id,req.user.companyId]
  );
  if (!r.rowCount) return res.status(404).json({ error: 'Usuário não encontrado.' });
  res.json(r.rows[0]);
}));

app.get('/api/dashboard', authenticate, asyncRoute(async (req,res) => {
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

app.get('/api/products', authenticate, asyncRoute(async (req,res) => {
  const r = await pool.query('SELECT id,name,sku,price,cost,stock,min_stock AS "minStock",created_at FROM products WHERE company_id=$1 AND active=true ORDER BY created_at DESC',[req.user.companyId]);
  res.json(r.rows);
}));
app.post('/api/products', authenticate, asyncRoute(async (req,res) => {
  const p = productSchema.safeParse(req.body);
  if (!p.success) return res.status(400).json({ error:p.error.issues[0].message });
  const d=p.data;
  const r=await pool.query(
    `INSERT INTO products(company_id,name,sku,price,cost,stock,min_stock)
     VALUES($1,$2,$3,$4,$5,$6,$7)
     RETURNING id,name,sku,price,cost,stock,min_stock AS "minStock"`,
    [req.user.companyId,d.name,d.sku || null,d.price,d.cost,d.stock,d.minStock]
  );
  res.status(201).json(r.rows[0]);
}));
app.put('/api/products/:id', authenticate, asyncRoute(async (req,res) => {
  const p=productSchema.safeParse(req.body);
  if (!p.success) return res.status(400).json({ error:p.error.issues[0].message });
  const d=p.data;
  const r=await pool.query(
    `UPDATE products SET name=$1,sku=$2,price=$3,cost=$4,stock=$5,min_stock=$6
     WHERE id=$7 AND company_id=$8 AND active=true
     RETURNING id,name,sku,price,cost,stock,min_stock AS "minStock"`,
    [d.name,d.sku || null,d.price,d.cost,d.stock,d.minStock,req.params.id,req.user.companyId]
  );
  if (!r.rowCount) return res.status(404).json({error:'Produto não encontrado.'});
  res.json(r.rows[0]);
}));
app.delete('/api/products/:id', authenticate, asyncRoute(async (req,res) => {
  const r=await pool.query('UPDATE products SET active=false WHERE id=$1 AND company_id=$2 RETURNING id',[req.params.id,req.user.companyId]);
  if (!r.rowCount) return res.status(404).json({error:'Produto não encontrado.'});
  res.json({message:'Produto arquivado.'});
}));

app.get('/api/customers', authenticate, asyncRoute(async (req,res) => {
  const r=await pool.query('SELECT id,name,email,phone,created_at FROM customers WHERE company_id=$1 ORDER BY created_at DESC',[req.user.companyId]);
  res.json(r.rows);
}));
app.post('/api/customers', authenticate, asyncRoute(async (req,res) => {
  const p=customerSchema.safeParse(req.body);
  if (!p.success) return res.status(400).json({error:p.error.issues[0].message});
  const d=p.data;
  const r=await pool.query(
    'INSERT INTO customers(company_id,name,email,phone) VALUES($1,$2,$3,$4) RETURNING id,name,email,phone,created_at',
    [req.user.companyId,d.name,d.email || null,d.phone || null]
  );
  res.status(201).json(r.rows[0]);
}));

app.post('/api/sales', authenticate, asyncRoute(async (req,res) => {
  const schema=z.object({ customerId:z.string().uuid().nullable().optional(), items:z.array(z.object({productId:z.string().uuid(),quantity:z.number().int().positive()})).min(1) });
  const parsed=schema.safeParse(req.body);
  if (!parsed.success) return res.status(400).json({error:'Informe ao menos um item válido.'});
  const client=await pool.connect();
  try {
    await client.query('BEGIN');
    const companyId=req.user.companyId;
    if (parsed.data.customerId) {
      const c=await client.query('SELECT id FROM customers WHERE id=$1 AND company_id=$2',[parsed.data.customerId,companyId]);
      if (!c.rowCount) { await client.query('ROLLBACK'); return res.status(400).json({error:'Cliente inválido.'}); }
    }
    let total=0; const items=[];
    for (const item of parsed.data.items) {
      const pr=await client.query(
        'SELECT id,name,price,stock FROM products WHERE id=$1 AND company_id=$2 AND active=true FOR UPDATE',
        [item.productId,companyId]
      );
      if (!pr.rowCount) { await client.query('ROLLBACK'); return res.status(400).json({error:'Produto não encontrado.'}); }
      const product=pr.rows[0];
      if (product.stock < item.quantity) { await client.query('ROLLBACK'); return res.status(400).json({error:`Estoque insuficiente para ${product.name}.`}); }
      const unitPrice=Number(product.price), subtotal=unitPrice*item.quantity;
      total+=subtotal; items.push({...item,product,unitPrice,subtotal});
    }
    const sale=await client.query(
      'INSERT INTO sales(company_id,customer_id,user_id,total) VALUES($1,$2,$3,$4) RETURNING id,total,created_at',
      [companyId,parsed.data.customerId || null,req.user.id,total]
    );
    for (const item of items) {
      await client.query('UPDATE products SET stock=stock-$1 WHERE id=$2 AND company_id=$3',[item.quantity,item.product.id,companyId]);
      await client.query(
        'INSERT INTO sale_items(sale_id,product_id,product_name,quantity,unit_price,subtotal) VALUES($1,$2,$3,$4,$5,$6)',
        [sale.rows[0].id,item.product.id,item.product.name,item.quantity,item.unitPrice,item.subtotal]
      );
    }
    await client.query('COMMIT');
    res.status(201).json({...sale.rows[0],items:items.map(i=>({name:i.product.name,quantity:i.quantity,subtotal:i.subtotal}))});
  } catch(e) { await client.query('ROLLBACK'); throw e; }
  finally { client.release(); }
}));

app.get('/api/sales', authenticate, asyncRoute(async (req,res) => {
  const r=await pool.query(
    `SELECT s.id,s.total,s.created_at,c.name AS customer_name
     FROM sales s LEFT JOIN customers c ON c.id=s.customer_id AND c.company_id=s.company_id
     WHERE s.company_id=$1 ORDER BY s.created_at DESC LIMIT 100`,
    [req.user.companyId]
  );
  res.json(r.rows);
}));

app.use((req,res)=>res.status(404).json({error:'Rota não encontrada.'}));
app.use((err,req,res,next)=>{
  console.error(err);
  if (err.code==='23505') return res.status(409).json({error:'Já existe um registro com esses dados.'});
  res.status(500).json({error:'Erro interno. Consulte os logs do servidor.'});
});
const port=Number(process.env.PORT || 3001);
app.listen(port,()=>console.log(`SEM NOME API rodando em http://localhost:${port}`));
