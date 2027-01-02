import express from 'express';
import crypto from 'node:crypto';
import { z } from 'zod';
import { TOTP, Secret } from 'otpauth';
import { pool } from './db.js';
import { authenticate } from './middleware.js';
import { hashPassword, verifyPassword, encryptSensitive, decryptSensitive, clearSessionCookies } from './security.js';

export const settingsRouter = express.Router();
settingsRouter.use(authenticate);

const assignableUserRoles = ['admin','administrator','manager','seller','stock','finance','employee'];
const privilegedUserRoles = new Set(['owner','admin','administrator']);

export function canAssignUserRole(actorRole, role, currentRole = null) {
  if (!assignableUserRoles.includes(role)) return false;
  if (actorRole === 'owner') return true;
  return !privilegedUserRoles.has(role) && !privilegedUserRoles.has(currentRole);
}

const asyncRoute = fn => (req,res,next) => Promise.resolve(fn(req,res,next)).catch(next);

async function audit(req, type, description, options = {}) {
  await pool.query(
    `INSERT INTO audit_logs(company_id,branch_id,user_id,operation_type,description,affected_table,affected_id,result,metadata,ip_address)
     VALUES($1,$2,$3,$4,$5,$6,$7,$8,$9,$10)`,
    [req.user.companyId, options.branchId || null, req.user.id, type, description,
     options.table || null, options.id || null, options.result || 'success',
     options.metadata || {}, req.ip || req.socket.remoteAddress || null]
  );
}

async function requireAdmin(req,res) {
  if (req.user.role === 'owner' || req.user.role === 'administrator' || req.user.role === 'admin') return true;
  res.status(403).json({ error: 'Apenas proprietários ou administradores podem executar esta operação.' });
  return false;
}

async function checkPlanLimit(companyId,resource,res) {
  const column=resource==='users'?'max_users':'max_branches';
  const result=await pool.query(
    `SELECT c.plan_id,p.${column} AS max_value,
       (SELECT COUNT(*)::int FROM ${resource} r WHERE r.company_id=c.id) AS current_value
     FROM companies c LEFT JOIN platform_plans p ON p.id=c.plan_id AND p.active=true
     WHERE c.id=$1`,
    [companyId]
  );
  const row=result.rows[0];
  if(row?.plan_id&&row.max_value!==null&&row.current_value>=row.max_value){
    res.status(403).json({error:`O limite de ${resource==='users'?'usuários':'filiais'} do plano foi atingido.`});
    return false;
  }
  return true;
}

export function passwordValid(password) {
  return password.length >= 10 && /[A-Z]/.test(password) && /[a-z]/.test(password) &&
    /\d/.test(password) && /[^A-Za-z0-9]/.test(password);
}

settingsRouter.get('/company', asyncRoute(async (req,res) => {
  const r = await pool.query(
    `SELECT id,name,trading_name,legal_name,tax_id,state_registration,address,phone,email,logo_url,
            responsible_name,additional_info,status FROM companies WHERE id=$1`,
    [req.user.companyId]
  );
  res.json(r.rows[0]);
}));

settingsRouter.put('/company', asyncRoute(async (req,res) => {
  if (!await requireAdmin(req,res)) return;
  const s=z.object({
    name:z.string().trim().min(2).max(160),
    tradingName:z.string().trim().max(160).optional().default(''),
    legalName:z.string().trim().max(160).optional().default(''),
    taxId:z.string().trim().max(32).optional().default(''),
    stateRegistration:z.string().trim().max(32).optional().default(''),
    address:z.string().trim().max(500).optional().default(''),
    phone:z.string().trim().max(40).optional().default(''),
    email:z.string().trim().email().or(z.literal('')).optional().default(''),
    logoUrl:z.string().trim().max(2048).optional().default(''),
    responsibleName:z.string().trim().max(120).optional().default(''),
    additionalInfo:z.string().trim().max(2000).optional().default('')
  }).safeParse(req.body);
  if (!s.success) return res.status(400).json({ error:s.error.issues[0].message });
  const d=s.data;
  const r=await pool.query(
    `UPDATE companies SET name=$1,trading_name=$2,legal_name=$3,tax_id=$4,state_registration=$5,address=$6,
     phone=$7,email=$8,logo_url=$9,responsible_name=$10,additional_info=$11
     WHERE id=$12 RETURNING id,name`,
    [d.name,d.tradingName,d.legalName,d.taxId,d.stateRegistration,d.address,d.phone,d.email,
     d.logoUrl,d.responsibleName,d.additionalInfo,req.user.companyId]
  );
  await audit(req,'company.update','Dados da empresa atualizados',{table:'companies',id:r.rows[0].id});
  res.json(r.rows[0]);
}));

settingsRouter.get('/users', asyncRoute(async (req,res) => {
  if (!await requireAdmin(req,res)) return;
  const r=await pool.query(
    `SELECT id,name,email,role,department,branch_id,active,blocked,failed_login_attempts,locked_until,last_login_at,created_at
     FROM users WHERE company_id=$1 ORDER BY created_at DESC`,[req.user.companyId]);
  res.json(r.rows);
}));

settingsRouter.post('/users', asyncRoute(async (req,res) => {
  if (!await requireAdmin(req,res)) return;
  if (!await checkPlanLimit(req.user.companyId,'users',res)) return;
  const s=z.object({
    name:z.string().trim().min(2).max(120),email:z.string().trim().email().transform(v=>v.toLowerCase()),
    password:z.string().min(10).max(100),role:z.enum(assignableUserRoles),
    department:z.string().trim().max(120).optional().default(''),branchId:z.string().uuid().nullable().optional()
  }).safeParse(req.body);
  if (!s.success) return res.status(400).json({error:s.error.issues[0].message});
  if (!canAssignUserRole(req.user.role,s.data.role)) return res.status(403).json({error:'Somente o proprietário pode atribuir perfil administrativo.'});
  if (!passwordValid(s.data.password)) return res.status(400).json({error:'A senha deve ter 10 caracteres, maiúscula, minúscula, número e símbolo.'});
  if (s.data.branchId) {
    const b=await pool.query('SELECT id FROM branches WHERE id=$1 AND company_id=$2',[s.data.branchId,req.user.companyId]);
    if (!b.rowCount) return res.status(400).json({error:'Filial inválida.'});
  }
  const hash=await hashPassword(s.data.password);
  const r=await pool.query(
    `INSERT INTO users(company_id,name,email,password_hash,role,department,branch_id)
     VALUES($1,$2,$3,$4,$5,$6,$7) RETURNING id,name,email,role,department,branch_id,active,blocked`,
    [req.user.companyId,s.data.name,s.data.email,hash,s.data.role,s.data.department,s.data.branchId||null]
  );
  await audit(req,'user.create','Usuário cadastrado',{table:'users',id:r.rows[0].id});
  res.status(201).json(r.rows[0]);
}));

settingsRouter.put('/users/:id', asyncRoute(async (req,res) => {
  if (!await requireAdmin(req,res)) return;
  const s=z.object({
    name:z.string().trim().min(2).max(120).optional(),role:z.enum(assignableUserRoles).optional(),
    department:z.string().trim().max(120).optional(),branchId:z.string().uuid().nullable().optional(),
    active:z.boolean().optional(),blocked:z.boolean().optional()
  }).safeParse(req.body);
  if (!s.success) return res.status(400).json({error:s.error.issues[0].message});
  const d=s.data;
  if(d.branchId){
    const branch=await pool.query('SELECT id FROM branches WHERE id=$1 AND company_id=$2',[d.branchId,req.user.companyId]);
    if(!branch.rowCount)return res.status(400).json({error:'Filial inválida.'});
  }
  if(req.params.id===req.user.id&&(d.active===false||d.blocked===true||d.role&&d.role!==req.user.role)){
    return res.status(400).json({error:'Não é permitido bloquear, desativar ou rebaixar sua própria conta.'});
  }
  const target=await pool.query('SELECT role FROM users WHERE id=$1 AND company_id=$2',[req.params.id,req.user.companyId]);
  if (!target.rowCount) return res.status(404).json({error:'Usuário não encontrado.'});
  if (privilegedUserRoles.has(target.rows[0].role) && req.user.role!=='owner' &&
      (d.role!==undefined || d.active!==undefined || d.blocked!==undefined)) {
    return res.status(403).json({error:'Somente o proprietário pode alterar o perfil ou a situação de uma conta administrativa.'});
  }
  if (d.role!==undefined && !canAssignUserRole(req.user.role,d.role,target.rows[0].role)) {
    return res.status(403).json({error:'Somente o proprietário pode atribuir ou alterar perfis administrativos.'});
  }
  const r=await pool.query(
    `UPDATE users SET name=COALESCE($1,name),role=COALESCE($2,role),department=COALESCE($3,department),
     branch_id=CASE WHEN $4::boolean THEN $5 ELSE branch_id END,
     active=COALESCE($6,active),blocked=COALESCE($7,blocked),updated_at=NOW()
     WHERE id=$8 AND company_id=$9
     RETURNING id,name,email,role,department,branch_id,active,blocked`,
    [d.name||null,d.role||null,d.department||null,Object.prototype.hasOwnProperty.call(d,'branchId'),d.branchId||null,
     typeof d.active==='boolean'?d.active:null,typeof d.blocked==='boolean'?d.blocked:null,req.params.id,req.user.companyId]
  );
  if (!r.rowCount) return res.status(404).json({error:'Usuário não encontrado.'});
  await audit(req,'user.update','Informações ou situação do usuário alteradas',{table:'users',id:req.params.id});
  res.json(r.rows[0]);
}));

settingsRouter.post('/users/:id/reset-password', asyncRoute(async (req,res) => {
  if (!await requireAdmin(req,res)) return;
  const s=z.object({password:z.string().min(10).max(100)}).safeParse(req.body);
  if (!s.success || !passwordValid(s.data.password)) return res.status(400).json({error:'Senha não atende às regras de complexidade.'});
  const target=await pool.query('SELECT role FROM users WHERE id=$1 AND company_id=$2',[req.params.id,req.user.companyId]);
  if (!target.rowCount) return res.status(404).json({error:'Usuário não encontrado.'});
  if (privilegedUserRoles.has(target.rows[0].role) && req.user.role!=='owner') {
    return res.status(403).json({error:'Somente o proprietário pode redefinir a senha de uma conta administrativa.'});
  }
  const hash=await hashPassword(s.data.password);
  const r=await pool.query('UPDATE users SET password_hash=$1,failed_login_attempts=0,locked_until=NULL,updated_at=NOW() WHERE id=$2 AND company_id=$3 RETURNING id',[hash,req.params.id,req.user.companyId]);
  if (!r.rowCount) return res.status(404).json({error:'Usuário não encontrado.'});
  await pool.query('UPDATE user_sessions SET active=false,ended_at=NOW() WHERE user_id=$1 AND company_id=$2',[req.params.id,req.user.companyId]);
  await audit(req,'user.password_reset','Senha redefinida pelo administrador',{table:'users',id:req.params.id});
  res.json({message:'Senha redefinida e sessões encerradas.'});
}));

settingsRouter.get('/branches', asyncRoute(async (req,res) => {
  const r=await pool.query('SELECT id,name,code,address,phone,email,active,created_at FROM branches WHERE company_id=$1 ORDER BY name',[req.user.companyId]); res.json(r.rows);
}));
settingsRouter.post('/branches', asyncRoute(async (req,res) => {
  if (!await requireAdmin(req,res)) return;
  if (!await checkPlanLimit(req.user.companyId,'branches',res)) return;
  const s=z.object({name:z.string().trim().min(2).max(160),code:z.string().trim().max(40).optional().default(''),address:z.string().trim().max(500).optional().default(''),phone:z.string().trim().max(40).optional().default(''),email:z.string().trim().email().or(z.literal('')).optional().default('')}).safeParse(req.body);
  if (!s.success) return res.status(400).json({error:s.error.issues[0].message});
  const d=s.data;
  const r=await pool.query('INSERT INTO branches(company_id,name,code,address,phone,email) VALUES($1,$2,$3,$4,$5,$6) RETURNING id,name,code,address,phone,email,active',[req.user.companyId,d.name,d.code||null,d.address,d.phone,d.email||null]);
  await audit(req,'branch.create','Filial cadastrada',{table:'branches',id:r.rows[0].id,branchId:r.rows[0].id});
  res.status(201).json(r.rows[0]);
}));
settingsRouter.put('/branches/:id', asyncRoute(async (req,res) => {
  if (!await requireAdmin(req,res)) return;
  const s=z.object({name:z.string().trim().min(2).max(160).optional(),code:z.string().trim().max(40).nullable().optional(),address:z.string().trim().max(500).optional(),phone:z.string().trim().max(40).optional(),email:z.string().trim().email().or(z.literal('')).optional(),active:z.boolean().optional()}).safeParse(req.body);
  if (!s.success) return res.status(400).json({error:s.error.issues[0].message});
  const d=s.data;
  const r=await pool.query(
    `UPDATE branches SET name=COALESCE($1,name),code=COALESCE($2,code),address=COALESCE($3,address),phone=COALESCE($4,phone),
     email=COALESCE($5,email),active=COALESCE($6,active),updated_at=NOW()
     WHERE id=$7 AND company_id=$8 RETURNING id,name,code,address,phone,email,active`,
    [d.name||null,d.code,d.address||null,d.phone||null,d.email||null,typeof d.active==='boolean'?d.active:null,req.params.id,req.user.companyId]
  );
  if (!r.rowCount) return res.status(404).json({error:'Filial não encontrada.'});
  await audit(req,'branch.update','Filial atualizada',{table:'branches',id:req.params.id,branchId:req.params.id});
  res.json(r.rows[0]);
}));

settingsRouter.get('/preferences', asyncRoute(async (req,res) => {
  const r=await pool.query('SELECT * FROM company_preferences WHERE company_id=$1',[req.user.companyId]);
  if (!r.rowCount) return res.json({theme:'dark',primary_color:'#168bd8',accent_color:'#29a8ff',display_name:null,density:'comfortable',menu_preference:'expanded',logo_url:null});
  res.json(r.rows[0]);
}));
settingsRouter.put('/preferences', asyncRoute(async (req,res) => {
  if (!await requireAdmin(req,res)) return;
  const s=z.object({theme:z.enum(['light','dark']),primaryColor:z.string().regex(/^#[0-9a-fA-F]{6}$/).optional(),accentColor:z.string().regex(/^#[0-9a-fA-F]{6}$/).optional(),displayName:z.string().trim().max(160).optional(),density:z.enum(['compact','comfortable','spacious']).optional(),menuPreference:z.enum(['collapsed','expanded']).optional(),logoUrl:z.string().trim().max(2048).optional()}).safeParse(req.body);
  if (!s.success) return res.status(400).json({error:s.error.issues[0].message});
  const d=s.data;
  const r=await pool.query(
    `INSERT INTO company_preferences(company_id,theme,primary_color,accent_color,display_name,density,menu_preference,logo_url)
     VALUES($1,$2,$3,$4,$5,$6,$7,$8)
     ON CONFLICT(company_id) DO UPDATE SET theme=EXCLUDED.theme,primary_color=EXCLUDED.primary_color,
     accent_color=EXCLUDED.accent_color,display_name=EXCLUDED.display_name,density=EXCLUDED.density,
     menu_preference=EXCLUDED.menu_preference,logo_url=EXCLUDED.logo_url,updated_at=NOW()
     RETURNING *`,
    [req.user.companyId,d.theme,d.primaryColor||'#168bd8',d.accentColor||'#29a8ff',d.displayName||null,d.density||'comfortable',d.menuPreference||'expanded',d.logoUrl||null]
  );
  await audit(req,'appearance.update','Preferências visuais atualizadas',{table:'company_preferences',id:req.user.companyId});
  res.json(r.rows[0]);
}));

settingsRouter.get('/audit', asyncRoute(async (req,res) => {
  if (!await requireAdmin(req,res)) return;
  const from=typeof req.query.from==='string'?req.query.from:null;
  const to=typeof req.query.to==='string'?req.query.to:null;
  const type=typeof req.query.type==='string'?req.query.type:null;
  const r=await pool.query(
    `SELECT a.*,u.name AS user_name,u.email AS user_email,b.name AS branch_name
     FROM audit_logs a LEFT JOIN users u ON u.id=a.user_id
     LEFT JOIN branches b ON b.id=a.branch_id
     WHERE a.company_id=$1
       AND ($2::timestamptz IS NULL OR a.created_at >= $2::timestamptz)
       AND ($3::timestamptz IS NULL OR a.created_at <= $3::timestamptz)
       AND ($4::varchar IS NULL OR a.operation_type=$4)
     ORDER BY a.created_at DESC LIMIT 500`,
    [req.user.companyId,from,to,type]
  );
  res.json(r.rows);
}));

settingsRouter.post('/security/change-password', asyncRoute(async (req,res) => {
  const s=z.object({currentPassword:z.string().min(1).max(100),newPassword:z.string().min(10).max(100)}).safeParse(req.body);
  if (!s.success || !passwordValid(s.data.newPassword)) return res.status(400).json({error:'A nova senha deve ter 10 caracteres e incluir maiúscula, minúscula, número e símbolo.'});
  const u=await pool.query('SELECT password_hash FROM users WHERE id=$1 AND company_id=$2',[req.user.id,req.user.companyId]);
  if (!u.rowCount || !(await verifyPassword(s.data.currentPassword,u.rows[0].password_hash))) return res.status(400).json({error:'Senha atual incorreta.'});
  const hash=await hashPassword(s.data.newPassword);
  await pool.query('UPDATE users SET password_hash=$1,updated_at=NOW() WHERE id=$2 AND company_id=$3',[hash,req.user.id,req.user.companyId]);
  await pool.query('UPDATE user_sessions SET active=false,ended_at=NOW() WHERE user_id=$1 AND company_id=$2',[req.user.id,req.user.companyId]);
  await audit(req,'security.password_change','Usuário alterou sua própria senha');
  res.json({message:'Senha alterada. Faça login novamente.'});
}));

settingsRouter.get('/security/mfa/status', asyncRoute(async (req,res) => {
 const u=await pool.query('SELECT mfa_enabled FROM users WHERE id=$1 AND company_id=$2',[req.user.id,req.user.companyId]);
 if (!u.rowCount) return res.status(404).json({error:'Usuário não encontrado.'});
 res.json({enabled:u.rows[0].mfa_enabled});
}));

settingsRouter.post('/security/mfa/setup', asyncRoute(async (req,res) => {
  const u=await pool.query('SELECT email FROM users WHERE id=$1 AND company_id=$2',[req.user.id,req.user.companyId]);
  if (!u.rowCount) return res.status(404).json({error:'Usuário não encontrado.'});
  const secret=new Secret({size:20});
  const totp=new TOTP({issuer:'SEM NOME',label:u.rows[0].email,algorithm:'SHA1',digits:6,period:30,secret});
  await pool.query(
    'UPDATE users SET mfa_secret_encrypted=$1,mfa_enabled=false,updated_at=NOW() WHERE id=$2 AND company_id=$3',
    [encryptSensitive(secret.base32),req.user.id,req.user.companyId]
  );
  res.json({secret:secret.base32,uri:totp.toString()});
}));

settingsRouter.post('/security/mfa/enable', asyncRoute(async (req,res) => {
  const s=z.object({code:z.string().trim().regex(/^\d{6}$/)}).safeParse(req.body);
  if (!s.success) return res.status(400).json({error:'Código MFA inválido.'});
  const u=await pool.query('SELECT mfa_secret_encrypted FROM users WHERE id=$1 AND company_id=$2',[req.user.id,req.user.companyId]);
  if (!u.rowCount || !u.rows[0]?.mfa_secret_encrypted) return res.status(400).json({error:'Configure o MFA primeiro.'});
  const secret=decryptSensitive(u.rows[0].mfa_secret_encrypted);
  const valid=TOTP.validate({secret,token:s.data.code,window:1})!==null;
  if (!valid) return res.status(400).json({error:'Código MFA incorreto.'});
  await pool.query('UPDATE users SET mfa_enabled=true,updated_at=NOW() WHERE id=$1 AND company_id=$2',[req.user.id,req.user.companyId]);
  await audit(req,'security.mfa_enabled','Autenticação multifator ativada');
  res.json({message:'MFA ativado.'});
}));

settingsRouter.post('/security/mfa/disable', asyncRoute(async (req,res) => {
  const s=z.object({code:z.string().trim().regex(/^\d{6}$/)}).safeParse(req.body);
  if (!s.success) return res.status(400).json({error:'Código MFA inválido.'});
  const u=await pool.query('SELECT mfa_secret_encrypted,mfa_enabled FROM users WHERE id=$1 AND company_id=$2',[req.user.id,req.user.companyId]);
  if (!u.rowCount || !u.rows[0].mfa_enabled) return res.status(400).json({error:'MFA já está desativado.'});
  const secret=decryptSensitive(u.rows[0].mfa_secret_encrypted);
  const valid=TOTP.validate({secret,token:s.data.code,window:1})!==null;
  if (!valid) return res.status(400).json({error:'Código MFA incorreto.'});
  await pool.query('UPDATE users SET mfa_enabled=false,mfa_secret_encrypted=NULL,updated_at=NOW() WHERE id=$1 AND company_id=$2',[req.user.id,req.user.companyId]);
  await audit(req,'security.mfa_disabled','Autenticação multifator desativada');
  res.json({message:'MFA desativado.'});
}));

settingsRouter.get('/security/sessions', asyncRoute(async (req,res) => {
  const r=await pool.query('SELECT id,ip_address,user_agent,active,created_at,expires_at,ended_at FROM user_sessions WHERE company_id=$1 AND user_id=$2 ORDER BY created_at DESC LIMIT 50',[req.user.companyId,req.user.id]); res.json(r.rows);
}));
settingsRouter.post('/security/sessions/end-all', asyncRoute(async (req,res) => {
  await pool.query('UPDATE user_sessions SET active=false,ended_at=NOW() WHERE company_id=$1 AND user_id=$2',[req.user.companyId,req.user.id]);
  await audit(req,'security.sessions_end','Todas as sessões foram encerradas');
  res.json({message:'Todas as sessões foram encerradas.'});
}));

settingsRouter.post('/security/sessions/:id/end', asyncRoute(async (req,res) => {
  const r=await pool.query(
    `UPDATE user_sessions SET active=false,ended_at=NOW()
     WHERE id=$1 AND company_id=$2 AND user_id=$3
     RETURNING id`,
    [req.params.id,req.user.companyId,req.user.id]
  );
  if (!r.rowCount) return res.status(404).json({error:'Sessão não encontrada.'});
  await audit(req,'security.session_end','Uma sessão específica foi encerrada',{table:'user_sessions',id:req.params.id});
  res.json({message:'Sessão encerrada.'});
}));

settingsRouter.get('/security/login-history', asyncRoute(async (req,res) => {
  const r=await pool.query(
    `SELECT id,email,success,ip_address,created_at
     FROM login_attempts
     WHERE company_id=$1 OR company_id IS NULL AND email=(SELECT email FROM users WHERE id=$2 AND company_id=$1)
     ORDER BY created_at DESC LIMIT 200`,
    [req.user.companyId,req.user.id]
  );
  res.json(r.rows);
}));

settingsRouter.post('/security/logout', asyncRoute(async (req,res) => {
  const auth=req.headers.authorization || '';
  const token=auth.startsWith('Bearer ')?auth.slice(7):null;
  if (token) {
    const hash=crypto.createHash('sha256').update(token).digest('hex');
    await pool.query(
      `UPDATE user_sessions SET active=false,ended_at=NOW()
       WHERE company_id=$1 AND user_id=$2 AND token_hash=$3`,
      [req.user.companyId,req.user.id,hash]
    );
  }
  await audit(req,'auth.logout','Logout realizado');
  clearSessionCookies(res);
  res.json({message:'Logout realizado.'});
}));

settingsRouter.get('/permissions', asyncRoute(async (req,res) => {
  if (!await requireAdmin(req,res)) return;
  const modules=['products','customers','sales','branches','users','audit','backups','integrations','appearance','security'];
  const [roles,users]=await Promise.all([
    pool.query(
      `SELECT role,module,permissions FROM role_permissions
       WHERE company_id=$1 AND role IN ('owner','administrator','manager','seller','stock','finance','employee')
       ORDER BY role,module`,
      [req.user.companyId]
    ),
    pool.query(
      `SELECT u.id,u.name,u.email,up.module,up.permissions
       FROM users u LEFT JOIN user_permissions up
       ON up.user_id=u.id AND up.company_id=u.company_id
       WHERE u.company_id=$1 ORDER BY u.name`,
      [req.user.companyId]
    )
  ]);
  res.json({modules,roles:roles.rows,users:users.rows});
}));

settingsRouter.put('/permissions/roles/:role', asyncRoute(async (req,res) => {
  if (!await requireAdmin(req,res)) return;
  const s=z.object({
    module:z.enum(['*','products','customers','sales','branches','users','audit','backups','integrations','appearance','security']),
    permissions:z.object({
      view:z.boolean().optional(),create:z.boolean().optional(),edit:z.boolean().optional(),
      delete:z.boolean().optional(),approve:z.boolean().optional(),export:z.boolean().optional()
    })
  }).safeParse(req.body);
  if (!s.success) return res.status(400).json({error:s.error.issues[0].message});
  const r=await pool.query(
    `INSERT INTO role_permissions(company_id,role,module,permissions)
     VALUES($1,$2,$3,$4)
     ON CONFLICT(company_id,role,module) DO UPDATE
     SET permissions=EXCLUDED.permissions,updated_at=NOW()
     RETURNING role,module,permissions`,
    [req.user.companyId,req.params.role,s.data.module,JSON.stringify(s.data.permissions)]
  );
  await audit(req,'permissions.role_update','Permissões de perfil alteradas',{table:'role_permissions',metadata:{role:req.params.role,module:s.data.module}});
  res.json(r.rows[0]);
}));

settingsRouter.put('/permissions/users/:id', asyncRoute(async (req,res) => {
  if (!await requireAdmin(req,res)) return;
  const s=z.object({
    module:z.enum(['*','products','customers','sales','branches','users','audit','backups','integrations','appearance','security']),
    permissions:z.object({
      view:z.boolean().optional(),create:z.boolean().optional(),edit:z.boolean().optional(),
      delete:z.boolean().optional(),approve:z.boolean().optional(),export:z.boolean().optional()
    })
  }).safeParse(req.body);
  if (!s.success) return res.status(400).json({error:s.error.issues[0].message});
  const target=await pool.query('SELECT id FROM users WHERE id=$1 AND company_id=$2',[req.params.id,req.user.companyId]);
  if (!target.rowCount) return res.status(404).json({error:'Usuário não encontrado.'});
  const r=await pool.query(
    `INSERT INTO user_permissions(user_id,company_id,module,permissions)
     VALUES($1,$2,$3,$4)
     ON CONFLICT(user_id,company_id,module) DO UPDATE
     SET permissions=EXCLUDED.permissions,updated_at=NOW()
     RETURNING user_id,module,permissions`,
    [req.params.id,req.user.companyId,s.data.module,JSON.stringify(s.data.permissions)]
  );
  await audit(req,'permissions.user_update','Permissões individuais alteradas',{table:'user_permissions',affected_id:req.params.id,metadata:{module:s.data.module}});
  res.json(r.rows[0]);
}));

settingsRouter.get('/integrations', asyncRoute(async (req,res) => {
  const r=await pool.query('SELECT id,provider,name,status,config,active,created_at,updated_at FROM integrations WHERE company_id=$1 ORDER BY name',[req.user.companyId]); res.json(r.rows);
}));
settingsRouter.put('/integrations/:provider', asyncRoute(async (req,res) => {
  if (!await requireAdmin(req,res)) return;
  const s=z.object({name:z.string().trim().min(2).max(160),config:z.record(z.string(),z.any()).optional(),credentials:z.record(z.string(),z.string()).optional(),active:z.boolean().optional()}).safeParse(req.body);
  if (!s.success) return res.status(400).json({error:s.error.issues[0].message});
  const d=s.data;
  const key=process.env.INTEGRATION_SECRET_KEY;
  if (!key || key.length < 32) return res.status(503).json({error:'Configure INTEGRATION_SECRET_KEY com pelo menos 32 caracteres no backend antes de salvar credenciais.'});
  let encrypted=null;
  if (d.credentials && Object.keys(d.credentials).length) {
    const iv=crypto.randomBytes(12);
    const cipher=crypto.createCipheriv('aes-256-gcm',crypto.createHash('sha256').update(key).digest(),iv);
    const content=Buffer.concat([cipher.update(JSON.stringify(d.credentials),'utf8'),cipher.final()]);
    encrypted=JSON.stringify({iv:iv.toString('base64'),tag:cipher.getAuthTag().toString('base64'),data:content.toString('base64')});
  }
  const status=encrypted?'configured':'not_configured';
  if(d.active) return res.status(501).json({error:'Este provedor ainda não possui um adaptador de integração ativo. Credenciais são armazenadas, mas a integração não será marcada como operacional.'});
  const r=await pool.query(
    `INSERT INTO integrations(company_id,provider,name,status,config,credentials_encrypted,active)
     VALUES($1,$2,$3,$4,$5,$6,$7)
     ON CONFLICT(company_id,provider) DO UPDATE SET name=EXCLUDED.name,status=EXCLUDED.status,
     config=EXCLUDED.config,credentials_encrypted=COALESCE(EXCLUDED.credentials_encrypted,integrations.credentials_encrypted),
     active=false,updated_at=NOW()
     RETURNING id,provider,name,status,config,active,updated_at`,
    [req.user.companyId,req.params.provider,d.name,status,d.config||{},encrypted,false]
  );
  await audit(req,'integration.update','Configuração de integração atualizada',{table:'integrations',id:r.rows[0].id});
  res.json(r.rows[0]);
}));

settingsRouter.post('/backups', asyncRoute(async (req,res) => {
  if (!await requireAdmin(req,res)) return;
  const record=await pool.query(
    `INSERT INTO backups(company_id,requested_by,status) VALUES($1,$2,'pending') RETURNING id`,
    [req.user.companyId,req.user.id]
  );
  const backupId=record.rows[0].id;
  try {
    const [company,users,branches,products,customers,sales,saleItems,preferences,rolePermissions,userPermissions,integrations,auditRows] = await Promise.all([
      pool.query('SELECT * FROM companies WHERE id=$1',[req.user.companyId]),
      pool.query('SELECT id,name,email,role,department,branch_id,active,blocked,created_at FROM users WHERE company_id=$1',[req.user.companyId]),
      pool.query('SELECT * FROM branches WHERE company_id=$1',[req.user.companyId]),
      pool.query('SELECT * FROM products WHERE company_id=$1',[req.user.companyId]),
      pool.query('SELECT * FROM customers WHERE company_id=$1',[req.user.companyId]),
      pool.query('SELECT * FROM sales WHERE company_id=$1',[req.user.companyId]),
      pool.query('SELECT si.* FROM sale_items si JOIN sales s ON s.id=si.sale_id WHERE s.company_id=$1',[req.user.companyId]),
      pool.query('SELECT * FROM company_preferences WHERE company_id=$1',[req.user.companyId]),
      pool.query('SELECT role,module,permissions FROM role_permissions WHERE company_id=$1',[req.user.companyId]),
      pool.query('SELECT user_id,module,permissions FROM user_permissions WHERE company_id=$1',[req.user.companyId]),
      pool.query('SELECT provider,name,status,config,credentials_encrypted,active FROM integrations WHERE company_id=$1',[req.user.companyId]),
      pool.query('SELECT * FROM audit_logs WHERE company_id=$1 ORDER BY created_at DESC',[req.user.companyId])
    ]);
    const payload={
      format:'sem-nome-backup',version:1,createdAt:new Date().toISOString(),companyId:req.user.companyId,
      data:{company:company.rows,users:users.rows,branches:branches.rows,products:products.rows,
        customers:customers.rows,sales:sales.rows,saleItems:saleItems.rows,preferences:preferences.rows,
        rolePermissions:rolePermissions.rows,userPermissions:userPermissions.rows,
        integrations:integrations.rows,audit:auditRows.rows}
    };
    const content=JSON.stringify(payload,null,2);
    const sha=crypto.createHash('sha256').update(JSON.stringify(payload)).digest('hex');
    const fileName=`backup-${req.user.companyId}-${backupId}.json`;
    await pool.query(
      `UPDATE backups SET status='completed',file_name=$1,file_content=$2,file_size=$3,sha256=$4,completed_at=NOW()
       WHERE id=$5 AND company_id=$6`,
      [fileName,Buffer.from(content,'utf8'),Buffer.byteLength(content,'utf8'),sha,backupId,req.user.companyId]
    );
    await audit(req,'backup.create','Backup exportado e armazenado',{table:'backups',id:backupId});
    res.status(201).json({id:backupId,status:'completed',fileName,fileSize:Buffer.byteLength(content,'utf8'),sha256:sha,createdAt:payload.createdAt});
  } catch (error) {
    await pool.query(`UPDATE backups SET status='failed' WHERE id=$1 AND company_id=$2`,[backupId,req.user.companyId]);
    await audit(req,'backup.create','Falha ao gerar backup',{table:'backups',id:backupId,result:'failure',metadata:{message:error.message}});
    throw error;
  }
}));

settingsRouter.get('/backups', asyncRoute(async (req,res) => {
  if (!await requireAdmin(req,res)) return;
  const r=await pool.query(
    `SELECT id,status,file_name,file_size,sha256,created_at,completed_at
     FROM backups WHERE company_id=$1 ORDER BY created_at DESC`,
    [req.user.companyId]
  );
  res.json(r.rows);
}));

settingsRouter.get('/backups/:id/download', asyncRoute(async (req,res) => {
  if (!await requireAdmin(req,res)) return;
  const r=await pool.query(
    `SELECT file_name,file_content,status,sha256 FROM backups WHERE id=$1 AND company_id=$2`,
    [req.params.id,req.user.companyId]
  );
  if (!r.rowCount || r.rows[0].status!=='completed') return res.status(404).json({error:'Arquivo de backup não disponível.'});
  if (!r.rows[0].file_content) return res.status(404).json({error:'Arquivo de backup não disponível.'});
  let payload;
  try { payload=JSON.parse(r.rows[0].file_content.toString('utf8')); }
  catch { return res.status(500).json({error:'O arquivo de backup armazenado está corrompido.'}); }
  if (crypto.createHash('sha256').update(JSON.stringify(payload)).digest('hex')!==r.rows[0].sha256) {
    return res.status(500).json({error:'A integridade do arquivo de backup não confere.'});
  }
  await audit(req,'backup.download','Arquivo de backup disponibilizado',{table:'backups',id:req.params.id});
  res.setHeader('Content-Type','application/json; charset=utf-8');
  res.setHeader('Content-Disposition',`attachment; filename="${r.rows[0].file_name}"`);
  res.send(r.rows[0].file_content);
}));

settingsRouter.post('/backups/restore', asyncRoute(async (req,res) => {
  if (!await requireAdmin(req,res)) return;
  const s=z.object({
    confirmation:z.literal('RESTAURAR'),
    sha256:z.string().length(64),
    payload:z.object({format:z.literal('sem-nome-backup'),version:z.literal(1),createdAt:z.string().datetime(),companyId:z.string().uuid(),data:z.object({
      company:z.array(z.any()),users:z.array(z.object({id:z.string().uuid(),branch_id:z.string().uuid().nullable().optional()}).passthrough()),
      branches:z.array(z.object({id:z.string().uuid()}).passthrough()),
      products:z.array(z.object({id:z.string().uuid(),branch_id:z.string().uuid().nullable().optional()}).passthrough()),
      customers:z.array(z.object({id:z.string().uuid(),branch_id:z.string().uuid().nullable().optional()}).passthrough()),
      sales:z.array(z.object({id:z.string().uuid(),branch_id:z.string().uuid().nullable().optional(),customer_id:z.string().uuid().nullable().optional(),user_id:z.string().uuid().optional()}).passthrough()),
      saleItems:z.array(z.object({id:z.string().uuid(),sale_id:z.string().uuid(),product_id:z.string().uuid()}).passthrough()).default([]),preferences:z.array(z.any()),
      rolePermissions:z.array(z.any()).default([]),userPermissions:z.array(z.any()).default([]),integrations:z.array(z.any()).default([]),audit:z.array(z.any())
    })})
  }).safeParse(req.body);
  if (!s.success) return res.status(400).json({error:'Confirmação, integridade ou formato do backup inválido.'});
  if (s.data.payload.companyId!==req.user.companyId) return res.status(403).json({error:'O backup pertence a outra empresa.'});
  if (req.user.role!=='owner' && s.data.payload.data.users.some(user=>privilegedUserRoles.has(user.role))) {
    return res.status(403).json({error:'Somente o proprietário pode restaurar contas com perfil administrativo.'});
  }
  const canonical=JSON.stringify(req.body.payload);
  if (crypto.createHash('sha256').update(canonical).digest('hex')!==s.data.sha256) return res.status(400).json({error:'SHA-256 do backup não confere.'});
  const client=await pool.connect();
  try {
    await client.query('BEGIN');
    const d=s.data.payload.data;
    const foreignIds=await Promise.all([
      client.query(
        'SELECT id FROM branches WHERE id=ANY($1::uuid[]) AND company_id<>$2',
        [[...d.branches.map(row=>row.id),...d.users.map(row=>row.branch_id),...d.products.map(row=>row.branch_id),
          ...d.customers.map(row=>row.branch_id),...d.sales.map(row=>row.branch_id)].filter(Boolean),req.user.companyId]
      ),
      client.query(
        'SELECT id FROM products WHERE id=ANY($1::uuid[]) AND company_id<>$2',
        [[...d.products.map(row=>row.id),...d.saleItems.map(row=>row.product_id)],req.user.companyId]
      ),
      client.query(
        'SELECT id FROM customers WHERE id=ANY($1::uuid[]) AND company_id<>$2',
        [[...d.customers.map(row=>row.id),...d.sales.map(row=>row.customer_id)].filter(Boolean),req.user.companyId]
      ),
      client.query(
        'SELECT id FROM sales WHERE id=ANY($1::uuid[]) AND company_id<>$2',
        [[...d.sales.map(row=>row.id),...d.saleItems.map(row=>row.sale_id)],req.user.companyId]
      ),
      client.query(
        'SELECT id FROM users WHERE id=ANY($1::uuid[]) AND company_id<>$2',
        [d.sales.map(row=>row.user_id).filter(Boolean),req.user.companyId]
      ),
      client.query(
        `SELECT si.id FROM sale_items si JOIN sales s ON s.id=si.sale_id
         WHERE si.id=ANY($1::uuid[]) AND s.company_id<>$2`,
        [d.saleItems.map(row=>row.id),req.user.companyId]
      )
    ]);
    if (foreignIds.some(result=>result.rowCount)) {
      await client.query('ROLLBACK');
      return res.status(400).json({error:'O backup contém IDs pertencentes a outra empresa.'});
    }
    for (const company of d.company) {
      await client.query(
        `UPDATE companies SET name=COALESCE($1,name),trading_name=$2,legal_name=$3,tax_id=$4,
         state_registration=$5,address=$6,phone=$7,email=$8,logo_url=$9,responsible_name=$10,
         additional_info=$11,status=COALESCE($12,status) WHERE id=$13`,
        [company.name,company.trading_name,company.legal_name,company.tax_id,company.state_registration,
         company.address,company.phone,company.email,company.logo_url,company.responsible_name,
         company.additional_info,company.status,req.user.companyId]
      );
    }
    for (const branch of d.branches) {
      await client.query(
        `INSERT INTO branches(id,company_id,name,code,address,phone,email,active)
         VALUES($1,$2,$3,$4,$5,$6,$7,$8)
         ON CONFLICT(id) DO UPDATE SET name=EXCLUDED.name,code=EXCLUDED.code,address=EXCLUDED.address,
         phone=EXCLUDED.phone,email=EXCLUDED.email,active=EXCLUDED.active,updated_at=NOW()
         WHERE branches.company_id=EXCLUDED.company_id`,
        [branch.id,req.user.companyId,branch.name,branch.code,branch.address,branch.phone,branch.email,branch.active]
      );
    }
    for (const product of d.products) {
      await client.query(
        `INSERT INTO products(id,company_id,branch_id,name,sku,price,cost,stock,min_stock,active)
         VALUES($1,$2,$3,$4,$5,$6,$7,$8,$9,$10)
         ON CONFLICT(id) DO UPDATE SET name=EXCLUDED.name,sku=EXCLUDED.sku,price=EXCLUDED.price,
         cost=EXCLUDED.cost,stock=EXCLUDED.stock,min_stock=EXCLUDED.min_stock,active=EXCLUDED.active,branch_id=EXCLUDED.branch_id
         WHERE products.company_id=EXCLUDED.company_id`,
        [product.id,req.user.companyId,product.branch_id||null,product.name,product.sku,product.price,product.cost,
         product.stock,product.min_stock,product.active]
      );
    }
    for (const customer of d.customers) {
      await client.query(
        `INSERT INTO customers(id,company_id,branch_id,name,email,phone,active)
         VALUES($1,$2,$3,$4,$5,$6,$7)
         ON CONFLICT(id) DO UPDATE SET name=EXCLUDED.name,email=EXCLUDED.email,phone=EXCLUDED.phone,
         branch_id=EXCLUDED.branch_id,active=EXCLUDED.active
         WHERE customers.company_id=EXCLUDED.company_id`,
        [customer.id,req.user.companyId,customer.branch_id||null,customer.name,customer.email,customer.phone,customer.active!==false]
      );
    }
    for (const user of d.users) {
      await client.query(
        `UPDATE users SET name=$1,role=$2,department=$3,branch_id=$4,active=$5,blocked=$6,updated_at=NOW()
         WHERE id=$7 AND company_id=$8`,
        [user.name,user.role,user.department,user.branch_id||null,user.active,user.blocked,user.id,req.user.companyId]
      );
    }
    for (const sale of d.sales) {
      await client.query(
        `INSERT INTO sales(id,company_id,branch_id,customer_id,user_id,total,status,created_at)
         VALUES($1,$2,$3,$4,$5,$6,$7,$8)
         ON CONFLICT(id) DO UPDATE SET branch_id=EXCLUDED.branch_id,customer_id=EXCLUDED.customer_id,
         total=EXCLUDED.total,status=EXCLUDED.status,created_at=EXCLUDED.created_at
         WHERE sales.company_id=EXCLUDED.company_id`,
        [sale.id,req.user.companyId,sale.branch_id||null,sale.customer_id,sale.user_id,sale.total,sale.status,sale.created_at]
      );
    }
    for (const item of d.saleItems) {
      await client.query(
        `INSERT INTO sale_items(id,sale_id,product_id,product_name,quantity,unit_price,subtotal)
         VALUES($1,$2,$3,$4,$5,$6,$7)
         ON CONFLICT(id) DO UPDATE SET product_id=EXCLUDED.product_id,product_name=EXCLUDED.product_name,
         quantity=EXCLUDED.quantity,unit_price=EXCLUDED.unit_price,subtotal=EXCLUDED.subtotal`,
        [item.id,item.sale_id,item.product_id,item.product_name,item.quantity,item.unit_price,item.subtotal]
      );
    }
    for (const preference of d.preferences) {
      await client.query(
        `INSERT INTO company_preferences(company_id,theme,primary_color,accent_color,display_name,density,menu_preference,logo_url)
         VALUES($1,$2,$3,$4,$5,$6,$7,$8)
         ON CONFLICT(company_id) DO UPDATE SET theme=EXCLUDED.theme,primary_color=EXCLUDED.primary_color,
         accent_color=EXCLUDED.accent_color,display_name=EXCLUDED.display_name,density=EXCLUDED.density,
         menu_preference=EXCLUDED.menu_preference,logo_url=EXCLUDED.logo_url,updated_at=NOW()`,
        [req.user.companyId,preference.theme,preference.primary_color,preference.accent_color,preference.display_name,
         preference.density,preference.menu_preference,preference.logo_url]
      );
    }
    for (const permission of d.rolePermissions) {
      await client.query(
        `INSERT INTO role_permissions(company_id,role,module,permissions) VALUES($1,$2,$3,$4)
         ON CONFLICT(company_id,role,module) DO UPDATE SET permissions=EXCLUDED.permissions,updated_at=NOW()`,
        [req.user.companyId,permission.role,permission.module,permission.permissions]
      );
    }
    for (const permission of d.userPermissions) {
      await client.query(
        `INSERT INTO user_permissions(user_id,company_id,module,permissions)
         SELECT $1,$2,$3,$4 WHERE EXISTS(SELECT 1 FROM users WHERE id=$1 AND company_id=$2)
         ON CONFLICT(user_id,company_id,module) DO UPDATE SET permissions=EXCLUDED.permissions,updated_at=NOW()`,
        [permission.user_id,req.user.companyId,permission.module,permission.permissions]
      );
    }
    for (const integration of d.integrations) {
      await client.query(
        `INSERT INTO integrations(company_id,provider,name,status,config,credentials_encrypted,active)
         VALUES($1,$2,$3,$4,$5,$6,$7)
         ON CONFLICT(company_id,provider) DO UPDATE SET name=EXCLUDED.name,status=EXCLUDED.status,
         config=EXCLUDED.config,credentials_encrypted=EXCLUDED.credentials_encrypted,
         active=EXCLUDED.active,updated_at=NOW()`,
        [req.user.companyId,integration.provider,integration.name,integration.status,integration.config,
         integration.credentials_encrypted,integration.active]
      );
    }
    await client.query('UPDATE user_sessions SET active=false,ended_at=NOW() WHERE company_id=$1',[req.user.companyId]);
    await client.query('COMMIT');
  } catch(error) {
    await client.query('ROLLBACK'); throw error;
  } finally { client.release(); }
  await audit(req,'backup.restore','Backup restaurado com confirmação administrativa',{table:'backups',result:'success',metadata:{companyId:req.user.companyId}});
  res.json({message:'Backup restaurado com sucesso. As sessões existentes foram encerradas.'});
}));

async function requirePlatformAdmin(req,res) {
  const r=await pool.query('SELECT 1 FROM platform_admins WHERE user_id=$1',[req.user.id]);
  if (r.rowCount) return true;
  res.status(403).json({error:'Área exclusiva da administração da plataforma.'});
  return false;
}

async function platformAudit(req,type,description,affectedType=null,affectedId=null,metadata={}) {
  await pool.query(
    `INSERT INTO platform_audit_logs(actor_user_id,operation_type,description,affected_type,affected_id,metadata)
     VALUES($1,$2,$3,$4,$5,$6)`,
    [req.user.id,type,description,affectedType,affectedId,metadata]
  );
}

settingsRouter.get('/platform/companies', asyncRoute(async (req,res) => {
  if (!await requirePlatformAdmin(req,res)) return;
  const r=await pool.query(
    `SELECT c.id,c.name,c.status,c.created_at,p.name AS plan_name,
     (SELECT COUNT(*)::int FROM users u WHERE u.company_id=c.id) AS users_count,
     (SELECT COUNT(*)::int FROM branches b WHERE b.company_id=c.id) AS branches_count
     FROM companies c LEFT JOIN platform_plans p ON p.id=c.plan_id ORDER BY c.created_at DESC`
  );
  res.json(r.rows);
}));

settingsRouter.put('/platform/companies/:id/status', asyncRoute(async (req,res) => {
  if (!await requirePlatformAdmin(req,res)) return;
  const s=z.object({status:z.enum(['active','suspended'])}).safeParse(req.body);
  if (!s.success) return res.status(400).json({error:'Situação inválida.'});
  const r=await pool.query('UPDATE companies SET status=$1 WHERE id=$2 RETURNING id,name,status',[s.data.status,req.params.id]);
  if (!r.rowCount) return res.status(404).json({error:'Empresa não encontrada.'});
  await platformAudit(req,'platform.company_status','Situação da empresa alterada','companies',req.params.id,{status:s.data.status});
  res.json(r.rows[0]);
}));

settingsRouter.get('/platform/plans', asyncRoute(async (req,res) => {
  if (!await requirePlatformAdmin(req,res)) return;
  const r=await pool.query('SELECT * FROM platform_plans ORDER BY name');
  res.json(r.rows);
}));

settingsRouter.post('/platform/plans', asyncRoute(async (req,res) => {
  if (!await requirePlatformAdmin(req,res)) return;
  const s=z.object({name:z.string().trim().min(2).max(80),modules:z.array(z.string()).default([]),maxUsers:z.number().int().positive().nullable().optional(),maxBranches:z.number().int().positive().nullable().optional()}).safeParse(req.body);
  if (!s.success) return res.status(400).json({error:s.error.issues[0].message});
  const d=s.data;
  const r=await pool.query('INSERT INTO platform_plans(name,modules,max_users,max_branches) VALUES($1,$2,$3,$4) RETURNING *',[d.name,JSON.stringify(d.modules),d.maxUsers||null,d.maxBranches||null]);
  await platformAudit(req,'platform.plan_create','Plano da plataforma criado','platform_plans',r.rows[0].id,{name:d.name});
  res.status(201).json(r.rows[0]);
}));

settingsRouter.put('/platform/companies/:id/plan', asyncRoute(async (req,res) => {
  if (!await requirePlatformAdmin(req,res)) return;
  const s=z.object({planId:z.string().uuid().nullable()}).safeParse(req.body);
  if (!s.success) return res.status(400).json({error:'Plano inválido.'});
  if (s.data.planId) {
    const plan=await pool.query('SELECT id FROM platform_plans WHERE id=$1 AND active=true',[s.data.planId]);
    if (!plan.rowCount) return res.status(404).json({error:'Plano não encontrado.'});
  }
  const r=await pool.query(
    'UPDATE companies SET plan_id=$1 WHERE id=$2 RETURNING id,name,plan_id,status',
    [s.data.planId,req.params.id]
  );
  if (!r.rowCount) return res.status(404).json({error:'Empresa não encontrada.'});
  await platformAudit(req,'platform.company_plan','Plano da empresa alterado','companies',req.params.id,{planId:s.data.planId});
  res.json(r.rows[0]);
}));

settingsRouter.put('/platform/plans/:id/modules', asyncRoute(async (req,res) => {
  if (!await requirePlatformAdmin(req,res)) return;
  const s=z.object({modules:z.array(z.string().min(1).max(60)),maxUsers:z.number().int().positive().nullable().optional(),maxBranches:z.number().int().positive().nullable().optional()}).safeParse(req.body);
  if (!s.success) return res.status(400).json({error:s.error.issues[0].message});
  const r=await pool.query(
    `UPDATE platform_plans SET modules=$1,max_users=$2,max_branches=$3
     WHERE id=$4 RETURNING *`,
    [JSON.stringify(s.data.modules),s.data.maxUsers||null,s.data.maxBranches||null,req.params.id]
  );
  if (!r.rowCount) return res.status(404).json({error:'Plano não encontrado.'});
  await platformAudit(req,'platform.plan_modules','Módulos ou limites do plano alterados','platform_plans',req.params.id);
  res.json(r.rows[0]);
}));

settingsRouter.get('/platform/audit', asyncRoute(async (req,res) => {
  if (!await requirePlatformAdmin(req,res)) return;
  const r=await pool.query(
    `SELECT a.*,u.name AS responsible_name,u.email AS responsible_email
     FROM platform_audit_logs a JOIN users u ON u.id=a.actor_user_id
     ORDER BY a.created_at DESC LIMIT 500`
  );
  res.json(r.rows);
}));

settingsRouter.get('/platform/indicators', asyncRoute(async (req,res) => {
  if (!await requirePlatformAdmin(req,res)) return;
  const r=await pool.query(
    `SELECT
       (SELECT COUNT(*)::int FROM companies) AS companies,
       (SELECT COUNT(*)::int FROM companies WHERE status='active') AS active_companies,
       (SELECT COUNT(*)::int FROM users) AS users,
       (SELECT COUNT(*)::int FROM branches) AS branches,
       (SELECT COUNT(*)::int FROM sales) AS sales`
  );
  res.json(r.rows[0]);
}));
