import jwt from 'jsonwebtoken';
import crypto from 'node:crypto';
import { pool } from './db.js';

export async function authenticate(req, res, next) {
  const header = req.headers.authorization || '';
  const token = header.startsWith('Bearer ') ? header.slice(7) : req.cookies?.jr_session || null;
  if (!token) return res.status(401).json({ error: 'Faça login para continuar.' });
  try {
    const payload = jwt.verify(token, process.env.JWT_SECRET, {
      algorithms: ['HS256'],
      issuer: 'sem-nome',
      audience: 'sem-nome-web'
    });
    req.user = { id: payload.sub, companyId: payload.companyId, role: payload.role, name: payload.name };
    if (!req.user.companyId) throw new Error('Invalid tenant');
    const user=await pool.query(
      `SELECT u.active,u.blocked,u.role,c.status AS company_status
       FROM users u JOIN companies c ON c.id=u.company_id
       WHERE u.id=$1 AND u.company_id=$2`,
      [req.user.id,req.user.companyId]
    );
    if (!user.rowCount || !user.rows[0].active || user.rows[0].blocked || user.rows[0].company_status==='suspended') {
      return res.status(423).json({error:'Conta ou empresa indisponível.'});
    }
    req.user.role=user.rows[0].role;
    const hash=crypto.createHash('sha256').update(token).digest('hex');
    const session=await pool.query(
      `SELECT id FROM user_sessions
       WHERE company_id=$1 AND user_id=$2 AND token_hash=$3 AND active=true AND expires_at>NOW()
       LIMIT 1`,
      [req.user.companyId,req.user.id,hash]
    );
    if (!session.rowCount) return res.status(401).json({error:'Sessão encerrada ou expirada.'});
    next();
  } catch(error) {
    if (error?.code) return next(error);
    return res.status(401).json({ error: 'Sessão inválida ou expirada.' });
  }
}

export function requirePermission(module, action) {
    return async (req,res,next) => {
      if (['owner','administrator','admin'].includes(req.user.role)) return next();
      try {
        const r=await pool.query(
          `SELECT permissions FROM role_permissions
           WHERE company_id=$1 AND role=$2 AND (module=$3 OR module='*')
           ORDER BY CASE WHEN module=$3 THEN 0 ELSE 1 END`,
          [req.user.companyId,req.user.role,module]
        );
        const rolePerm=r.rows[0]?.permissions?.[action]===true;
        const u=await pool.query(
          `SELECT permissions FROM user_permissions WHERE company_id=$1 AND user_id=$2 AND module=$3`,
          [req.user.companyId,req.user.id,module]
        );
        const userPerm=u.rows[0]?.permissions?.[action];
        if (userPerm===true || (userPerm!==false && rolePerm)) return next();
        return res.status(403).json({error:'Você não possui permissão para esta operação.'});
      } catch(error) { next(error); }
    };
}

export function requirePlanModule(module) {
  return async (req,res,next) => {
    try {
      const result=await pool.query(
        `SELECT c.plan_id,p.modules
         FROM companies c LEFT JOIN platform_plans p ON p.id=c.plan_id AND p.active=true
         WHERE c.id=$1`,
        [req.user.companyId]
      );
      if (!result.rowCount) return res.status(403).json({error:'Empresa não disponível.'});
      const { plan_id:planId,modules }=result.rows[0];
      if (!planId || modules?.includes('*') || modules?.includes(module)) return next();
      return res.status(403).json({error:`O módulo ${module} não está incluído no plano desta empresa.`});
    } catch(error) { next(error); }
  };
}
