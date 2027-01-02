import test,{after} from 'node:test';
import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import dotenv from 'dotenv';
import { once } from 'node:events';

dotenv.config();
process.env.NODE_ENV='test';
const [{default:app},{pool}]=await Promise.all([
  import('../src/server.js'),
  import('../src/db.js')
]);
const server=app.listen(0);
await once(server,'listening');
const base=`http://127.0.0.1:${server.address().port}/api`;
const suffix=crypto.randomUUID();
const companyIds=[];

async function request(path,options={}) {
  const response=await fetch(base+path,{
    ...options,
    headers:{'Content-Type':'application/json',...(options.headers||{})}
  });
  return {status:response.status,data:await response.json().catch(()=>({}))};
}

test('registration sessions, tenant isolation, and permission denial work end to end',{skip:!process.env.DATABASE_URL},async()=>{
  try {
    const ownerA=await request('/auth/register',{
      method:'POST',
      body:JSON.stringify({
        companyName:`Integration A ${suffix.slice(0,8)}`,
        name:'Test Owner A',
        email:`owner-a-${suffix}@example.test`,
        password:'Strong!Pass12345'
      })
    });
    assert.equal(ownerA.status,201);
    companyIds.push(ownerA.data.company.id);

    const me=await request('/me',{headers:{Authorization:`Bearer ${ownerA.data.token}`}});
    assert.equal(me.status,200);

    const product=await request('/products',{
      method:'POST',
      headers:{Authorization:`Bearer ${ownerA.data.token}`},
      body:JSON.stringify({name:'Tenant isolation test',price:10,stock:2})
    });
    assert.equal(product.status,201);

    const ownerB=await request('/auth/register',{
      method:'POST',
      body:JSON.stringify({
        companyName:`Integration B ${suffix.slice(0,8)}`,
        name:'Test Owner B',
        email:`owner-b-${suffix}@example.test`,
        password:'Strong!Pass12345'
      })
    });
    assert.equal(ownerB.status,201);
    companyIds.push(ownerB.data.company.id);

    const foreignProduct=await request('/products',{
      method:'POST',
      headers:{Authorization:`Bearer ${ownerB.data.token}`},
      body:JSON.stringify({name:'Foreign restore target',price:17,stock:4})
    });
    assert.equal(foreignProduct.status,201);

    const otherTenant=await request('/products',{
      headers:{Authorization:`Bearer ${ownerB.data.token}`}
    });
    assert.equal(otherTenant.status,200);
    assert.equal(otherTenant.data.some(item=>item.id===product.data.id),false);

    const branchA=await request('/settings/branches',{
      method:'POST',
      headers:{Authorization:`Bearer ${ownerA.data.token}`},
      body:JSON.stringify({name:'Branch A'})
    });
    assert.equal(branchA.status,201);
    const branchA2=await request('/settings/branches',{
      method:'POST',
      headers:{Authorization:`Bearer ${ownerA.data.token}`},
      body:JSON.stringify({name:'Branch A2'})
    });
    assert.equal(branchA2.status,201);
    const foreignBranch=await request('/settings/branches',{
      method:'POST',
      headers:{Authorization:`Bearer ${ownerB.data.token}`},
      body:JSON.stringify({name:'Foreign branch'})
    });
    assert.equal(foreignBranch.status,201);
    const foreignBranchProduct=await request('/products',{
      method:'POST',
      headers:{Authorization:`Bearer ${ownerA.data.token}`},
      body:JSON.stringify({name:'Foreign branch product',price:5,branchId:foreignBranch.data.id})
    });
    assert.equal(foreignBranchProduct.status,400);

    const branchProduct=await request('/products',{
      method:'POST',
      headers:{Authorization:`Bearer ${ownerA.data.token}`},
      body:JSON.stringify({name:'Branch stock product',price:5,stock:2,branchId:branchA.data.id})
    });
    assert.equal(branchProduct.status,201);
    const wrongBranchSale=await request('/sales',{
      method:'POST',
      headers:{Authorization:`Bearer ${ownerA.data.token}`},
      body:JSON.stringify({branchId:branchA2.data.id,items:[{productId:branchProduct.data.id,quantity:1}]})
    });
    assert.equal(wrongBranchSale.status,400);
    const sale=await request('/sales',{
      method:'POST',
      headers:{Authorization:`Bearer ${ownerA.data.token}`},
      body:JSON.stringify({branchId:branchA.data.id,items:[{productId:branchProduct.data.id,quantity:1}]})
    });
    assert.equal(sale.status,201);
    const cancellation=await request(`/sales/${sale.data.id}/cancel`,{
      method:'PUT',
      headers:{Authorization:`Bearer ${ownerA.data.token}`}
    });
    assert.equal(cancellation.status,200);

    const seller=await request('/settings/users',{
      method:'POST',
      headers:{Authorization:`Bearer ${ownerA.data.token}`},
      body:JSON.stringify({
        name:'Test Seller',
        email:`seller-${suffix}@example.test`,
        password:'Strong!Pass12345',
        role:'seller'
      })
    });
    assert.equal(seller.status,201);

    const sellerLogin=await request('/auth/login',{
      method:'POST',
      body:JSON.stringify({email:`seller-${suffix}@example.test`,password:'Strong!Pass12345'})
    });
    assert.equal(sellerLogin.status,200);

    const denied=await request('/products',{
      method:'POST',
      headers:{Authorization:`Bearer ${sellerLogin.data.token}`},
      body:JSON.stringify({name:'Forbidden product',price:2})
    });
    assert.equal(denied.status,403);

    const administrator=await request('/settings/users',{
      method:'POST',
      headers:{Authorization:`Bearer ${ownerA.data.token}`},
      body:JSON.stringify({
        name:'Test Administrator',
        email:`administrator-${suffix}@example.test`,
        password:'Strong!Pass12345',
        role:'administrator'
      })
    });
    assert.equal(administrator.status,201);
    const administratorLogin=await request('/auth/login',{
      method:'POST',
      body:JSON.stringify({email:`administrator-${suffix}@example.test`,password:'Strong!Pass12345'})
    });
    assert.equal(administratorLogin.status,200);
    const adminHeaders={Authorization:`Bearer ${administratorLogin.data.token}`};
    const privilegeGrant=await request('/settings/users',{
      method:'POST',
      headers:adminHeaders,
      body:JSON.stringify({
        name:'Escalation Attempt',
        email:`escalation-${suffix}@example.test`,
        password:'Strong!Pass12345',
        role:'administrator'
      })
    });
    assert.equal(privilegeGrant.status,403);
    const ownerPromotion=await request(`/settings/users/${seller.data.id}`,{
      method:'PUT',
      headers:adminHeaders,
      body:JSON.stringify({role:'admin'})
    });
    assert.equal(ownerPromotion.status,403);
    const ownerPasswordReset=await request(`/settings/users/${ownerA.data.user.id}/reset-password`,{
      method:'POST',
      headers:adminHeaders,
      body:JSON.stringify({password:'Changed!Pass12345'})
    });
    assert.equal(ownerPasswordReset.status,403);

    const backup=await request('/settings/backups',{
      method:'POST',
      headers:{Authorization:`Bearer ${ownerA.data.token}`}
    });
    assert.equal(backup.status,201);
    const backupFile=await request(`/settings/backups/${backup.data.id}/download`,{
      headers:{Authorization:`Bearer ${ownerA.data.token}`}
    });
    assert.equal(backupFile.status,200);
    assert.equal(backupFile.data.companyId,ownerA.data.company.id);
    assert.equal('password_hash' in backupFile.data.data.users[0],false);
    const forgedPayload=JSON.parse(JSON.stringify(backupFile.data));
    forgedPayload.data.products.push({
      ...foreignProduct.data,
      name:'Modified through foreign restore',
      company_id:ownerA.data.company.id
    });
    const forgedRestore=await request('/settings/backups/restore',{
      method:'POST',
      headers:{Authorization:`Bearer ${ownerA.data.token}`},
      body:JSON.stringify({
        confirmation:'RESTAURAR',
        sha256:crypto.createHash('sha256').update(JSON.stringify(forgedPayload)).digest('hex'),
        payload:forgedPayload
      })
    });
    assert.equal(forgedRestore.status,400);
    const foreignProductAfterRestore=await request('/products',{
      headers:{Authorization:`Bearer ${ownerB.data.token}`}
    });
    assert.equal(foreignProductAfterRestore.data.find(item=>item.id===foreignProduct.data.id)?.name,'Foreign restore target');
    const restore=await request('/settings/backups/restore',{
      method:'POST',
      headers:{Authorization:`Bearer ${ownerA.data.token}`},
      body:JSON.stringify({confirmation:'RESTAURAR',sha256:backup.data.sha256,payload:backupFile.data})
    });
    assert.equal(restore.status,200,restore.data.error);
    const revoked=await request('/me',{headers:{Authorization:`Bearer ${ownerA.data.token}`}});
    assert.equal(revoked.status,401);
  } finally {
    if(companyIds.length){
      await pool.query('DELETE FROM sale_items WHERE sale_id IN (SELECT id FROM sales WHERE company_id=ANY($1::uuid[]))',[companyIds]);
      await pool.query('DELETE FROM sales WHERE company_id=ANY($1::uuid[])',[companyIds]);
      await pool.query('DELETE FROM products WHERE company_id=ANY($1::uuid[])',[companyIds]);
      await pool.query('DELETE FROM customers WHERE company_id=ANY($1::uuid[])',[companyIds]);
      await pool.query('DELETE FROM login_attempts WHERE company_id=ANY($1::uuid[]) OR email LIKE $2',[companyIds,`%${suffix}%`]);
      await pool.query('DELETE FROM users WHERE company_id=ANY($1::uuid[])',[companyIds]);
      await pool.query('DELETE FROM companies WHERE id=ANY($1::uuid[])',[companyIds]);
    }
  }
});

after(async()=>{
  await new Promise((resolve,reject)=>server.close(error=>error?reject(error):resolve()));
  await pool.end();
});
