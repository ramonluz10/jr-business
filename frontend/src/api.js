const API_ORIGIN = import.meta.env.VITE_API_URL;
const BASE = API_ORIGIN
  ? `${API_ORIGIN.replace(/\/+$/, '')}/api`
  : 'http://localhost:3001/api';
let csrfToken = localStorage.getItem('jr_csrf') || null;
export function getToken(){ return sessionStorage.getItem('jr_access_token'); }
export function setSession(data){
  if(!data.token) throw new Error('A API não retornou o token de acesso.');
  csrfToken = data.csrfToken || null;
  if (csrfToken) localStorage.setItem('jr_csrf',csrfToken);
  else localStorage.removeItem('jr_csrf');
  sessionStorage.setItem('jr_access_token',data.token);
  localStorage.setItem('jr_user',JSON.stringify(data.user));
  localStorage.setItem('jr_company',JSON.stringify(data.company));
}
export function clearSession(){
  csrfToken = null;
  sessionStorage.removeItem('jr_access_token');
  localStorage.removeItem('jr_csrf');
  localStorage.removeItem('jr_user');
  localStorage.removeItem('jr_company');
}
export async function api(path, options={}) {
  const headers={'Content-Type':'application/json',...(options.headers||{})};
  const token=getToken();
  if(token && !path.startsWith('/auth/')) headers.Authorization=`Bearer ${token}`;
  if(csrfToken && ['POST','PUT','PATCH','DELETE'].includes((options.method||'GET').toUpperCase())) {
    headers['X-CSRF-Token']=csrfToken;
  }
  const response=await fetch(`${BASE}${path}`,{...options,headers,credentials:'include'});
  const data=await response.json().catch(()=>({}));
  if(response.status===401 && !path.startsWith('/auth/')) {
    clearSession();
    window.dispatchEvent(new Event('session-expired'));
  }
  if(!response.ok) throw new Error(data.error || 'Não foi possível concluir a operação.');
  return data;
}

export async function downloadApi(path,fileName) {
  const headers={};
  const response=await fetch(`${BASE}${path}`,{headers,credentials:'include'});
  if(!response.ok) {
    const data=await response.json().catch(()=>({}));
    throw new Error(data.error||'Não foi possível baixar o arquivo.');
  }
  const blob=await response.blob();
  const url=URL.createObjectURL(blob);
  const anchor=document.createElement('a');
  anchor.href=url; anchor.download=fileName; document.body.appendChild(anchor); anchor.click(); anchor.remove();
  URL.revokeObjectURL(url);
}
