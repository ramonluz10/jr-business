const API_ORIGIN = import.meta.env.VITE_API_URL;
const BASE = API_ORIGIN
  ? `${API_ORIGIN.replace(/\/+$/, '')}/api`
  : 'http://localhost:3001/api';
export function getToken(){ return localStorage.getItem('jr_token'); }
export function setSession(data){ localStorage.setItem('jr_token',data.token); localStorage.setItem('jr_user',JSON.stringify(data.user)); localStorage.setItem('jr_company',JSON.stringify(data.company)); }
export function clearSession(){ localStorage.removeItem('jr_token'); localStorage.removeItem('jr_user'); localStorage.removeItem('jr_company'); }
export async function api(path, options={}) {
  const headers={'Content-Type':'application/json',...(options.headers||{})};
  if(getToken()) headers.Authorization=`Bearer ${getToken()}`;
  const response=await fetch(`${BASE}${path}`,{...options,headers});
  const data=await response.json().catch(()=>({}));
  if(!response.ok) throw new Error(data.error || 'Não foi possível concluir a operação.');
  return data;
}

export async function downloadApi(path,fileName) {
  const headers={};
  if(getToken()) headers.Authorization=`Bearer ${getToken()}`;
  const response=await fetch(`${BASE}${path}`,{headers});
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
