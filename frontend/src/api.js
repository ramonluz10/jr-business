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
