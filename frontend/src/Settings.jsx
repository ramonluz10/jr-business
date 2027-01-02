import React,{useEffect,useRef,useState} from 'react';
import { Building2,Users,ShieldCheck,Palette,GitBranch,ScrollText,DatabaseBackup,PlugZap,Landmark,Save,Plus,RefreshCcw,X,CalendarDays,ChevronLeft,ChevronRight,Sparkles } from 'lucide-react';
import { api,downloadApi } from './api';

const pad=n=>String(n).padStart(2,'0');
const isoDate=d=>`${d.getFullYear()}-${pad(d.getMonth()+1)}-${pad(d.getDate())}`;
const fromIso=s=>{const [y,m,d]=s.split('-').map(Number);return new Date(y,m-1,d)};
const addDays=(d,n)=>{const r=new Date(d);r.setDate(r.getDate()+n);return r};
const formatDate=s=>s?fromIso(s).toLocaleDateString('pt-BR',{day:'2-digit',month:'short',year:'numeric'}):'Selecionar';

function DateRangePicker({name='period',from='',to='',onChange}) {
 const [open,setOpen]=useState(false),[start,setStart]=useState(from),[end,setEnd]=useState(to);
 const [month,setMonth]=useState(()=>from?fromIso(from):new Date(new Date().getFullYear(),new Date().getMonth(),1));
 const [choosing,setChoosing]=useState('start');
 const ref=useRef(null);
 useEffect(()=>{setStart(from);setEnd(to)},[from,to]);
 useEffect(()=>{
  if(!open)return;
  function close(e){if(ref.current&&!ref.current.contains(e.target))setOpen(false)}
  document.addEventListener('mousedown',close);
  return()=>document.removeEventListener('mousedown',close);
 },[open]);
 function emit(nextStart,nextEnd){setStart(nextStart);setEnd(nextEnd);onChange?.({from:nextStart,to:nextEnd})}
 function selectDate(date){
  const value=isoDate(date);
  if(choosing==='start'||(start&&end)){
   emit(value,'');
   setChoosing('end');
  }else{
   if(start&&value<start){emit(value,start);setChoosing('start')}else{emit(start,value);setChoosing('start');setOpen(false)}
  }
 }
 function preset(days){const today=new Date();const first=days==='month'?new Date(today.getFullYear(),today.getMonth(),1):addDays(today,-(days-1));emit(isoDate(first),isoDate(today));setMonth(new Date(today.getFullYear(),today.getMonth(),1));setChoosing('start')}
 const monthStart=new Date(month.getFullYear(),month.getMonth(),1);
 const gridStart=new Date(monthStart);gridStart.setDate(1-gridStart.getDay());
 const days=Array.from({length:42},(_,i)=>addDays(gridStart,i));
 const isBetween=d=>start&&end&&isoDate(d)>=start&&isoDate(d)<=end;
 const rangeLabel=start?`${formatDate(start)}${end?`  —  ${formatDate(end)}`:'  —  Selecione o fim'}`:'Selecione o período';
 return <div className="date-range-picker" ref={ref}>
  <input type="hidden" name={`${name}From`} value={start?`${start}T00:00:00`:''}/>
  <input type="hidden" name={`${name}To`} value={end?`${end}T23:59:59`:''}/>
  <button type="button" className={`date-range-trigger ${open?'open':''}`} onClick={()=>setOpen(v=>!v)} aria-expanded={open}>
   <span className="date-range-icon"><CalendarDays size={17}/></span>
   <span><small>PERÍODO</small><b>{rangeLabel}</b></span>
   <ChevronRight className="date-range-chevron" size={16}/>
  </button>
  {open&&<div className="date-range-popover">
   <aside className="date-presets">
    <small>ATALHOS</small>
    <button type="button" onClick={()=>preset(1)}>Hoje</button>
    <button type="button" onClick={()=>preset(7)}>Últimos 7 dias</button>
    <button type="button" onClick={()=>preset(30)}>Últimos 30 dias</button>
    <button type="button" onClick={()=>preset('month')}>Este mês</button>
   </aside>
   <div className="date-calendar">
    <div className="date-calendar-head">
     <button type="button" aria-label="Mês anterior" onClick={()=>setMonth(new Date(month.getFullYear(),month.getMonth()-1,1))}><ChevronLeft size={16}/></button>
     <b>{month.toLocaleDateString('pt-BR',{month:'long',year:'numeric'})}</b>
     <button type="button" aria-label="Próximo mês" onClick={()=>setMonth(new Date(month.getFullYear(),month.getMonth()+1,1))}><ChevronRight size={16}/></button>
    </div>
    <div className="date-weekdays">{['D','S','T','Q','Q','S','S'].map((v,i)=><span key={i}>{v}</span>)}</div>
    <div className="date-grid">
     {days.map(d=>{
      const value=isoDate(d),outside=d.getMonth()!=month.getMonth(),selected=value===start||value===end;
      return <button type="button" key={value} className={`${outside?'outside':''} ${selected?'selected':''} ${isBetween(d)?'in-range':''}`} onClick={()=>selectDate(d)}>{d.getDate()}</button>;
     })}
    </div>
    <div className="date-calendar-footer">
     <span>{choosing==='start'?<b>Selecione a data inicial</b>:<b>Selecione a data final</b>}</span>
     <button type="button" onClick={()=>{emit('','');setChoosing('start')}}>Limpar</button>
    </div>
   </div>
  </div>}
 </div>
}

const tabs=[
 ['company','Minha empresa',Building2],['users','Usuários e permissões',Users],['security','Segurança',ShieldCheck],
 ['appearance','Aparência',Palette],['branches','Filiais',GitBranch],['audit','Auditoria',ScrollText],
 ['backups','Backups e dados',DatabaseBackup],['integrations','Integrações',PlugZap],
 ['platform','Administração geral',Landmark]
];

export default function Settings(){
 const [tab,setTab]=useState('company'),[data,setData]=useState(null),[list,setList]=useState([]),[branches,setBranches]=useState([]),[permissions,setPermissions]=useState(null),[permissionUserId,setPermissionUserId]=useState(''),[editingUser,setEditingUser]=useState(null),[editingBranch,setEditingBranch]=useState(null),[busy,setBusy]=useState(false),[msg,setMsg]=useState('');
 async function load(next=tab){setBusy(true);setMsg('');try{
   if(next==='company'||next==='appearance'){setData(await api(next==='company'?'/settings/company':'/settings/preferences'))}
   if(next==='users'){
     const [users,branchRows,permissionRows]=await Promise.all([api('/settings/users'),api('/settings/branches'),api('/settings/permissions')]);
     setList(users);setBranches(branchRows);setPermissions(permissionRows);
   }
   if(next==='branches')setList(await api('/settings/branches'));
   if(next==='audit')setList(await api('/settings/audit'));
   if(next==='security'){
     const [sessions,history,mfa]=await Promise.all([api('/settings/security/sessions'),api('/settings/security/login-history'),api('/settings/security/mfa/status')]);
     setList(sessions);setData({history,mfaEnabled:mfa.enabled});
   }
   if(next==='backups')setList(await api('/settings/backups'));
   if(next==='integrations')setList(await api('/settings/integrations'));
   if(next==='platform'){
     const [companies,plans,indicators,auditRows]=await Promise.all([api('/settings/platform/companies'),api('/settings/platform/plans'),api('/settings/platform/indicators'),api('/settings/platform/audit')]);
     setList(companies);setData({plans,indicators,auditRows});
   }
 }catch(e){setMsg(e.message)}finally{setBusy(false)}}
 useEffect(()=>{load(tab)},[tab]);
 async function submit(path,body,e){e?.preventDefault();setBusy(true);setMsg('');try{const saved=await api(path,{method:'PUT',body:JSON.stringify(body)});if(saved.primary_color||saved.accent_color){document.documentElement.style.setProperty('--primary',saved.primary_color);document.documentElement.style.setProperty('--accent',saved.accent_color);document.documentElement.classList.toggle('light-theme',saved.theme==='light');document.documentElement.dataset.density=saved.density;document.documentElement.dataset.menu=saved.menu_preference;document.documentElement.classList.toggle('collapsed-menu',saved.menu_preference==='collapsed')}if(path==='/settings/company'){const company=JSON.parse(localStorage.getItem('jr_company')||'{}');localStorage.setItem('jr_company',JSON.stringify({...company,name:saved.name}));window.dispatchEvent(new Event('company-updated'))}setMsg('Alterações salvas com sucesso.');await load()}catch(e){setMsg(e.message)}finally{setBusy(false)}}

 function Company(){
  if(!data)return null;
  async function save(e){e.preventDefault();const f=new FormData(e.currentTarget);await submit('/settings/company',{name:f.get('name'),tradingName:f.get('tradingName'),legalName:f.get('legalName'),taxId:f.get('taxId'),stateRegistration:f.get('stateRegistration'),address:f.get('address'),phone:f.get('phone'),email:f.get('email'),logoUrl:f.get('logoUrl'),responsibleName:f.get('responsibleName'),additionalInfo:f.get('additionalInfo')},e)}
  return <form className="settings-form" onSubmit={save}>
   <div className="settings-card-head"><div><h3>Dados da empresa</h3><p>Informações jurídicas, comerciais e de contato</p></div><Save size={19}/></div>
   <div className="form-grid">
    <label>Nome fantasia<input name="name" defaultValue={data.name||''} required/></label>
    <label>Razão social<input name="legalName" defaultValue={data.legal_name||''}/></label>
    <label>CNPJ / Tax ID<input name="taxId" defaultValue={data.tax_id||''}/></label>
    <label>Inscrição estadual<input name="stateRegistration" defaultValue={data.state_registration||''}/></label>
    <label>Nome comercial<input name="tradingName" defaultValue={data.trading_name||''}/></label>
    <label>Responsável<input name="responsibleName" defaultValue={data.responsible_name||''}/></label>
    <label>E-mail comercial<input name="email" type="email" defaultValue={data.email||''}/></label>
    <label>Telefone<input name="phone" defaultValue={data.phone||''}/></label>
    <label className="span-2">Endereço completo<input name="address" defaultValue={data.address||''}/></label>
    <label className="span-2">URL do logotipo<input name="logoUrl" defaultValue={data.logo_url||''} placeholder="https://..."/></label>
    <label className="span-2">Informações adicionais<textarea name="additionalInfo" defaultValue={data.additional_info||''}/></label>
   </div><button className="primary" disabled={busy}>Salvar informações</button>
  </form>
 }
 function UsersPanel(){
  async function create(e){e.preventDefault();const form=e.currentTarget;const f=new FormData(form);try{await api('/settings/users',{method:'POST',body:JSON.stringify({name:f.get('name'),email:f.get('email'),password:f.get('password'),role:f.get('role'),department:f.get('department'),branchId:f.get('branchId')||null})});setMsg('Usuário criado.');form.reset();await load('users')}catch(e){setMsg(e.message)}}
  async function toggle(u){try{await api(`/settings/users/${u.id}`,{method:'PUT',body:JSON.stringify({active:!u.active})});await load('users')}catch(e){setMsg(e.message)}}
  async function block(u){try{await api(`/settings/users/${u.id}`,{method:'PUT',body:JSON.stringify({blocked:!u.blocked})});await load('users')}catch(e){setMsg(e.message)}}
  async function updateUser(e){e.preventDefault();const f=new FormData(e.currentTarget);try{await api(`/settings/users/${editingUser.id}`,{method:'PUT',body:JSON.stringify({name:f.get('name'),role:f.get('role'),department:f.get('department'),branchId:f.get('branchId')||null})});setEditingUser(null);setMsg('Usuário atualizado.');await load('users')}catch(e){setMsg(e.message)}}
  async function resetPassword(u){const password=window.prompt('Informe a nova senha temporária (mínimo 10 caracteres, com maiúscula, minúscula, número e símbolo):');if(!password)return;try{await api(`/settings/users/${u.id}/reset-password`,{method:'POST',body:JSON.stringify({password})});setMsg('Senha redefinida e sessões encerradas.')}catch(e){setMsg(e.message)}}
  async function saveRole(e){e.preventDefault();const f=new FormData(e.currentTarget);const permissions={view:f.has('view'),create:f.has('create'),edit:f.has('edit'),delete:f.has('delete'),approve:f.has('approve'),export:f.has('export')};try{await api(`/settings/permissions/roles/${f.get('role')}`,{method:'PUT',body:JSON.stringify({module:f.get('module'),permissions})});setMsg('Permissões do perfil atualizadas.');await load('users')}catch(e){setMsg(e.message)}}
  async function saveUserPermissions(e){e.preventDefault();const f=new FormData(e.currentTarget);const permissions={view:f.has('view'),create:f.has('create'),edit:f.has('edit'),delete:f.has('delete'),approve:f.has('approve'),export:f.has('export')};try{await api(`/settings/permissions/users/${f.get('userId')}`,{method:'PUT',body:JSON.stringify({module:f.get('module'),permissions})});setMsg('Permissões individuais atualizadas.');await load('users')}catch(e){setMsg(e.message)}}
  return <><form className="settings-form" onSubmit={create}><div className="settings-card-head"><div><h3>Novo usuário</h3><p>Cadastro com cargo e departamento</p></div><Plus size={19}/></div><div className="form-grid">
   <label>Nome<input name="name" required/></label><label>E-mail<input name="email" type="email" required/></label>
   <label>Senha temporária<input name="password" type="password" minLength="10" required/></label>
   <label>Cargo<select name="role"><option value="administrator">Administrador</option><option value="manager">Gerente</option><option value="seller">Vendedor</option><option value="stock">Estoquista</option><option value="finance">Financeiro</option><option value="employee">Funcionário</option></select></label>
   <label>Departamento<input name="department"/></label><label>Filial<select name="branchId"><option value="">Sem filial</option>{branches.map(b=><option key={b.id} value={b.id}>{b.name}</option>)}</select></label>
  </div><button className="primary" disabled={busy}>Cadastrar usuário</button></form>
  <div className="settings-table"><table><thead><tr><th>USUÁRIO</th><th>CARGO</th><th>DEPARTAMENTO</th><th>SITUAÇÃO</th><th>AÇÕES</th></tr></thead><tbody>{(Array.isArray(list)?list:[]).map(u=><tr key={u.id}><td><b>{u.name}</b><small>{u.email}</small></td><td>{u.role}</td><td>{u.department||'—'}</td><td><span className={`pill ${u.active&&!u.blocked?'pill-ok':'pill-warn'}`}>{u.blocked?'Bloqueado':u.active?'Ativo':'Inativo'}</span></td><td><button className="row-action" onClick={()=>setEditingUser(u)}>Editar</button>{' '}<button className="row-action" onClick={()=>toggle(u)}>{u.active?'Desativar':'Ativar'}</button>{' '}<button className="row-action" onClick={()=>block(u)}>{u.blocked?'Desbloquear':'Bloquear'}</button>{' '}<button className="row-action" onClick={()=>resetPassword(u)}>Redefinir senha</button></td></tr>)}</tbody></table></div>
  {editingUser&&<form className="settings-form" onSubmit={updateUser}><div className="settings-card-head"><div><h3>Editando {editingUser.name}</h3><p>Dados e associação organizacional</p></div><button type="button" className="secondary" onClick={()=>setEditingUser(null)}>Cancelar</button></div><div className="form-grid">
   <label>Nome<input name="name" defaultValue={editingUser.name} required/></label>
   <label>Cargo<select name="role" defaultValue={editingUser.role}><option value="administrator">Administrador</option><option value="manager">Gerente</option><option value="seller">Vendedor</option><option value="stock">Estoquista</option><option value="finance">Financeiro</option><option value="employee">Funcionário</option><option value={editingUser.role}>{editingUser.role}</option></select></label>
   <label>Departamento<input name="department" defaultValue={editingUser.department||''}/></label>
   <label>Filial<select name="branchId" defaultValue={editingUser.branch_id||''}><option value="">Sem filial</option>{branches.map(b=><option key={b.id} value={b.id}>{b.name}</option>)}</select></label>
  </div><button className="primary">Salvar usuário</button></form>}
  <form className="settings-form" onSubmit={saveRole}><div className="settings-card-head"><div><h3>Permissões por perfil</h3><p>Controle servidor de visualização, cadastro, edição, exclusão, aprovação e exportação</p></div><ShieldCheck size={19}/></div><div className="form-grid">
   <label>Perfil<select name="role"><option value="administrator">Administrador</option><option value="manager">Gerente</option><option value="seller">Vendedor</option><option value="stock">Estoquista</option><option value="finance">Financeiro</option><option value="employee">Funcionário</option></select></label>
   <label>Módulo<select name="module">{(permissions?.modules||['*','products','customers','sales','branches','users','audit','backups','integrations','appearance','security']).map(m=><option key={m} value={m}>{m==='*'?'Todos os módulos':m}</option>)}</select></label>
  </div><div className="permission-checks">{['view','create','edit','delete','approve','export'].map(p=><label key={p}><input type="checkbox" name={p}/> {p==='view'?'Visualização':p==='create'?'Cadastro':p==='edit'?'Edição':p==='delete'?'Exclusão':p==='approve'?'Aprovação':'Exportação'}</label>)}</div><button className="primary">Salvar permissões</button></form>
  <form className="settings-form" onSubmit={saveUserPermissions}><div className="settings-card-head"><div><h3>Exceções individuais</h3><p>Permissões específicas para um usuário nesta empresa</p></div><Users size={19}/></div><div className="form-grid">
   <label>Usuário<select name="userId" value={permissionUserId} onChange={e=>setPermissionUserId(e.target.value)} required><option value="">Selecione</option>{list.map(u=><option key={u.id} value={u.id}>{u.name} · {u.email}</option>)}</select></label>
   <label>Módulo<select name="module">{(permissions?.modules||[]).filter(m=>m!=='*').map(m=><option key={m} value={m}>{m}</option>)}</select></label>
  </div><div className="permission-checks">{['view','create','edit','delete','approve','export'].map(p=><label key={p}><input type="checkbox" name={p}/> {p==='view'?'Visualização':p==='create'?'Cadastro':p==='edit'?'Edição':p==='delete'?'Exclusão':p==='approve'?'Aprovação':'Exportação'}</label>)}</div><button className="primary">Salvar exceções do usuário</button></form></>
 }
 function Appearance(){
  if(!data)return null;
  async function save(e){e.preventDefault();const f=new FormData(e.currentTarget);await submit('/settings/preferences',{theme:f.get('theme'),primaryColor:f.get('primaryColor'),accentColor:f.get('accentColor'),displayName:f.get('displayName'),density:f.get('density'),menuPreference:f.get('menuPreference'),logoUrl:f.get('logoUrl')},e)}
  return <form className="settings-form" onSubmit={save}><div className="settings-card-head"><div><h3>Personalização</h3><p>Preferências exclusivas desta empresa</p></div><Palette size={19}/></div><div className="form-grid">
   <label>Tema<select name="theme" defaultValue={data.theme||'dark'}><option value="dark">Escuro</option><option value="light">Claro</option></select></label>
   <label>Nome exibido<input name="displayName" defaultValue={data.display_name||''}/></label>
   <label>Cor principal<input name="primaryColor" type="color" defaultValue={data.primary_color||'#168bd8'}/></label>
   <label>Cor de destaque<input name="accentColor" type="color" defaultValue={data.accent_color||'#29a8ff'}/></label>
   <label>Densidade<select name="density" defaultValue={data.density||'comfortable'}><option value="compact">Compacta</option><option value="comfortable">Confortável</option><option value="spacious">Espaçosa</option></select></label>
   <label>Menu<select name="menuPreference" defaultValue={data.menu_preference||'expanded'}><option value="expanded">Expandido</option><option value="collapsed">Recolhido</option></select></label>
   <label className="span-2">Logotipo<input name="logoUrl" defaultValue={data.logo_url||''}/></label>
  </div><button className="primary" disabled={busy}>Aplicar personalização</button></form>
 }
 function Security(){
  async function change(e){e.preventDefault();const f=new FormData(e.currentTarget);try{await api('/settings/security/change-password',{method:'POST',body:JSON.stringify({currentPassword:f.get('currentPassword'),newPassword:f.get('newPassword')})});setMsg('Senha alterada. Faça login novamente.')}catch(e){setMsg(e.message)}}
  async function setupMfa(){try{const setup=await api('/settings/security/mfa/setup',{method:'POST'});setData({...data,mfaSetup:setup});setMsg('MFA configurado. Leia o QR code ou use a chave secreta no autenticador e informe o código de 6 dígitos.')}catch(e){setMsg(e.message)}}
  async function enableMfa(e){e.preventDefault();const f=new FormData(e.currentTarget);try{await api('/settings/security/mfa/enable',{method:'POST',body:JSON.stringify({code:f.get('code')})});setData({...data,mfaSetup:null,mfaEnabled:true});setMsg('MFA ativado com sucesso.')}catch(e){setMsg(e.message)}}
  async function disableMfa(e){e.preventDefault();const f=new FormData(e.currentTarget);try{await api('/settings/security/mfa/disable',{method:'POST',body:JSON.stringify({code:f.get('code')})});setData({...data,mfaSetup:null,mfaEnabled:false});setMsg('MFA desativado.')}catch(e){setMsg(e.message)}}
  async function endAll(){try{await api('/settings/security/sessions/end-all',{method:'POST'});setMsg('Sessões encerradas.');await load('security')}catch(e){setMsg(e.message)}}
  async function endOne(id){try{await api(`/settings/security/sessions/${id}/end`,{method:'POST'});await load('security')}catch(e){setMsg(e.message)}}
  return <><form className="settings-form" onSubmit={change}><div className="settings-card-head"><div><h3>Alterar senha</h3><p>Use uma senha forte e única</p></div><ShieldCheck size={19}/></div><div className="form-grid">
   <label>Senha atual<input name="currentPassword" type="password" required/></label><label>Nova senha<input name="newPassword" type="password" minLength="10" required/></label>
  </div><button className="primary">Alterar senha</button></form>
  <div className="settings-card">
   <div className="settings-card-head"><div><h3>Autenticação multifator (MFA)</h3><p>Proteja o acesso com um código temporário do autenticador</p></div><ShieldCheck size={19}/></div>
   {!data?.mfaEnabled&&<><button className="secondary" type="button" onClick={setupMfa}>Configurar MFA</button>{data?.mfaSetup&&<div className="form-grid" style={{marginTop:'16px'}}>
    <label>Chave secreta<input readOnly value={data.mfaSetup.secret}/></label>
    <label>URI do autenticador<input readOnly value={data.mfaSetup.uri}/></label>
   </div>}{data?.mfaSetup&&<form className="form-grid" onSubmit={enableMfa} style={{marginTop:'16px'}}>
    <label>Código de 6 dígitos<input name="code" inputMode="numeric" pattern="[0-9]{6}" maxLength="6" required/></label>
    <button className="primary" type="submit">Ativar MFA</button>
   </form>}</>}
   {data?.mfaEnabled&&<form className="form-grid" onSubmit={disableMfa}>
    <label>Código atual<input name="code" inputMode="numeric" pattern="[0-9]{6}" maxLength="6" required/></label>
    <button className="secondary" type="submit">Desativar MFA</button>
   </form>}
  </div>
  <div className="settings-card sessions"><div className="settings-card-head"><div><h3>Sessões ativas</h3><p>{list.length||0} registros recentes</p></div><button className="secondary" onClick={endAll}>Encerrar todas</button></div>{list.map(s=><div className="session-row" key={s.id}><div><b>{s.ip_address||'IP não identificado'}</b><small>{s.user_agent||'Navegador desconhecido'}</small></div>{s.active?<button className="row-action" onClick={()=>endOne(s.id)}>Encerrar</button>:<span className="pill-warn">Encerrada</span>}</div>)}</div>  <div className="settings-card sessions"><div className="settings-card-head"><div><h3>Histórico de acessos</h3><p>Tentativas realizadas nesta conta</p></div></div>{(Array.isArray(data?.history)?data.history:[]).map(a=><div className="session-row" key={a.id}><div><b>{a.email}</b><small>{new Date(a.created_at).toLocaleString('pt-BR')} · {a.ip_address||'IP não identificado'}</small></div><span className={a.success?'live':'pill-warn'}>{a.success?'Sucesso':'Falha'}</span></div>)}</div></>
 }
 function Branches(){
  async function create(e){e.preventDefault();const form=e.currentTarget;const f=new FormData(form);const body=JSON.stringify({name:f.get('name'),code:f.get('code'),address:f.get('address'),phone:f.get('phone'),email:f.get('email')});try{await api(editingBranch?`/settings/branches/${editingBranch.id}`:'/settings/branches',{method:editingBranch?'PUT':'POST',body});form.reset();setEditingBranch(null);setMsg(editingBranch?'Filial atualizada.':'Filial cadastrada.');await load('branches')}catch(e){setMsg(e.message)}}
  async function toggle(b){try{await api(`/settings/branches/${b.id}`,{method:'PUT',body:JSON.stringify({active:!b.active})});await load('branches')}catch(e){setMsg(e.message)}}
  return <><form key={editingBranch?.id||'new-branch'} className="settings-form" onSubmit={create}><div className="settings-card-head"><div><h3>{editingBranch?`Editar ${editingBranch.name}`:'Nova filial'}</h3><p>Unidade vinculada a esta empresa</p></div><Plus size={19}/></div><div className="form-grid">
   <label>Nome<input name="name" defaultValue={editingBranch?.name||''} required/></label><label>Código<input name="code" defaultValue={editingBranch?.code||''}/></label><label>Telefone<input name="phone" defaultValue={editingBranch?.phone||''}/></label><label>E-mail<input name="email" type="email" defaultValue={editingBranch?.email||''}/></label><label className="span-2">Endereço<input name="address" defaultValue={editingBranch?.address||''}/></label>
  </div><button className="primary">{editingBranch?'Salvar alterações':'Cadastrar filial'}</button>{editingBranch&&<button type="button" className="secondary" onClick={()=>setEditingBranch(null)}>Cancelar edição</button>}</form><div className="branch-grid">{list.map(b=><div className="branch-card" key={b.id}><Building2/><div><h3>{b.name}</h3><p>{b.address||'Endereço não informado'}</p></div><span className={`pill ${b.active?'pill-ok':'pill-warn'}`}>{b.active?'Ativa':'Inativa'}</span><button className="row-action" onClick={()=>setEditingBranch(b)}>Editar</button><button className="row-action" onClick={()=>toggle(b)}>{b.active?'Desativar':'Ativar'}</button></div>)}</div></>
 }
 function Audit(){
  const [range,setRange]=useState({from:'',to:''});
  async function filter(e){e.preventDefault();const f=new FormData(e.currentTarget);const query=new URLSearchParams();if(f.get('periodFrom'))query.set('from',new Date(f.get('periodFrom')).toISOString());if(f.get('periodTo'))query.set('to',new Date(f.get('periodTo')).toISOString());if(f.get('type'))query.set('type',f.get('type'));try{setList(await api(`/settings/audit?${query.toString()}`))}catch(e){setMsg(e.message)}}
  return <><form className="settings-form audit-filter" onSubmit={filter}><div className="settings-card-head"><div><h3>Filtros de auditoria</h3><p>Pesquisa por período e tipo de atividade</p></div><ScrollText size={19}/></div><div className="audit-filter-grid"><DateRangePicker name="period" from={range.from} to={range.to} onChange={setRange}/><label>Tipo de atividade<input name="type" placeholder="Ex.: product.create, auth.login"/></label></div><button className="primary">Pesquisar histórico</button></form><div className="settings-table"><table><thead><tr><th>DATA</th><th>OPERAÇÃO</th><th>USUÁRIO</th><th>DESCRIÇÃO</th><th>RESULTADO</th></tr></thead><tbody>{list.map(a=><tr key={a.id}><td>{new Date(a.created_at).toLocaleString('pt-BR')}</td><td>{a.operation_type}</td><td>{a.user_name||'Sistema'}</td><td>{a.description}</td><td><span className={`pill ${a.result==='success'?'pill-ok':'pill-warn'}`}>{a.result}</span></td></tr>)}</tbody></table></div></>}
 function Backups(){
  async function create(){try{const r=await api('/settings/backups',{method:'POST'});setMsg(`Backup concluído: ${r.fileName}`);await load('backups')}catch(e){setMsg(e.message)}}
  async function download(b){try{await downloadApi(`/settings/backups/${b.id}/download`,b.file_name)}catch(e){setMsg(e.message)}}
  async function restore(e){const file=e.target.files?.[0];if(!file)return;try{
    const payload=JSON.parse(await file.text());
    const confirmation=window.prompt('Digite RESTAURAR para confirmar a restauração deste arquivo.');
    if(confirmation!=='RESTAURAR')return;
    const bytes=new TextEncoder().encode(JSON.stringify(payload));
    const digest=await window.crypto.subtle.digest('SHA-256',bytes);
    const sha=Array.from(new Uint8Array(digest)).map(v=>v.toString(16).padStart(2,'0')).join('');
    const result=await api('/settings/backups/restore',{method:'POST',body:JSON.stringify({confirmation:'RESTAURAR',sha256:sha,payload})});
    setMsg(result.message);
  }catch(err){setMsg(err.message||'Arquivo de backup inválido.')}}
  return <><div className="settings-card-head standalone"><div><h3>Exportação segura</h3><p>Os arquivos são confirmados e armazenados antes de aparecer como concluídos</p></div><button className="primary" onClick={create} disabled={busy}>Solicitar backup</button></div><div className="settings-card sessions"><div className="settings-card-head"><div><h3>Restaurar backup</h3><p>Validação de integridade e confirmação administrativa obrigatórias</p></div></div><input type="file" accept=".json,application/json" onChange={restore}/></div><div className="settings-table"><table><thead><tr><th>DATA</th><th>ARQUIVO</th><th>TAMANHO</th><th>SITUAÇÃO</th><th/></tr></thead><tbody>{list.map(b=><tr key={b.id}><td>{new Date(b.created_at).toLocaleString('pt-BR')}</td><td>{b.file_name||'—'}</td><td>{b.file_size?`${Math.ceil(b.file_size/1024)} KB`:'—'}</td><td><span className={`pill ${b.status==='completed'?'pill-ok':'pill-warn'}`}>{b.status}</span></td><td>{b.status==='completed'&&<button className="row-action" onClick={()=>download(b)}>Baixar</button>}</td></tr>)}</tbody></table></div></>
 }
 function Integrations(){
  async function toggleProvider(provider){const raw=window.prompt('Informe credenciais no formato JSON (deixe vazio se ainda não tiver credenciais):','{}');if(raw===null)return;let credentials={};try{credentials=JSON.parse(raw||'{}')}catch{return setMsg('Formato de credenciais inválido.')};try{await api(`/settings/integrations/${provider}`,{method:'PUT',body:JSON.stringify({name:provider==='whatsapp'?'WhatsApp':provider==='payment'?'Pagamentos':provider==='email'?'E-mail':provider==='fiscal'?'Emissão fiscal':'Plataforma externa',active:false,config:{},credentials})});setMsg(Object.keys(credentials).length?'Credenciais guardadas; integração aguarda adaptador e validação do provedor.':'Integração registrada como não configurada.');await load('integrations')}catch(e){setMsg(e.message)}}
  const providers=[['payment','Pagamentos'],['whatsapp','WhatsApp'],['email','E-mail'],['fiscal','Emissão fiscal'],['webhook','Webhooks'],['external','APIs externas']];
  return <div className="integration-grid">{providers.map(([id,name])=>{const c=list.find(i=>i.provider===id);return <div className="integration-card" key={id}><div className="integration-icon"><PlugZap/></div><div><h3>{name}</h3><p>{c?.active?'Ativa':c?.status==='configured'?'Credenciais salvas · aguardando adaptador':'Não configurada'}</p></div><button className="secondary" onClick={()=>toggleProvider(id)}>{c?'Editar credenciais':'Configurar'}</button></div>})}</div>
 }
 function Platform(){
  async function toggleCompany(c){try{await api(`/settings/platform/companies/${c.id}/status`,{method:'PUT',body:JSON.stringify({status:c.status==='active'?'suspended':'active'})});await load('platform')}catch(e){setMsg(e.message)}}
  async function assignPlan(c,planId){try{await api(`/settings/platform/companies/${c.id}/plan`,{method:'PUT',body:JSON.stringify({planId:planId||null})});await load('platform')}catch(e){setMsg(e.message)}}
  async function createPlan(e){e.preventDefault();const f=new FormData(e.currentTarget);try{await api('/settings/platform/plans',{method:'POST',body:JSON.stringify({name:f.get('name'),modules:(f.get('modules')||'').split(',').map(v=>v.trim()).filter(Boolean),maxUsers:f.get('maxUsers')?Number(f.get('maxUsers')):null,maxBranches:f.get('maxBranches')?Number(f.get('maxBranches')):null})});e.currentTarget.reset();await load('platform');setMsg('Plano criado.')}catch(e){setMsg(e.message)}}
  const indicators=data?.indicators||{};
  return <><div className="platform-banner"><Landmark/><div><h3>Administração da plataforma</h3><p>Acesso reservado exclusivamente a administradores cadastrados na tabela de plataforma.</p></div></div>
  <div className="stats-grid platform-indicators"><div className="stat-card"><span>Empresas</span><strong>{indicators.companies||0}</strong></div><div className="stat-card"><span>Ativas</span><strong>{indicators.active_companies||0}</strong></div><div className="stat-card"><span>Usuários</span><strong>{indicators.users||0}</strong></div><div className="stat-card"><span>Filiais</span><strong>{indicators.branches||0}</strong></div></div>
  <form className="settings-form" onSubmit={createPlan}><div className="settings-card-head"><div><h3>Novo plano</h3><p>Módulos e limites disponíveis por assinatura</p></div><Plus size={19}/></div><div className="form-grid"><label>Nome do plano<input name="name" required/></label><label>Módulos (separados por vírgula)<input name="modules" placeholder="dashboard,produtos,vendas"/></label><label>Máximo de usuários<input name="maxUsers" type="number" min="1"/></label><label>Máximo de filiais<input name="maxBranches" type="number" min="1"/></label></div><button className="primary">Criar plano</button></form>
  <div className="settings-table" style={{marginTop:14}}><table><thead><tr><th>EMPRESA</th><th>PLANO</th><th>USUÁRIOS</th><th>FILIAIS</th><th>SITUAÇÃO</th><th>AÇÃO</th></tr></thead><tbody>{list.map(c=><tr key={c.id}><td><b>{c.name}</b></td><td><select className="compact-select" defaultValue={(data?.plans||[]).find(p=>p.name===c.plan_name)?.id||''} onChange={e=>assignPlan(c,e.target.value||null)}><option value="">Sem plano</option>{(data?.plans||[]).map(p=><option key={p.id} value={p.id}>{p.name}</option>)}</select></td><td>{c.users_count}</td><td>{c.branches_count}</td><td><span className={`pill ${c.status==='active'?'pill-ok':'pill-warn'}`}>{c.status}</span></td><td><button className="row-action" onClick={()=>toggleCompany(c)}>{c.status==='active'?'Suspender':'Ativar'}</button></td></tr>)}</tbody></table></div>
  <div className="settings-table" style={{marginTop:14}}><table><thead><tr><th>DATA</th><th>ADMINISTRADOR</th><th>OPERAÇÃO</th><th>DETALHES</th></tr></thead><tbody>{(data?.auditRows||[]).map(a=><tr key={a.id}><td>{new Date(a.created_at).toLocaleString('pt-BR')}</td><td>{a.responsible_name||a.responsible_email}</td><td>{a.operation_type}</td><td>{a.description} · {a.affected_type||''} {a.affected_id||''}</td></tr>)}</tbody></table></div></>}

 const render=tab==='company'?<Company/>:tab==='users'?<UsersPanel/>:tab==='appearance'?<Appearance/>:tab==='security'?<Security/>:tab==='branches'?<Branches/>:tab==='audit'?<Audit/>:tab==='backups'?<Backups/>:tab==='integrations'?<Integrations/>:<Platform/>;
 const activeTab=tabs.find(([id])=>id===tab)||tabs[0];
 const ActiveIcon=activeTab[2];
 return <div className="settings-shell">
  <header className="settings-hero">
   <div className="settings-hero-mark"><Sparkles size={19}/></div>
   <div className="settings-hero-copy"><span>WORKSPACE / CONTROLE DO AMBIENTE</span><h2>Configurações</h2><p>Personalize, proteja e administre sua operação em um só lugar.</p></div>
   <div className="settings-hero-status"><i/> CENTRAL DE CONTROLE</div>
  </header>
  <aside className="settings-menu" aria-label="Seções de configuração">
   {tabs.map(([id,label,Icon])=><button key={id} className={tab===id?'active':''} onClick={()=>setTab(id)} aria-current={tab===id?'page':undefined} title={label}><Icon size={17}/><span>{label}</span>{tab===id&&<i/>}</button>)}
  </aside>
  <section className="settings-work">
   <div className="settings-section-title"><div className="settings-section-icon"><ActiveIcon size={18}/></div><div><span>CONFIGURAÇÃO ATUAL</span><h3>{activeTab[1]}</h3></div></div>
   {busy&&<div className="settings-loading">Carregando...</div>}{msg&&<div className="settings-message">{msg}<button onClick={()=>setMsg('')}><X size={14}/></button></div>}{render}
  </section>
 </div>
}
