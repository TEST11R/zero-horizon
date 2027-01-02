'use strict';
// Signed observations are historical data after their freshness deadline.
// This helper does not fetch, poll, or grant any execution permission.
function observationDeadline(view){
 const sample=view?.observation,server=view?.server;
 if(!server||!sample||!Number.isSafeInteger(sample.observed_at)||sample.observed_at<=0||!Number.isSafeInteger(view.visibility_expires))return null;
 const ends=[sample.observed_at+120,view.visibility_expires];
 if(server.expires_at!=null){if(!Number.isSafeInteger(server.expires_at))return null;ends.push(server.expires_at);}
 if(!ends.every(Number.isSafeInteger))return null;
 return Math.min(...ends);
}
function freshObservation(view,now=Date.now()/1000){
 const end=observationDeadline(view);
 return end!==null&&Number.isFinite(now)&&view.observation.observed_at<=now+5&&now<end;
}
const el=id=>document.getElementById(id);
const node=(tag,text,cls)=>{const e=document.createElement(tag);if(text!==undefined)e.textContent=String(text);if(cls)e.className=cls;return e;};
let gen=0, invGen=0, workGen=0, shipId=null, inventoryData=null, jobData=[], selected=null, selectedType='all';
let generatedCommand='';
let disposeFileManager=null;
let consoleDispose=null,consoleEpoch=0,consoleAbort=null;
function clearConsole(){consoleEpoch++;consoleAbort?.abort();consoleAbort=null;consoleDispose?.();consoleDispose=null;const h=el('native-console');if(h){h.hidden=true;h.replaceChildren();}}
function showConsole(view){
 const host=el('native-console');if(!host)return;host.hidden=false;
 const open=node('button','Connect xterm','primary');open.type='button';host.append(open);
 open.addEventListener('click',async()=>{
  const seq=++consoleEpoch,controller=new AbortController();consoleAbort=controller;open.disabled=true;host.replaceChildren(node('p','Opening an authorized terminal…','meta'));
  try{const {connectConsole}=await import('/v4/console-assets/terminal-client.mjs');
   if(seq!==consoleEpoch||workspaceData!==view||tab!=='terminal')return;
   const dispose=await connectConsole(host,view,el('grant').value,controller.signal);
   if(seq!==consoleEpoch||workspaceData!==view||tab!=='terminal'){dispose?.();return;}
   consoleDispose=dispose;
  }catch(e){if(seq===consoleEpoch)host.replaceChildren(node('p','Terminal connection failed. Re-select the server to open a new session.','error'));}
 });
}

function clearFileManager(){clearConsole();if(disposeFileManager){disposeFileManager();disposeFileManager=null;}el('file-manager').hidden=true;document.body.classList.remove('file-workspace');}
let workspaceRequest=null,inventoryRequest=null,refreshRequest=null,jobsRequest=null;
let observationTimer=null;
let expiryTimer=null,page='bridge',menu=null,workspaceData=null,tab='overview';
const uuid=v=>typeof v==='string'&&/^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i.test(v);
const date=v=>v==null?'—':new Date(v*1000).toLocaleString();
const key=r=>r.resource_type.id+' / v'+r.resource_type.version;
const inventoryModules=new Map([
 ['server / v1',[
  {tab:'monitoring',id:'server.monitoring',label:'Monitoring',operations:['HostFacts','ServerMetrics','ServerDescribe']},
  {tab:'files',id:'server.file-manager',label:'File Manager',operations:['FileRead','FileStat','DirectoryList','FileCreate','DirectoryCreate','FileMove','FileReplace','FileRemove']},
  {tab:'terminal',id:'server.xterm',label:'Console / xterm',operations:['TerminalOpen']},
  {tab:'services',id:'server.services',label:'Services',operations:['ServiceStatus']},
  {tab:'connection',id:'server.connection',label:'Connection & access',operations:[]},
 ]],
]);
const modulesFor=resource=>resource?(inventoryModules.get(key(resource))??[]):[];
const moduleFor=(resource,tab)=>modulesFor(resource).find(module=>module.tab===tab);

const operationNames={TerminalOpen:'Open terminal',HostFacts:'Host facts',ServerMetrics:'Server metrics',ServerDescribe:'Verify server details',ServiceStatus:'Service status',FileRead:'Read file',FileStat:'File metadata',DirectoryList:'Directory preview',FileCreate:'Create new file',DirectoryCreate:'Create folder',FileMove:'Rename / move file',FileReplace:'Edit small file',FileRemove:'Delete small file'};
const availability={candidate:'Eligible for fresh admission',no_grant:'No matching operation grant',no_binding:'No connector binding',stale_binding:'Binding stale or inactive',no_enrollment:'No compatible enrolled connector',policy_blocked:'Execution policy blocks this operation',mode_blocked:'Ship operating mode blocks this operation',issuer_unavailable:'Qualified issuer unavailable',allocation_unqualified:'Rental entitlement not qualified'};
const READ_TIMEOUT_MS=70000;
const WORKSPACE_SLOW_MS=5000;
async function get(path,{controller=new AbortController(),timeout=READ_TIMEOUT_MS}={}){
 const timer=setTimeout(()=>controller.abort(new DOMException('Bridge read timed out','TimeoutError')),timeout);
 try{
  const r=await fetch(path,{credentials:'same-origin',cache:'no-store',redirect:'error',signal:controller.signal,headers:{Accept:'application/json'}});
  if(!r.ok)throw Error(r.status===401?'Session expired or invalid; sign in again':r.status===403?'Access denied':r.status===409?'Authority changed; refresh':r.status===504?'Bridge read timed out; refresh to retry':r.status===503?'Native authority temporarily unavailable; refresh to retry':'Native service unavailable');
  const first=await r.json();
  return await collectPages(path,first,async next=>{
   const response=await fetch(next,{credentials:'same-origin',cache:'no-store',redirect:'error',signal:controller.signal,headers:{Accept:'application/json'}});
   if(!response.ok)throw Error('Unable to load the next page ('+response.status+')');
   return await response.json();
  });
 }finally{clearTimeout(timer);}
}
async function collectPages(path,first,load){
 if(!first||first.has_more!==true||!Array.isArray(first.paginated_fields))return first;
 const fields=first.paginated_fields;
 let current=first;
 const seen=new Set();
 while(current.has_more===true){
  const cursor=current.next_cursor;
  if(typeof cursor!=='string'||seen.has(cursor))throw Error('Invalid pagination cursor');
  seen.add(cursor);
  const url=new URL(path,location.origin);
  url.searchParams.delete('after');
  url.searchParams.set('cursor',cursor);
  url.searchParams.set('limit','256');
  current=await load(url.pathname+url.search);
  if(first.ship&&current.ship&&first.ship!==current.ship)throw Error('Ship changed; refresh to retry');
  for(const field of fields){
   if(Array.isArray(first[field])&&Array.isArray(current[field]))first[field].push(...current[field]);
  }
 }
 first.has_more=false;first.next_cursor=null;
 return first;
}
function field(target,label,value){el(target).append(node('dt',label),node('dd',value));}
function clearWork(){clearTimeout(observationTimer);observationTimer=null;workspaceRequest?.abort();workspaceRequest=null;clearFileManager();++workGen;selected=null;workspaceData=null;el('server-tabs').hidden=true;el('observation').hidden=true;el('observation').replaceChildren();el('server-related').parentElement.hidden=false;el('workspace-tab-note').replaceChildren();delete el('workspace-tab-note').dataset.inventoryModule;el('resource-detail').hidden=false;el('tools').hidden=false;clearTimeout(expiryTimer);el('resource-detail').replaceChildren();el('tools').replaceChildren();el('resource-jobs').replaceChildren();el('resource-jobs-refresh').hidden=true;el('resource-jobs-state').textContent='';el('server-related').replaceChildren();el('workspace-title').textContent='Select a resource';el('workspace-state').textContent='Only operations registered for the selected type are shown.';}
function clearInventory(){if(inventoryRequest){inventoryRequest.abort();inventoryRequest=null;}inventoryData=null;selectedType='all';el('resources').replaceChildren();el('relations').replaceChildren();el('types').replaceChildren();el('boxes').replaceChildren();el('server-total').textContent='—';clearWork();}
// AI work, NOT RELEASE, not independently reviewed by a human specialist.
function validDirectoryView(view,scope,master){
 if(!view||view.ship!==scope.ship||view.policy_revision!==scope.policy_revision||
    !Number.isSafeInteger(view.fence)||view.fence<=0||
    !Array.isArray(view.pilots)||view.pilots.length>256||
    !Array.isArray(view.revoked)||view.revoked.length>256||
    !Number.isSafeInteger(view.revoked_total)||view.revoked_total<view.revoked.length||
    view.revoked.length!==Math.min(256,view.revoked_total)||
    !Array.isArray(view.pending)||view.pending.length>128)return false;
 const ids=new Set(),activeUsers=new Set(),invites=new Set();
 const membership=(p,active)=>{
  if(!p||!uuid(p.id)||!uuid(p.user_id)||p.ship_id!==scope.ship||p.active!==active||
     !['Master','Crew'].includes(p.role)||!['Human','AiAgent'].includes(p.pilot_kind)||
     !Number.isSafeInteger(p.revision)||p.revision<=0||ids.has(p.id)||
     (active&&activeUsers.has(p.user_id)))return false;
  ids.add(p.id);
  if(active)activeUsers.add(p.user_id);
  return true;
 };
 if(!view.pilots.every(p=>membership(p,true))||!view.revoked.every(p=>membership(p,false)))return false;
 const masters=view.pilots.filter(p=>p.role==='Master');
 if(masters.length!==1||masters[0].user_id!==master||masters[0].pilot_kind!=='Human')return false;
 return view.pending.every(m=>{
  if(!m||!uuid(m.id)||!uuid(m.recipient)||!uuid(m.membership)||
     m.ship!==scope.ship||m.issuer!==master||m.policy_revision!==scope.policy_revision||
     m.state!=='Pending'||m.revision!==1||invites.has(m.id)||ids.has(m.membership)||
     activeUsers.has(m.recipient)||!Number.isSafeInteger(m.issued)||m.issued<=0||
     !Number.isSafeInteger(m.expires)||m.expires<=m.issued||m.expires-m.issued>86400||
     Object.hasOwn(m,'digest')||Object.hasOwn(m,'secret'))return false;
  invites.add(m.id);
  return true;
 });
}
// UI validation is not authorization. The native router rechecks the
// operator session, Human Master, active Ship and exact policy on every call.
const invitationFields=['id','ship','issuer','recipient','membership','policy_revision',
 'issued','expires','revision','state'];
function exactFields(value,fields){
 return value!==null&&typeof value==='object'&&!Array.isArray(value)&&
  Object.keys(value).length===fields.length&&fields.every(k=>Object.hasOwn(value,k));
}
function validInvitationMetadata(m,scope,master){
 return exactFields(m,invitationFields)&&uuid(m.id)&&uuid(m.recipient)&&uuid(m.membership)&&
  [m.id,m.ship,m.issuer,m.recipient,m.membership].every(v=>uuid(v)&&v!=='00000000-0000-0000-0000-000000000000')&&
  new Set([m.id,m.ship,m.issuer,m.recipient,m.membership]).size===5&&
  m.ship===scope.ship&&m.issuer===master&&m.policy_revision===scope.policy_revision&&
  Number.isSafeInteger(m.issued)&&m.issued>0&&Number.isSafeInteger(m.expires)&&
  m.expires>m.issued&&m.expires-m.issued<=86400;
}
function validIssuedInvitation(result,scope,master,request){
 const m=result?.invitation;
 return exactFields(result,['invitation','secret','session_issued'])&&result.session_issued===false&&
  validInvitationMetadata(m,scope,master)&&m.state==='Pending'&&m.revision===1&&
  m.id===request.request&&m.recipient===request.recipient&&m.expires-m.issued===request.ttl_seconds&&
  typeof result.secret==='string'&&/^[0-9a-f]{64}$/.test(result.secret)&&result.secret!=='0'.repeat(64);
}
function validRevokedInvitation(result,scope,master,previous){
 return validInvitationMetadata(result,scope,master)&&result.state==='Revoked'&&result.revision===2&&
  invitationFields.filter(k=>k!=='revision'&&k!=='state').every(k=>result[k]===previous[k]);
}
function invitationReadback(view,scope,master,previous,returned,revoked){
 if(!validDirectoryView(view,scope,master)||view.fence<previous.fence)return false;
 const current=view.pending.find(m=>m.id===returned.id);
 return revoked?current===undefined:
  validInvitationMetadata(current,scope,master)&&invitationFields.every(k=>current[k]===returned[k]);
}
let directoryShip=null,directoryMaster=null,directoryRequest=0,accountFirst=true;
let directoryView=null,directoryOperation=null,directorySecretTimer=null;
function directoryPage(){return page==='bridge';}
function clearInvitationDisclosure(){
 clearTimeout(directorySecretTimer);directorySecretTimer=null;
 el('directory-invite-secret').value='';el('directory-invite-secret').type='password';
 el('directory-invite-id').textContent='';el('directory-invite-reveal').textContent='Reveal secret';
 el('directory-invite-disclosure').hidden=true;
}
function directoryControls(){
 const visible=directoryPage()&&!!directoryShip&&uuid(directoryMaster);
 el('pilot-directory').hidden=!visible;
 const current=visible&&!!directoryView;
 const legacyInvites=current&&!accountFirst;
 const busy=!!directoryOperation;
 el('directory-refresh').disabled=!visible||busy;
 el('directory-invite-form').hidden=!legacyInvites;
 el('directory-invite-recipient').disabled=!legacyInvites||busy;
 el('directory-invite-ttl').disabled=!legacyInvites||busy;
 el('directory-invite-submit').disabled=!legacyInvites||busy;
 for(const button of el('directory-results').querySelectorAll('button[data-invitation-revoke]')){
  button.hidden=accountFirst;button.disabled=!legacyInvites||busy;
 }
}
function resetDirectory(){
 ++directoryRequest;directoryView=null;clearInvitationDisclosure();
 el('directory-results').replaceChildren();el('directory-action-state').textContent='';
 el('directory-invite-recipient').value='';el('directory-invite-ttl').value='300';
 directoryControls();
}
function currentDirectory(op){
 return directoryOperation===op&&op.seq===directoryRequest&&directoryPage()&&!document.hidden&&
  directoryShip===op.scope&&directoryMaster===op.master;
}
function beginDirectory(){
 if(directoryOperation||!directoryPage()||!directoryShip||!uuid(directoryMaster))return null;
 const op={scope:directoryShip,master:directoryMaster,seq:++directoryRequest};
 directoryOperation=op;clearInvitationDisclosure();directoryControls();
 return op;
}
function finishDirectory(op){
 if(directoryOperation===op)directoryOperation=null;
 directoryControls();
}
async function directoryPost(path,body,status){
 const controller=new AbortController();
 const timer=setTimeout(()=>controller.abort(),READ_TIMEOUT_MS);
 try{
  const response=await fetch(path,{method:'POST',credentials:'same-origin',cache:'no-store',
   redirect:'error',signal:controller.signal,headers:{'Content-Type':'application/json','Accept':'application/json'},
   body:JSON.stringify(body)});
  if(response.status!==status)throw Error('Native directory action refused');
  return await response.json();
 }finally{clearTimeout(timer);}
}
async function readDirectory(op){
 const view=await directoryPost('/v4/ship/pilots/directory',op.scope,200);
 if(!currentDirectory(op)||!validDirectoryView(view,op.scope,op.master))throw Error('Directory scope changed');
 return view;
}
function renderDirectory(view){
 directoryView=view;const out=el('directory-results');
 out.replaceChildren(node('h3','Active Pilots'));
 for(const p of view.pilots)out.append(node('p',p.user_id+' · '+p.role+' · '+(p.pilot_kind==='AiAgent'?'AI':'Human')));
 out.append(node('h3','Revoked memberships'));
 if(!view.revoked_total)out.append(node('p','No revoked memberships.'));
 else{
  out.append(node('p','Showing '+view.revoked.length+' of '+view.revoked_total+' revoked membership records.'));
  for(const p of view.revoked)out.append(node('p',p.user_id+' · former rank '+p.role+' · '+(p.pilot_kind==='AiAgent'?'AI':'Human')+' · Revoked'));
 }
 out.append(node('h3','Pending Human invitations'));
 if(!view.pending.length)out.append(node('p','No pending invitations.'));
 for(const m of view.pending){
  const row=node('div');
  row.append(node('p',m.recipient+' · expires '+new Date(m.expires*1000).toLocaleString()));
  const revoke=node('button','Revoke invitation');revoke.type='button';
  revoke.dataset.invitationRevoke=m.id;
  revoke.addEventListener('click',()=>revokeDirectoryInvitation(m.id));
  row.append(revoke);out.append(row);
 }
 directoryControls();
}
function directoryUnavailable(op,text){
 if(!currentDirectory(op))return;
 directoryView=null;clearInvitationDisclosure();el('directory-results').replaceChildren();
 el('directory-action-state').textContent=text;directoryControls();
}
el('directory-refresh').onclick=async()=>{
 const op=beginDirectory();if(!op)return;
 el('directory-action-state').textContent='Reading current membership…';
 directoryView=null;directoryControls();
 try{const view=await readDirectory(op);if(!currentDirectory(op))return;renderDirectory(view);el('directory-action-state').textContent='Current membership read.';}
 catch{directoryUnavailable(op,'Directory unavailable. Refresh the Ship and try again.');}
 finally{finishDirectory(op);}
};
el('directory-invite-form').onsubmit=async event=>{
 event.preventDefault();
 const previous=directoryView;
 if(accountFirst||!previous||directoryOperation||!directoryPage())return;
 const recipient=el('directory-invite-recipient').value.trim().toLowerCase();
 const ttl=Number(el('directory-invite-ttl').value);
 if(!uuid(recipient)||recipient==='00000000-0000-0000-0000-000000000000'||
  previous.pilots.some(p=>p.user_id===recipient)||previous.pending.some(m=>m.recipient===recipient)||
  ![300,900,3600,86400].includes(ttl)){
  el('directory-action-state').textContent='Enter an uninvited account UUID and choose a permitted lifetime.';return;
 }
 const op=beginDirectory();if(!op)return;
 el('directory-action-state').textContent='Issuing one-use invitation…';
 try{
  const request={...op.scope,request:crypto.randomUUID(),recipient,ttl_seconds:ttl};
  const result=await directoryPost('/v4/ship/invitations/issue',request,201);
  if(!currentDirectory(op)||!validIssuedInvitation(result,op.scope,op.master,request))throw Error('Unconfirmed issuance');
  const view=await readDirectory(op);
  if(!currentDirectory(op)||!invitationReadback(view,op.scope,op.master,previous,result.invitation,false))throw Error('Unconfirmed issuance readback');
  renderDirectory(view);
  el('directory-invite-recipient').value='';
  el('directory-invite-id').textContent=result.invitation.id;
  el('directory-invite-secret').value=result.secret;
  el('directory-invite-disclosure').hidden=false;
  directorySecretTimer=setTimeout(clearInvitationDisclosure,60000);
  el('directory-action-state').textContent='Invitation issued and independently read back. Disclose once to the intended recipient; no account or session was created.';
 }catch{directoryUnavailable(op,'Issuance not confirmed. Refresh the directory before acting again. A committed invitation secret cannot be recovered.');}
 finally{finishDirectory(op);}
};
async function revokeDirectoryInvitation(id){
 const previous=directoryView;
 const target=previous?.pending.find(m=>m.id===id);
 if(accountFirst||!target||directoryOperation||!directoryPage())return;
 if(!window.confirm('Revoke this exact pending Human invitation?'))return;
 const op=beginDirectory();if(!op)return;
 el('directory-action-state').textContent='Revoking pending invitation…';
 try{
  const request={...op.scope,invitation:target.id,request:crypto.randomUUID()};
  const result=await directoryPost('/v4/ship/invitations/revoke',request,200);
  if(!currentDirectory(op)||!validRevokedInvitation(result,op.scope,op.master,target))throw Error('Unconfirmed revocation');
  const view=await readDirectory(op);
  if(!currentDirectory(op)||!invitationReadback(view,op.scope,op.master,previous,result,true))throw Error('Unconfirmed revocation readback');
  renderDirectory(view);el('directory-action-state').textContent='Invitation revoked and read back.';
 }catch{directoryUnavailable(op,'Revocation not confirmed. Refresh the directory before acting again.');}
 finally{finishDirectory(op);}
}
window.addEventListener('pagehide',resetDirectory);
document.addEventListener('visibilitychange',()=>{if(document.hidden)resetDirectory();});
el('directory-invite-close').onclick=clearInvitationDisclosure;
el('directory-invite-reveal').onclick=()=>{
 const field=el('directory-invite-secret');
 if(!field.value||el('directory-invite-disclosure').hidden)return;
 field.type=field.type==='password'?'text':'password';
 el('directory-invite-reveal').textContent=field.type==='password'?'Reveal secret':'Hide secret';
};
function clear(){directoryShip=null;directoryMaster=null;resetDirectory();resetBulkEnrollment(true);el('phase8-enroll-open').hidden=true;resetBindings.pilot=null;resetBindings();resetPlatformAmf('No current platform catalogue. Refresh to read.');el('enroll-open').hidden=true;clearEnrollment();el('enroll-panel').hidden=true;shipId=null;clearInventory();jobData=[];el('ship').replaceChildren();el('grant').replaceChildren();el('grant').disabled=true;el('jobs').replaceChildren();el('orders').replaceChildren();el('orders-state').textContent='';el('inventory-state').textContent='';el('jobs-state').textContent='';}
function status(text,error=false){el('status').textContent=text;el('status').className=error?'error':'';}
function grantTitle(g){let t=g.target;return (typeof t==='string'?t:t.Resource?'Resource '+t.Resource:t.Group?'Group '+t.Group.id:'Scoped')+' · '+date(g.expires);}
function isServer(r){return r.resource_type.id==='server';}
function closeMenu(){if(menu){menu.remove();menu=null;}}
function navigate(p){resetBulkEnrollment(true);resetBindings();closeMenu();page=p;resetDirectory();el('server-summary').hidden=p!=='servers';document.body.dataset.page=p;for(const b of document.querySelectorAll('#pages button')){b.classList.toggle('selected',b.dataset.page===p);b.setAttribute('aria-current',b.dataset.page===p?'page':'false');}const names={bridge:['Bridge','Your command center for infrastructure.'],gateway:['Gateway','Connectors, encrypted Vault credentials, MCP / API Gateway, and per-Pilot grants.'],inventory:['Universal Inventory','Find and organize every visible resource aboard your Ship.'],servers:['Servers','Monitor and manage compute resources aboard your Ship.'],terminal:['The Terminal','Marketplace for servers, subscription plans, and commercial acquisition records.'],radio:['Radio','Timeline broadcasts, Ship chats, Pilot inbox, and content-addressed Cloud Blobs.'],ships:['Ships','Your authenticated Ship membership.'],activity:['Activity','Your recorded operations.']};el('page-title').textContent=names[p][0];el('page-description').textContent=names[p][1];el('inventory-title').textContent=p==='servers'?'Server inventory':'Inventory boxes';selectedType='all';if(selected&&p==='servers'&&!inventoryData?.resources.some(r=>r.id===selected&&isServer(r)))clearWork();renderTypes();renderResources();updateBulkEnrollment();}
function renderTypes(){el('server-total').textContent=inventoryData?inventoryData.resources.filter(isServer).length:'—';el('types').replaceChildren();el('boxes').replaceChildren();if(!inventoryData)return;const counts=new Map();for(const r of inventoryData.resources)counts.set(key(r),(counts.get(key(r))||0)+1);for(const [t,count] of [['all',inventoryData.resources.length],...counts.entries()]){const name=t==='all'?'All resources':t;const select=()=>{selectedType=t;renderTypes();renderResources();};const b=node('button',name+' · '+count,t===selectedType?'selected':'');b.type='button';b.setAttribute('aria-pressed',String(t===selectedType));b.addEventListener('click',select);el('types').append(b);if(t!=='all'){const box=node('button',undefined,'box-type'+(t===selectedType?' selected':''));box.append(node('span','▧','cube'),node('strong',t.split(' / ')[0]),node('span',count+' resources','meta'));box.addEventListener('click',select);el('boxes').append(box);}}}
function quickActions(r,wrap){closeMenu();const m=node('div',undefined,'quick-menu');menu=m;m.append(node('strong',r.name),node('p',key(r),'meta'),node('h3','WORKSPACE'));const open=node('button','↗ Open workspace');open.addEventListener('click',()=>{closeMenu();workspace(r);});m.append(open);for(const {tab:t,label,id} of modulesFor(r)){const b=node('button',label);b.dataset.inventoryModule=id;b.addEventListener('click',()=>{closeMenu();workspace(r,t);el('workspace-title').scrollIntoView({block:'nearest'});});m.append(b);}const copy=node('button','▧ Copy resource name');copy.addEventListener('click',async()=>{try{await navigator.clipboard.writeText(r.name);copy.textContent='Copied';}catch(e){copy.textContent='Clipboard unavailable';}});m.append(copy);if(isServer(r)&&!el('enroll-open').hidden){const renew=node('button','Renew access token');renew.addEventListener('click',()=>{closeMenu();el('enroll-open').click();el('enroll-target').value=r.id;});m.append(renew);}wrap.append(m);}
function renderResources(){closeMenu();el('resources').replaceChildren();if(!inventoryData)return;const q=el('search').value.trim().toLowerCase();const rows=inventoryData.resources.filter(r=>(page!=='servers'||isServer(r))&&(selectedType==='all'||key(r)===selectedType)&&(!q||(r.name+' '+key(r)).toLowerCase().includes(q)));for(const r of rows){const wrap=node('div',undefined,'resource-wrap'+(selected===r.id?' selected':''));const card=node('button',undefined,'resource');card.type='button';card.setAttribute('aria-pressed',String(selected===r.id));card.append(node('span','▥','cube'),node('strong',r.name),node('div',key(r),'meta'),node('div','Revision '+r.revision,'meta'));card.addEventListener('click',()=>workspace(r));const quick=node('button','…','quick');quick.setAttribute('aria-label','Quick options for '+r.name);quick.addEventListener('click',e=>{e.stopPropagation();quickActions(r,wrap);});wrap.append(card,quick);el('resources').append(wrap);}if(!rows.length)el('resources').append(node('p','No matching visible resources.'));}
function renderResourceJobs(){el('resource-jobs-refresh').hidden=!selected;el('resource-jobs').replaceChildren();el('server-jobs').textContent=inventoryData?jobData.filter(j=>['DispatchClaimed','CancelRequested','Admitted'].includes(j.phase)&&inventoryData.resources.some(r=>isServer(r)&&r.id===j.resource)).length:'—';if(!selected)return;const rows=jobData.filter(j=>j.resource===selected);for(const j of rows.slice(0,10))el('resource-jobs').append(node('li',j.capability+' · '+j.phase+' · '+date(j.admitted_at)));if(!rows.length)el('resource-jobs').append(node('li','No recorded own operations for this resource.','meta'));}
async function workspace(r,requestedTab='overview'){clearWork();selected=r.id;const seq=++workGen,ship=shipId,grant=el('grant').value;renderResources();el('workspace-title').textContent=r.name;el('workspace-state').textContent='Resolving registered operations…';renderResourceJobs();
 const controller=new AbortController();workspaceRequest=controller;
 const supported=modulesFor(r).length>0;el('server-tabs').hidden=!supported;setTab(moduleFor(r,requestedTab)?requestedTab:'overview');
 const slow=setTimeout(()=>{if(seq===workGen)el('workspace-state').textContent='Server details are taking longer than expected. You can select another server.';},WORKSPACE_SLOW_MS);
 try{const v=await get('/v4/ship/workspace?grant='+encodeURIComponent(grant)+'&resource='+encodeURIComponent(r.id),{controller});if(seq!==workGen||ship!==shipId)return;
 if(v.resource.ship_id!==ship||v.resource.id!==r.id||v.resource.revision!==r.revision||key(v.resource)!==key(r))throw Error('Inventory changed; refresh');
 field('resource-detail','Type',key(v.resource));field('resource-detail','Origin',v.origin);field('resource-detail','Mode',v.mode);el('ship-mode').textContent=v.mode.toUpperCase();field('resource-detail','Resource ID',v.resource.id);
 el('workspace-state').textContent=freshObservation(v)?'Signed device observation received':v.observation?'Signed device sample expired or unavailable':v.server?.enrollment==='enrolled'?'Enrolled · waiting for device observation':v.tools.length?'Registered operations · discovery only':'No active device observation or operation adapter.';
 if(v.server){field('resource-detail','Access expires',v.server.expires_at?date(v.server.expires_at):'Legacy enrollment');field('resource-detail','Capabilities',(v.server.capabilities||[]).join(', ')||'None');const d=v.server.details;field('resource-detail','Enrollment',v.server.enrollment.replaceAll('_',' '));field('resource-detail','Connector binding',v.server.binding.replaceAll('_',' '));field('resource-detail','Generation',v.server.generation??'Not enrolled');field('resource-detail','Last verified sample',v.observation?date(v.observation.observed_at):'Not observed');if(d){field('resource-detail','Kernel',d.os_name+' '+d.os_version);field('resource-detail','Architecture',d.architecture);field('resource-detail','Logical CPUs',d.cpu_count);field('resource-detail','RAM bytes',d.ram_bytes);field('resource-detail','Details recorded',date(d.observed_at));field('resource-detail','Evidence',d.current_generation?'Current enrolled generation':'Historical; needs re-verification');}else{field('resource-detail','Verified server details','Not recorded');}}
 const related=inventoryData.relations.filter(e=>e.source===r.id||e.target===r.id);for(const e of related){const other=inventoryData.resources.find(x=>x.id===(e.source===r.id?e.target:e.source));if(!other)continue;const b=node('button',(e.source===r.id?'→ ':'← ')+e.kind+' · '+other.name);b.addEventListener('click',()=>{if(page==='servers'&&!isServer(other))navigate('inventory');workspace(other);});el('server-related').append(b);}if(!el('server-related').children.length)el('server-related').append(node('p','No visible related resources.','meta'));
 workspaceData=v;el('server-tabs').hidden=modulesFor(v.resource).length===0;setTab(moduleFor(v.resource,tab)?tab:'overview');
 const expiry=Math.min(v.visibility_expires,v.server?.expires_at??Infinity,...v.tools.filter(t=>t.valid_until).map(t=>t.valid_until));expiryTimer=setTimeout(()=>{if(seq===workGen){clearWork();renderResources();el('workspace-state').textContent='Authority view expired. Select the resource again.';}},Math.max(0,Math.min(2147483647,expiry*1000-Date.now())));
 }catch(e){if(seq!==workGen)return;el('resource-detail').replaceChildren();el('tools').replaceChildren();el('workspace-state').textContent=e.message;
 if(e.name!=='AbortError'&&!e.message.startsWith('Session expired')&&e.message!=='Access denied'&&e.message!=='Authority changed; refresh'&&e.message!=='Inventory changed; refresh'){
  const retry=node('button','Retry server details');retry.type='button';retry.addEventListener('click',()=>workspace(r,tab));el('workspace-state').append(' ',retry);
 }
 }finally{clearTimeout(slow);if(workspaceRequest===controller)workspaceRequest=null;}}
function renderTools(t){el('tools').replaceChildren();if(!workspaceData)return;const operations=moduleFor(workspaceData.resource,t)?.operations??[];const rows=workspaceData.tools.filter(x=>t==='overview'||operations.includes(x.operation));for(const x of rows){const card=node('article',undefined,'tool');card.append(node('strong',operationNames[x.operation]||x.operation),node('div',x.capability+' · tool v'+x.version,'meta'),node('div',availability[x.availability]||'Unavailable',x.availability==='candidate'?'candidate':'warning'),node('div',x.grants.length+' matching grants','meta'));if(x.valid_until)card.append(node('div','Discovery expires '+date(x.valid_until),'meta'));el('tools').append(card);}}
function renderObservation(t){
 clearTimeout(observationTimer);observationTimer=null;
 const view=workspaceData,p=el('observation'),fresh=freshObservation(view);
 if(view?.observation&&!fresh&&el('workspace-state').textContent==='Signed device observation received')el('workspace-state').textContent='Signed device sample expired or unavailable';
 if(fresh){
  const delay=Math.max(1,Math.ceil(observationDeadline(view)*1000-Date.now()));
  observationTimer=setTimeout(()=>{if(workspaceData===view)renderObservation(tab);},delay);
 }
 p.replaceChildren();p.hidden=!view?.server||!['overview','monitoring','connection'].includes(t);if(p.hidden)return;
 const o=view.observation,refresh=node('button','Refresh observation');refresh.type='button';refresh.addEventListener('click',()=>{if(workspaceData===view)workspace(view.resource,t);});p.append(node('h3','Device monitoring'),refresh);if(!fresh){p.append(node('p','No fresh signed sample. Enrollment is not a live signal.','meta'));return;}p.append(node('p','Signed sample · '+date(o.observed_at),'candidate'));const m=o.metrics,grid=node('div',undefined,'metric-grid');const metric=(label,value)=>{const c=node('div',undefined,'metric-tile');c.append(node('span',label,'meta'),node('strong',value));grid.append(c);};const gib=n=>(n/1073741824).toFixed(2)+' GiB';metric('CPU utilization',o.cpu_percent==null?'Collecting interval':o.cpu_percent.toFixed(1)+'%');metric('Logical CPUs',m.logical_cpu_count);metric('Memory used',gib(m.memory_total_bytes-m.memory_available_bytes)+' / '+gib(m.memory_total_bytes));metric('Memory usage',(100*(1-m.memory_available_bytes/m.memory_total_bytes)).toFixed(1)+'%');const disk=o.disk;const diskValid=disk!=null&&Number.isSafeInteger(disk.total_bytes)&&disk.total_bytes>0&&Number.isSafeInteger(disk.available_bytes)&&disk.available_bytes>=0&&disk.available_bytes<=disk.total_bytes;metric('Root filesystem (/)',diskValid?gib(disk.available_bytes)+' available / '+gib(disk.total_bytes)+' total':'Unavailable');metric('Load averages',m.load_milli.map(x=>(x/1000).toFixed(2)).join(' / '));metric('Uptime',Math.floor(m.uptime_seconds/86400)+'d '+Math.floor(m.uptime_seconds%86400/3600)+'h');p.append(grid,node('p',o.kernel+' · '+o.architecture,'meta'));}
function setTab(t){if(workspaceData&&t!=='overview'&&!moduleFor(workspaceData.resource,t))t='overview';clearFileManager();tab=t;const module=moduleFor(workspaceData?.resource,t),note=el('workspace-tab-note');if(module)note.dataset.inventoryModule=module.id;else delete note.dataset.inventoryModule;for(const b of el('server-tabs').querySelectorAll('button')){b.classList.toggle('selected',b.dataset.tab===t);b.setAttribute('aria-pressed',String(b.dataset.tab===t));}el('resource-detail').hidden=!['overview','connection'].includes(t);el('tools').hidden=!['files','services','terminal','overview'].includes(t);renderTools(t);el('server-related').parentElement.hidden=t!=='overview';const notes={overview:'',monitoring:'Live device-signed Linux samples. CPU utilization is calculated from consecutive samples.',terminal:workspaceData?.terminal_ready?'Connect using the current terminal operation grant.':'Console is unavailable: no current qualified terminal runtime and operation grant.',files:workspaceData?.file_manager?'Directory listing, read, create, move, edit and delete require separate operation grants.':'File Manager is unavailable: the native file runtime is not ready or no file operation grant is eligible.',services:'Exact systemd service status is read-only. Start, stop and restart require separate qualified management authority.',logs:'No qualified log stream is connected. See recorded operation history below.',connection:'Enrollment and signed observations are independent of command execution bindings.'};el('workspace-tab-note').textContent=!workspaceData&&t!=='overview'?'Checking or awaiting current server access. No operations are enabled.':notes[t]||'';if(workspaceData&&['files','terminal','services'].includes(t)){const blocked=[];if(workspaceData.mode!=='ready')blocked.push('Ship mode: '+workspaceData.mode);if(workspaceData.server?.binding!=='bound')blocked.push('Connector: '+(workspaceData.server?.binding||'unknown').replaceAll('_',' '));if(!freshObservation(workspaceData))blocked.push('No fresh signed device observation');if(blocked.length)el('workspace-tab-note').append(node('p',blocked.join(' · '),'warning'));}renderObservation(t);if(module?.id==='server.xterm'&&workspaceData?.terminal_ready)showConsole(workspaceData);if(module?.id==='server.file-manager'&&workspaceData.file_manager){el('workspace-tab-note').textContent='';const host=el('file-manager');host.hidden=false;document.body.classList.add('file-workspace');const destinations=(inventoryData?.resources??[]).filter(r=>r.id!==workspaceData.resource.id&&modulesFor(r).some(m=>m.id==='server.file-manager'));disposeFileManager=ArcumFiles.mount(host,workspaceData,el('grant').value,()=>workspace(workspaceData.resource,'files'),destinations);}}
el('server-tabs').querySelectorAll('button').forEach(b=>b.addEventListener('click',()=>setTab(b.dataset.tab)));
async function inventory(){const seq=++invGen,ship=shipId,grant=el('grant').value;clearInventory();if(!ship||!uuid(grant)){el('inventory-state').textContent='No current InventoryRead grant.';return;}el('inventory-state').textContent='Loading authorized resources…';const controller=new AbortController();inventoryRequest=controller;
 try{const v=await get('/v4/ship/inventory?grant='+encodeURIComponent(grant),{controller});if(seq!==invGen||ship!==shipId)return;if(v.ship!==ship)throw Error('Ship changed; refresh');inventoryData=v;renderTypes();renderResources();const names=new Map(v.resources.map(r=>[r.id,r.name]));for(const r of v.relations)if(names.has(r.source)&&names.has(r.target))el('relations').append(node('li',names.get(r.source)+' → '+r.kind+' → '+names.get(r.target)));if(!v.relations.length)el('relations').append(node('li','No visible relationships','meta'));el('inventory-state').textContent=v.resources.length+' visible resources · fence '+v.fence;renderResourceJobs();
 }catch(e){if(seq!==invGen)return;clearInventory();el('inventory-state').textContent=e.message;}finally{if(inventoryRequest===controller)inventoryRequest=null;}}
function showJobs(v){jobData=v.jobs;el('jobs').replaceChildren();for(const j of jobData){const tr=node('tr');for(const [i,t] of [j.id,j.resource,j.capability,j.phase,date(j.admitted_at),date(j.ended_at)].entries())tr.append(node('td',t,i===3&&['DispatchClaimed','CancelRequested'].includes(j.phase)?'warning':''));el('jobs').append(tr);}el('jobs-state').textContent=jobData.length?jobData.length+' own operations':'No own operations recorded.';renderResourceJobs();}
async function refreshJobs(announce=false){
 const ship=shipId,seq=gen;
 if(!ship)return;
 jobsRequest?.abort();
 const controller=new AbortController();
 jobsRequest=controller;
 const current=()=>jobsRequest===controller&&seq===gen&&ship===shipId;
 const button=el('resource-jobs-refresh'),status=el('resource-jobs-state');
 button.disabled=true;
 if(announce)status.textContent='Loading operation history…';
 try{
  const result=await get('/v4/ship/jobs',{controller});
  if(!current())return;
  if(result.ship!==ship)throw Error('Ship changed; refresh');
  showJobs(result);
  if(announce&&selected)status.textContent='Operation history updated.';
 }catch(error){
  if(current()){
   el('jobs-state').textContent=error.message;
   if(announce&&selected)status.textContent=error.message;
  }
 }finally{
  if(jobsRequest===controller){
   jobsRequest=null;
   button.disabled=false;
  }
 }
}
function showOrders(v){el('orders').replaceChildren();for(const o of v.orders){const tr=node('tr');const currency=String.fromCharCode(...o.currency);for(const t of [o.id,o.term,o.amount_minor+' '+currency,date(o.starts),date(o.ends),o.state,o.budget_held?'Held':'Not held'])tr.append(node('td',t));el('orders').append(tr);}el('orders-state').textContent=v.orders.length?v.orders.length+' own acquisitions':'No own acquisitions recorded.';}
async function refresh(){const seq=++gen;++invGen;if(refreshRequest)refreshRequest.abort();jobsRequest?.abort();const controller=new AbortController();refreshRequest=controller;clear();el('reload').disabled=true;status('Loading Ship…');try{const s=await get('/v4/ship/bootstrap',{controller});if(seq!==gen)return;if(!uuid(s.ship))throw Error('Invalid Ship identity');accountFirst=s.account_first!==false;shipId=s.ship;resetBindings.pilot=s.pilot_id;el('enroll-open').hidden=s.role!=='Master';updateBulkEnrollment();el('ship-mode').textContent=s.mode||'Unknown';el('ship-name').textContent='SHIP '+s.ship.slice(0,8).toUpperCase();el('hero-name').textContent=el('ship-name').textContent;const pilotKind=s.pilot_kind==='AiAgent'?'AI Agent':'Human';const shipsList=Array.isArray(s.ships)&&s.ships.length?s.ships:[s.ship];el('ship-role').textContent=s.role+' ('+pilotKind+') · '+s.ship+(shipsList.length>1?' · '+shipsList.length+' Ships':'');field('ship','Ship',s.ship);field('ship','Rank',s.role);field('ship','Pilot type',pilotKind);if(s.pilot_id)field('ship','Pilot ID',s.pilot_id);field('ship','Ships in session',shipsList.join(', '));field('ship','Membership revision',s.membership_revision);field('ship','Policy revision',s.policy_revision);
 if(s.role==='Master'&&s.pilot_kind==='Human'&&uuid(s.pilot_id)&&Number.isSafeInteger(s.policy_revision)&&s.policy_revision>0){
  directoryShip={ship:s.ship,policy_revision:s.policy_revision};directoryMaster=s.pilot_id;resetDirectory();
 }
 if(!Array.isArray(s.grants)||!Number.isSafeInteger(s.fence)||s.fence<=0)throw Error('Invalid Ship authority view');const available=s.grants.filter(x=>x.capability==='InventoryRead'&&uuid(x.id));for(const a of available){const o=node('option',grantTitle(a));o.value=a.id;el('grant').append(o);}el('grant').disabled=!available.length;status('Ship loaded');await inventory();if(seq!==gen)return;
 await refreshJobs();
 if(seq!==gen)return;try{const ent=await get('/v4/ship/entitlements',{controller});if(seq!==gen)return;if(ent.ship_id===shipId){const tierNames={base_local:'Base / Local',standard_10g:'Standard (10 GB)',level3_pro_50g:'Level 3 Pro (50 GB)'};const execNames={local_direct:'Local / Direct (IP 1 -> IP 2)',level3_backend_executor:'Level 3 Backend Server Executors'};const fmtB=b=>b>=1073741824?(b/1073741824).toFixed(b%1073741824?1:0)+' GB':b>=1048576?(b/1048576).toFixed(1)+' MB':b>=1024?(b/1024).toFixed(1)+' KB':b+' B';field('ship','Plan',tierNames[ent.plan_tier]||ent.plan_tier);field('ship','Cloud storage',fmtB(ent.cloud_storage_used_bytes)+' / '+fmtB(ent.cloud_storage_quota_bytes));field('ship','Inventory',ent.inventory_used+' / '+ent.inventory_limit);field('ship','Executor tier',execNames[ent.executor_mode_allowed]||ent.executor_mode_allowed);if(el('term-plan'))el('term-plan').textContent=tierNames[ent.plan_tier]||ent.plan_tier;if(el('term-storage'))el('term-storage').textContent=fmtB(ent.cloud_storage_used_bytes)+' / '+fmtB(ent.cloud_storage_quota_bytes);if(el('term-inventory'))el('term-inventory').textContent=ent.inventory_used+' / '+ent.inventory_limit;if(el('term-executor'))el('term-executor').textContent=execNames[ent.executor_mode_allowed]||ent.executor_mode_allowed;}}catch(_){}
 if(seq!==gen)return;try{await refreshConnectors(controller);}catch(_){}
 if(seq!==gen)return;try{await refreshMcp(controller);}catch(_){}
 if(seq!==gen)return;try{await refreshRadio(controller);}catch(_){}
 if(seq!==gen)return;window.dispatchEvent(new Event('arcum-ship-refreshed'));
 if(seq!==gen)return;try{const o=await get('/v4/terminal/orders',{controller});if(seq!==gen)return;if(o.ship!==shipId)throw Error('Ship changed; refresh');showOrders(o);}catch(e){if(seq===gen)el('orders-state').textContent='Commercial scope unavailable: '+e.message;}
 }catch(e){if(seq===gen){clear();status(e.message,true);}}finally{if(refreshRequest===controller)refreshRequest=null;if(seq===gen)el('reload').disabled=false;}}
document.addEventListener('visibilitychange',()=>{if(workspaceData)renderObservation(tab);});
document.querySelectorAll('[data-page]').forEach(b=>b.addEventListener('click',()=>navigate(b.dataset.page)));document.addEventListener('click',e=>{if(menu&&!menu.contains(e.target))closeMenu();});document.addEventListener('keydown',e=>{if(e.key==='Escape')closeMenu();});el('board-toggle').addEventListener('click',()=>el('resources').classList.toggle('list-mode'));navigate('bridge');el('reload').addEventListener('click',refresh);el('resource-jobs-refresh').addEventListener('click',()=>refreshJobs(true));el('grant').addEventListener('change',inventory);el('search').addEventListener('input',renderResources);refresh();

function clearEnrollment(){generatedCommand='';el('enroll-command').textContent='';el('enroll-command').hidden=true;el('enroll-copy').hidden=true;el('enroll-result').textContent='';}
el('enroll-open').addEventListener('click',()=>{clearEnrollment();const t=el('enroll-target');t.replaceChildren();const fresh=node('option','New server · automatic registration');fresh.value='';t.append(fresh);for(const r of inventoryData?.resources.filter(isServer)||[]){const o=node('option','Renew / replace '+r.name);o.value=r.id;t.append(o);}const d=new Date(Date.now()+86400000);d.setMinutes(d.getMinutes()-d.getTimezoneOffset());el('enroll-expiry').value=d.toISOString().slice(0,16);el('enroll-panel').hidden=false;el('enroll-panel').scrollIntoView({block:'start'});});
el('enroll-close').addEventListener('click',()=>{clearEnrollment();el('enroll-panel').hidden=true;});
el('enroll-copy').addEventListener('click',async()=>{if(!generatedCommand)return;try{await navigator.clipboard.writeText(generatedCommand);el('enroll-result').textContent='Copied. Keep the token private.';}catch{el('enroll-result').textContent='Select and copy the command manually.';}});
el('enroll-form').addEventListener('submit',async e=>{e.preventDefault();clearEnrollment();const read=el('enroll-read').checked,write=el('enroll-write').checked,expires_at=Math.floor(new Date(el('enroll-expiry').value).getTime()/1000);if(!read&&!write||!Number.isFinite(expires_at)||expires_at<=Date.now()/1000){el('enroll-result').textContent='Select permissions and a future expiry.';return;}const b=e.target.querySelector('button[type=submit]');b.disabled=true;try{const r=await fetch('/v4/ship/install-token',{method:'POST',credentials:'same-origin',headers:{'Content-Type':'application/json'},body:JSON.stringify({resource:el('enroll-target').value||null,read,write,expires_at})});if(!r.ok)throw Error('Token creation failed ('+r.status+').');const j=await r.json();if(!/^[a-f0-9-]{36}\.[a-f0-9]{64}$/.test(j.token))throw Error('Invalid token response.');generatedCommand='curl -fsSL https://raw.githubusercontent.com/TEST11R/arc-installers/main/arcum-terminal-v4/enrollment-v3/pull.sh | sh -s -- '+location.origin+' '+j.token;el('enroll-command').textContent=generatedCommand;el('enroll-command').hidden=false;el('enroll-copy').hidden=false;el('enroll-result').textContent='One-time installer token. Device access ends '+date(j.expires_at)+'.';}catch(err){el('enroll-result').textContent=err.message;}finally{b.disabled=false;}});

let connectorTemplates=[];
let selectedConnectorId=null;
async function refreshConnectors(controller){
 try{
  if(!connectorTemplates.length){
   const t=await get('/v4/ship/connector-templates',{controller});
   connectorTemplates=Array.isArray(t.templates)?t.templates:[];
   renderConnectorTemplates();
  }
  const c=await get('/v4/ship/connectors',{controller});
  renderConnectors(c);
 }catch(e){
  el('connectors-state').textContent='Connectors unavailable: '+e.message;
 }
}
function renderConnectorTemplates(){
 const box=el('connector-templates');
 const sel=el('conn-template');
 if(!box||!sel)return;
 box.replaceChildren();
 sel.replaceChildren();
 const customOpt=node('option','Custom connector');customOpt.value='';sel.append(customOpt);
 for(const t of connectorTemplates){
  const opt=node('option',t.display_name+' ('+t.template_id+')');
  opt.value=t.template_id;
  sel.append(opt);
  const b=node('button',t.display_name);
  b.type='button';
  b.className='connector-tpl-btn';
  b.title=t.description;
  b.addEventListener('click',()=>applyConnectorTemplate(t));
  box.append(b);
 }
}
function applyConnectorTemplate(t){
 el('conn-template').value=t.template_id;
 const curName=(el('conn-name').value||'').trim();if(!curName||connectorTemplates.some(x=>x.display_name===curName))el('conn-name').value=t.display_name;
 el('conn-provider').value=t.provider;
 el('conn-transport').value=t.transport;
 el('conn-endpoint').value=t.endpoint_placeholder;
 if(t.required_secret_kind)el('conn-secret-kind').value=t.required_secret_kind;
 el('connector-form-state').textContent='Template selected: '+t.display_name;
}
el('conn-template')?.addEventListener('change',()=>{
 const t=connectorTemplates.find(x=>x.template_id===el('conn-template').value);
 if(t)applyConnectorTemplate(t);
});
function renderConnectors(v){
 const body=el('connectors-list');
 if(!body)return;
 body.replaceChildren();
 const items=Array.isArray(v.connectors)?v.connectors:[];
 syncGrantConnectors(items);
 for(const c of items){
  const tr=node('tr');
  const vaultText=c.secret?(c.secret.masked_hint+' ('+c.secret.fingerprint+')'):'None';
  for(const text of [c.name,c.provider,c.transport,c.endpoint_url,vaultText,String(c.tool_count||0)]){
   tr.append(node('td',text));
  }
  const tdAct=node('td');
  const btn=node('button','Tools / Models');
  btn.type='button';
  btn.addEventListener('click',()=>openConnectorTools(c));
  tdAct.append(btn);
  tr.append(tdAct);
  body.append(tr);
 }
 el('connectors-state').textContent=items.length?(items.length+' connector(s) registered · Vault '+(v.vault_ready?'active':'unavailable')):'No connectors registered yet. Pick a template above or add a custom MCP/AI/API connector. · Vault '+(v.vault_ready?'active':'unavailable');
}
async function openConnectorTools(c){
 selectedConnectorId=c.id;
 el('connector-tools-heading').textContent='Dynamic Tools & Models · '+c.name;
 el('connector-tools-panel').hidden=false;
 await loadConnectorTools(c.id);
}
async function loadConnectorTools(id){
 const ul=el('connector-tools-list');
 ul.replaceChildren();
 try{
  const res=await get('/v4/ship/connectors/'+encodeURIComponent(id)+'/tools');
  const list=Array.isArray(res.tools)?res.tools:[];
  if(!list.length){ul.append(node('li','No dynamic tools or models registered on this connector yet.'));return;}
  for(const t of list){
   ul.append(node('li',t.name+' ['+t.kind+']'+(t.description?' — '+t.description:'')));
  }
 }catch(e){
  ul.append(node('li','Failed to load tools: '+e.message));
 }
}
el('connector-tools-close')?.addEventListener('click',()=>{selectedConnectorId=null;el('connector-tools-panel').hidden=true;});
el('connector-form')?.addEventListener('submit',async e=>{
 e.preventDefault();
 const st=el('connector-form-state');
 st.textContent='Saving connector…';
 try{
  const body={
   name:el('conn-name').value.trim(),
   template_id:el('conn-template').value||null,
   provider:el('conn-provider').value.trim(),
   transport:el('conn-transport').value,
   endpoint_url:el('conn-endpoint').value.trim(),
   secret_value:el('conn-secret').value||null,
   secret_kind:el('conn-secret-kind').value||null,
  };
  const r=await fetch('/v4/ship/connectors',{method:'POST',credentials:'same-origin',headers:{'Content-Type':'application/json'},body:JSON.stringify(body)});
  const j=await r.json().catch(()=>({}));
  if(!r.ok)throw Error(j.message||j.error||('Failed ('+r.status+')'));
  el('conn-name').value='';el('conn-secret').value='';
  st.textContent='Connector saved'+(j.secret?' (secret vaulted as '+j.secret.masked_hint+')':'')+'.';
  await refresh();
 }catch(err){
  st.textContent=err.message;
 }
});
el('connector-tool-form')?.addEventListener('submit',async e=>{
 e.preventDefault();
 if(!selectedConnectorId)return;
 const st=el('dtool-form-state');
 st.textContent='Registering…';
 try{
  const schema=JSON.parse(el('dtool-schema').value||'{}');
  const body={
   name:el('dtool-name').value.trim(),
   kind:el('dtool-kind').value,
   description:el('dtool-desc').value.trim(),
   input_schema:schema,
  };
  const r=await fetch('/v4/ship/connectors/'+encodeURIComponent(selectedConnectorId)+'/tools',{method:'POST',credentials:'same-origin',headers:{'Content-Type':'application/json'},body:JSON.stringify(body)});
  if(!r.ok)throw Error('Register failed ('+r.status+')');
  el('dtool-name').value='';el('dtool-desc').value='';
  st.textContent='Registered.';
  await loadConnectorTools(selectedConnectorId);
  await refreshConnectors();
 }catch(err){
  st.textContent=err.message;
 }
});


let lastConnectorsList=[];
async function refreshMcp(controller){
 const urlEl=el('mcp-endpoint-url');
 if(urlEl)urlEl.textContent=location.origin+'/v4/mcp';
 try{
  const info=await get('/v4/mcp',{controller});
  el('mcp-status').textContent='Protocol '+info.protocolVersion+' · '+info.connector_count+' connector(s) · '+info.tool_count+' tool(s) ready';
  if(el('cgrant-pilot')&&!el('cgrant-pilot').value&&info.pilot_id)el('cgrant-pilot').placeholder=info.pilot_id;
 }catch(e){
  if(el('mcp-status'))el('mcp-status').textContent='Gateway unavailable: '+e.message;
 }
 try{
  const g=await get('/v4/ship/connector-grants',{controller});
  renderConnectorGrants(g);
 }catch(e){
  if(el('cgrants-state'))el('cgrants-state').textContent='Grants unavailable: '+e.message;
 }
 await refreshMcpLogs(controller);
}
function syncGrantConnectors(items){
 lastConnectorsList=items;
 const sel=el('cgrant-connector');
 if(!sel)return;
 const prev=sel.value;
 sel.replaceChildren();
 const blank=node('option','Select connector…');blank.value='';sel.append(blank);
 for(const c of items){
  const o=node('option',c.name+' ('+c.provider+')');
  o.value=c.id;
  sel.append(o);
 }
 if(prev)sel.value=prev;
}
function renderConnectorGrants(v){
 const body=el('cgrants-list');
 if(!body)return;
 body.replaceChildren();
 const grants=Array.isArray(v.grants)?v.grants:[];
 const connNames=new Map(lastConnectorsList.map(c=>[c.id,c.name]));
 for(const g of grants){
  const tr=node('tr');
  const cname=connNames.get(g.connector_id)||g.connector_id;
  const tools=(g.allowed_tools&&g.allowed_tools.length)?g.allowed_tools.join(', '):'All tools';
  const rate=g.rate_limit_per_min?String(g.rate_limit_per_min):'Unlimited';
  const toks=g.token_limit_monthly?String(g.token_limit_monthly):'Unlimited';
  const spend=g.spend_limit_cents_monthly?('$'+(g.spend_limit_cents_monthly/100).toFixed(2)):'Unlimited';
  const st=g.active?'Active':'Revoked';
  for(const text of [g.pilot_id,cname,tools,rate,toks,spend,st])tr.append(node('td',text));
  body.append(tr);
 }
 el('cgrants-state').textContent=grants.length?(grants.length+' Pilot connector grant(s) active/stored'):'No per-Pilot connector grants issued yet. Masters can call enabled Ship connectors directly; Crew / AI Pilots require an active grant.';
}
async function refreshMcpLogs(controller){
 const body=el('mcp-logs-list');
 if(!body)return;
 try{
  const res=await get('/v4/ship/mcp/logs',{controller});
  const logs=Array.isArray(res.logs)?res.logs:[];
  body.replaceChildren();
  for(const l of logs){
   const tr=node('tr');
   const spend=l.spend_cents?('$'+(l.spend_cents/100).toFixed(2)):'$0.00';
   for(const text of [date(l.created_at),l.pilot_id,l.pilot_kind,l.tool_name,l.status,String(l.request_count),String(l.tokens_used),spend,l.latency_ms+' ms']){
    tr.append(node('td',text));
   }
   body.append(tr);
  }
  el('mcp-logs-state').textContent=logs.length?(logs.length+' recent invocation(s)'):'No MCP invocations recorded yet.';
 }catch(e){
  el('mcp-logs-state').textContent='Logs unavailable: '+e.message;
 }
}
// A separate upstream observation through the existing authenticated MCP
// endpoint. Never fall through to local connector discovery or imply grants.
// The initial Ship refresh calls clear() before this section runs, so state
// is initialized on demand in the hoisted function, not a later const.
function platformAmfState(){return refreshPlatformAmf.state??={epoch:0,expiry:null,timer:null};}
function resetPlatformAmf(message){
 const state=platformAmfState(),out=el('amf-catalogue-output'),button=el('amf-catalogue-refresh');
 ++state.epoch;clearTimeout(state.timer);state.timer=null;state.expiry=null;
 if(out)out.textContent=message;
 if(button)button.disabled=false;
}
function checkPlatformAmfExpiry(){
 const state=platformAmfState();
 clearTimeout(state.timer);state.timer=null;
 if(!state.expiry)return;
 // Use both wall and monotonic time so a backwards wall-clock change
 // cannot extend the visible lifetime. A resumed page rechecks both.
 const remaining=Math.min(state.expiry.wall-Date.now(),state.expiry.monotonic-performance.now());
 if(!Number.isFinite(remaining)||remaining<=0){
  resetPlatformAmf('Platform catalogue expired. Refresh to read again. No local fallback.');
  return;
 }
 const epoch=state.epoch;
 state.timer=setTimeout(()=>{if(platformAmfState().epoch===epoch)checkPlatformAmfExpiry();},Math.min(2147483647,Math.max(1,Math.ceil(remaining))));
}
async function refreshPlatformAmf(){
 const out=el('amf-catalogue-output'),button=el('amf-catalogue-refresh');
 if(!out||!button)return;
 resetPlatformAmf('Reading current signed platform catalogue…');
 const state=platformAmfState(),epoch=state.epoch;
 button.disabled=true;
 try{
  const response=await fetch('/v4/mcp',{method:'POST',credentials:'same-origin',headers:{'Content-Type':'application/json'},
   body:JSON.stringify({jsonrpc:'2.0',id:'platform-catalogue',method:'amf/status',params:{}})});
  if(!response.ok)throw Error('Platform catalogue unavailable or denied');
  const reply=await response.json(),v=reply?.result;
  if(state.epoch!==epoch)return;
  if(reply?.id!=='platform-catalogue'||reply?.jsonrpc!=='2.0'||reply?.error!==undefined||!v||
   !Number.isSafeInteger(v.revision)||v.revision<1||typeof v.digest!=='string'||!/^[a-f0-9]{64}$/.test(v.digest)||
   !Number.isSafeInteger(v.expires)||v.expires<=Math.floor(Date.now()/1000)||v.guard!=='required_per_call'||
   typeof v.anp_ready!=='boolean'||!Array.isArray(v.services)||v.services.length>128)throw Error('No current verified platform catalogue');
  const lines=['Catalogue revision '+v.revision,'Digest: '+v.digest,
   'Valid until: '+new Date(v.expires*1000).toISOString(),'AMF Guard: required per call · discovery grants no access',
   'ANP: '+(v.anp_ready?'runtime reports ready':'not qualified / transport closed')];
  for(const provider of v.services){
   if(!provider||typeof provider.service!=='string'||provider.service.length>256||typeof provider.provider!=='string'||provider.provider.length>256||
    !Array.isArray(provider.operations)||provider.operations.length>128||provider.operations.some(op=>typeof op!=='string'||op.length>256))
    throw Error('Malformed platform catalogue');
   lines.push(provider.service+' → '+provider.provider+' ['+provider.operations.join(', ')+']');
  }
  if(!v.services.length)lines.push('No platform services returned.');
  const expiry=v.expires*1000,remaining=expiry-Date.now();
  if(!Number.isFinite(remaining)||remaining<=0)throw Error('Platform catalogue expired');
  out.textContent=lines.join('\n');
  state.expiry={wall:expiry,monotonic:performance.now()+remaining};
  checkPlatformAmfExpiry();
 }catch(_){if(state.epoch===epoch)resetPlatformAmf('Platform catalogue unavailable, denied, or expired. No local fallback.');}
 finally{if(state.epoch===epoch)button.disabled=false;}
}
el('amf-catalogue-refresh')?.addEventListener('click',refreshPlatformAmf);
document.addEventListener('visibilitychange',checkPlatformAmfExpiry);
window.addEventListener('pageshow',checkPlatformAmfExpiry);
window.addEventListener('focus',checkPlatformAmfExpiry);
el('mcp-logs-refresh')?.addEventListener('click',()=>refreshMcpLogs());
el('mcp-test-btn')?.addEventListener('click',async()=>{
 const out=el('mcp-test-output');
 out.hidden=false;
 out.textContent='Running MCP initialize + tools/list…';
 try{
  const r1=await fetch('/v4/mcp',{method:'POST',credentials:'same-origin',headers:{'Content-Type':'application/json'},body:JSON.stringify({jsonrpc:'2.0',id:1,method:'initialize',params:{}})});
  const j1=await r1.json();
  const r2=await fetch('/v4/mcp',{method:'POST',credentials:'same-origin',headers:{'Content-Type':'application/json'},body:JSON.stringify({jsonrpc:'2.0',id:2,method:'tools/list',params:{}})});
  const j2=await r2.json();
  const tools=(j2.result&&Array.isArray(j2.result.tools))?j2.result.tools:[];
  out.textContent=JSON.stringify({initialize:j1.result||j1.error,tools_count:tools.length,tools:tools.map(t=>t.name)},null,2);
 }catch(err){
  out.textContent='MCP test failed: '+err.message;
 }
});
el('cgrant-form')?.addEventListener('submit',async e=>{
 e.preventDefault();
 const st=el('cgrant-form-state');
 st.textContent='Saving grant…';
 try{
  const tools=(el('cgrant-tools').value||'').split(',').map(s=>s.trim()).filter(Boolean);
  const body={
   pilot_id:el('cgrant-pilot').value.trim(),
   connector_id:el('cgrant-connector').value,
   allowed_tools:tools,
   rate_limit_per_min:Number(el('cgrant-rate').value||0),
   token_limit_monthly:Number(el('cgrant-tokens').value||0),
   spend_limit_cents_monthly:Number(el('cgrant-spend').value||0),
   expires_at:0,
   active:el('cgrant-active').checked,
  };
  const r=await fetch('/v4/ship/connector-grants',{method:'POST',credentials:'same-origin',headers:{'Content-Type':'application/json'},body:JSON.stringify(body)});
  const j=await r.json().catch(()=>({}));
  if(!r.ok)throw Error(j.message||j.error||('Failed ('+r.status+')'));
  st.textContent='Grant saved for pilot '+j.pilot_id+'.';
  await refreshMcp();
 }catch(err){
  st.textContent=err.message;
 }
});


// ---- Phase 5: Radio (Timeline, Chats, Inbox) & Cloud Blobs ----
let activeRadioTab='timeline';
const fmtBytes=b=>b>=1073741824?(b/1073741824).toFixed(b%1073741824?1:0)+' GB':b>=1048576?(b/1048576).toFixed(1)+' MB':b>=1024?(b/1024).toFixed(1)+' KB':b+' B';
function setRadioTab(t){
 activeRadioTab=t;
 document.querySelectorAll('#radio-tabs button').forEach(b=>b.classList.toggle('selected',b.dataset.rtab===t));
 for(const name of ['timeline','chats','inbox','blobs']){
  const pane=el('radio-pane-'+name);
  if(pane)pane.hidden=name!==t;
 }
}
document.querySelectorAll('#radio-tabs button').forEach(b=>b.addEventListener('click',()=>setRadioTab(b.dataset.rtab)));

async function refreshRadio(controller){
 await Promise.allSettled([
  refreshRadioTimeline(controller),
  refreshRadioChats(controller),
  refreshRadioInbox(controller),
  refreshShipBlobs(controller),
 ]);
}
async function refreshRadioTimeline(controller){
 const ul=el('radio-timeline-list'),st=el('radio-timeline-state');
 if(!ul)return;
 try{
  const res=await get('/v4/radio/timeline',{controller});
  const posts=Array.isArray(res.posts)?res.posts:[];
  ul.replaceChildren();
  for(const p of posts){
   const li=node('li');
   const head=node('div',undefined,'radio-item-head');
   head.append(node('span',(p.scope==='public'?'Public':'Ship')+' · '+(p.author_kind==='AiAgent'?'AI Pilot':'Human')+' '+p.author_pilot_id.slice(0,8)),node('span',date(p.created_at)));
   li.append(head,node('div',p.body,'radio-item-body'));
   ul.append(li);
  }
  st.textContent=posts.length?(posts.length+' timeline broadcast(s)'):'No broadcasts yet. Post a Ship-wide or Ship-member public-scope update above.';
 }catch(e){st.textContent='Timeline unavailable: '+e.message;}
}
async function refreshRadioChats(controller){
 const ul=el('radio-chats-list'),st=el('radio-chats-state');
 if(!ul)return;
 const ch=(el('radio-chat-channel')?.value||'general').trim()||'general';
 try{
  const res=await get('/v4/radio/chats?channel='+encodeURIComponent(ch),{controller});
  const msgs=Array.isArray(res.messages)?res.messages:[];
  ul.replaceChildren();
  for(const m of msgs){
   const li=node('li');
   const head=node('div',undefined,'radio-item-head');
   head.append(node('span','#'+m.channel+' · '+(m.sender_kind==='AiAgent'?'AI Pilot':'Human')+' '+m.sender_pilot_id.slice(0,8)),node('span',date(m.created_at)));
   li.append(head,node('div',m.body,'radio-item-body'));
   ul.append(li);
  }
  st.textContent=msgs.length?(msgs.length+' message(s) in #'+res.channel):('No messages in #'+res.channel+' yet.');
 }catch(e){st.textContent='Chats unavailable: '+e.message;}
}
async function refreshRadioInbox(controller){
 const ul=el('radio-inbox-list'),st=el('radio-inbox-state'),badge=el('radio-inbox-badge');
 if(!ul)return;
 try{
  const res=await get('/v4/radio/inbox',{controller});
  const items=Array.isArray(res.items)?res.items:[];
  const unread=res.unread_count||0;
  if(badge){badge.textContent=String(unread);badge.hidden=unread===0;}
  ul.replaceChildren();
  for(const it of items){
   const li=node('li',undefined,it.read?'':'radio-unread');
   const head=node('div',undefined,'radio-item-head');
   head.append(node('span','['+it.kind.toUpperCase()+'] '+it.subject+' · from '+it.sender_pilot_id.slice(0,8)),node('span',date(it.created_at)));
   li.append(head,node('div',it.body,'radio-item-body'));
   if(!it.read){
    const btn=node('button','Mark Read');
    btn.type='button';
    btn.style.marginTop='6px';
    btn.addEventListener('click',async()=>{
     btn.disabled=true;
     try{
      const response=await fetch('/v4/radio/inbox/'+encodeURIComponent(it.id)+'/read',{method:'POST',credentials:'same-origin'});
      if(!response.ok)throw Error('Mark read failed ('+response.status+').');
      await refreshRadioInbox();
     }catch(error){
      btn.disabled=false;
      st.textContent=error.message;
     }
    });
    li.append(btn);
   }
   ul.append(li);
  }
  st.textContent=items.length?(items.length+' inbox item(s) · '+unread+' unread'):'Inbox is empty.';
 }catch(e){st.textContent='Inbox unavailable: '+e.message;}
}
async function refreshShipBlobs(controller){
 const tbody=el('radio-blobs-list'),st=el('radio-blobs-state'),pill=el('radio-quota-pill');
 if(!tbody)return;
 try{
  const res=await get('/v4/ship/blobs',{controller});
  const blobs=Array.isArray(res.blobs)?res.blobs:[];
  const used=res.cloud_storage_used_bytes||0,quota=res.cloud_storage_quota_bytes||0;
  if(pill)pill.textContent='Cloud storage: '+fmtBytes(used)+' / '+fmtBytes(quota)+(quota===0?' (Base/Local · text-only)':'');
  tbody.replaceChildren();
  for(const b of blobs){
   const tr=node('tr');
   for(const text of [b.filename,b.content_type,fmtBytes(b.size_bytes),b.sha256.slice(0,16)+'…'])tr.append(node('td',text));
   const idCell=node('td');
   const idValue=node('code',b.id);
   idValue.title='Full content-addressed blob ID';
   idCell.append(idValue);
   tr.append(idCell,node('td',String(b.ref_count)),node('td',date(b.created_at)));
   const action=node('td');
   const link=document.createElement('a');
   link.href='/v4/ship/blobs/'+encodeURIComponent(b.id);
   link.download=b.filename;
   link.rel='noopener';
   link.textContent='Download';
   action.append(link);
   tr.append(action);
   tbody.append(tr);
  }
  st.textContent=blobs.length?(blobs.length+' content-addressed blob(s) stored'):(quota===0?'0 GB Base/Local plan: text-only Radio enabled. Upgrade to 10 GB or 50 GB for Cloud Blobs.':'No cloud blobs uploaded yet.');
 }catch(e){st.textContent='Cloud blobs unavailable: '+e.message;}
}

el('radio-post-form')?.addEventListener('submit',async e=>{
 e.preventDefault();
 const st=el('radio-post-state');st.textContent='Posting…';
 try{
  const r=await fetch('/v4/radio/timeline',{method:'POST',credentials:'same-origin',headers:{'Content-Type':'application/json'},body:JSON.stringify({scope:el('radio-post-scope').value,body:el('radio-post-body').value})});
  const j=await r.json().catch(()=>({}));
  if(!r.ok)throw Error(j.message||j.error||('Failed ('+r.status+')'));
  el('radio-post-body').value='';st.textContent='Broadcast posted.';
  await refreshRadioTimeline();
 }catch(err){st.textContent=err.message;}
});
el('radio-chat-load')?.addEventListener('click',()=>refreshRadioChats());
el('radio-chat-form')?.addEventListener('submit',async e=>{
 e.preventDefault();
 const st=el('radio-chat-state');st.textContent='Sending…';
 try{
  const r=await fetch('/v4/radio/chats',{method:'POST',credentials:'same-origin',headers:{'Content-Type':'application/json'},body:JSON.stringify({channel:el('radio-chat-channel').value,body:el('radio-chat-body').value})});
  const j=await r.json().catch(()=>({}));
  if(!r.ok)throw Error(j.message||j.error||('Failed ('+r.status+')'));
  el('radio-chat-body').value='';st.textContent='Sent to #'+j.channel+'.';
  await refreshRadioChats();
 }catch(err){st.textContent=err.message;}
});
el('radio-inbox-form')?.addEventListener('submit',async e=>{
 e.preventDefault();
 const st=el('radio-inbox-form-state');st.textContent='Sending…';
 try{
  const rec=el('radio-inbox-recipient').value.trim();
  const payload={kind:el('radio-inbox-kind').value,subject:el('radio-inbox-subject').value,body:el('radio-inbox-body').value};
  if(rec)payload.recipient_pilot_id=rec;
  const r=await fetch('/v4/radio/inbox',{method:'POST',credentials:'same-origin',headers:{'Content-Type':'application/json'},body:JSON.stringify(payload)});
  const j=await r.json().catch(()=>({}));
  if(!r.ok)throw Error(j.message||j.error||('Failed ('+r.status+')'));
  el('radio-inbox-subject').value='';el('radio-inbox-body').value='';st.textContent='Delivered to Inbox.';
  await refreshRadioInbox();
 }catch(err){st.textContent=err.message;}
});
el('radio-blob-form')?.addEventListener('submit',async e=>{
 e.preventDefault();
 const st=el('radio-blob-form-state');st.textContent='Uploading…';
 try{
  const fileInput=el('radio-blob-file');
  const file=fileInput&&fileInput.files&&fileInput.files[0];
  let payload={filename:el('radio-blob-name').value.trim(),content_type:el('radio-blob-type').value.trim()||'application/octet-stream'};
  if(file){
   if(!payload.filename)payload.filename=file.name;
   if(file.type)payload.content_type=file.type;
   const buf=new Uint8Array(await file.arrayBuffer());
   let bin='';for(let i=0;i<buf.length;i++)bin+=String.fromCharCode(buf[i]);
   payload.content_base64=btoa(bin);
  }else{
   payload.text=el('radio-blob-text').value;
  }
  const r=await fetch('/v4/ship/blobs',{method:'POST',credentials:'same-origin',headers:{'Content-Type':'application/json'},body:JSON.stringify(payload)});
  const j=await r.json().catch(()=>({}));
  if(!r.ok)throw Error(j.message||j.error||('Upload rejected ('+r.status+')'));
  el('radio-blob-text').value='';if(fileInput)fileInput.value='';
  st.textContent=j.deduplicated?'Deduplicated existing blob (ref_count='+j.blob.ref_count+').':'Blob stored ('+fmtBytes(j.blob.size_bytes)+').';
  await refreshShipBlobs();
 }catch(err){st.textContent=err.message;}
});

// Phase 6: Gateway webhooks and approvals, server transfers, Activity event bus.
(()=>{
 let master=false, identityShip=null, servers=[], busy=false;
 const when=t=>t?new Date(t*1000).toLocaleString('en-IN',{timeZone:'Asia/Kolkata'})+' IST':'—';
 const short=id=>id?String(id).slice(0,8):'—';
 const modeName=m=>m==='level3_backend_executor'?'Level 3 Backend Executor':'Local Direct (IP 1 → IP 2)';
 async function api(path,method='GET',body){
  const opts={method,credentials:'same-origin',cache:'no-store',redirect:'error',headers:{Accept:'application/json'}};
  if(body!==undefined){opts.headers['Content-Type']='application/json';opts.body=JSON.stringify(body);}
  const r=await fetch(path,opts);
  const j=await r.json().catch(()=>({}));
  if(!r.ok)throw Error(j.message||j.error||('Request failed ('+r.status+')'));
  if(method==='GET')return await collectPages(path,j,async next=>{
   const response=await fetch(next,opts);
   const page=await response.json().catch(()=>({}));
   if(!response.ok)throw Error(page.message||page.error||('Request failed ('+response.status+')'));
   return page;
  });
  return j;
 }
 function button(text,fn){const b=node('button',text);b.type='button';b.addEventListener('click',fn);return b;}
 function rows(id,data,cols,empty='No records yet.'){
  const body=el(id);body.replaceChildren();
  if(!data.length){const tr=node('tr'),td=node('td',empty);td.colSpan=cols;tr.append(td);body.append(tr);return;}
  for(const values of data){const tr=node('tr');for(const v of values){const td=node('td');if(v instanceof Node)td.append(v);else td.textContent=v===null||v===undefined?'—':String(v);tr.append(td);}body.append(tr);}
 }
 async function guarded(stateId,fn){
  try{await fn();}catch(e){el(stateId).textContent=e.message;}
 }
 async function identity(){
  const s=await api('/v4/ship');
  master=s.role==='Master'&&s.pilot_kind==='Human';identityShip=s.ship;
  el('p6-ap-submit').textContent=master?'Test AI Guardrail':'Request Approval';
  el('p6-tr-ai').parentElement.hidden=!master;
 }
 async function loadWebhooks(){
  const [w,d]=await Promise.all([api('/v4/webhooks'),api('/v4/webhooks/deliveries')]);
  const ref=el('p6-wh-ref'),prev=ref.value;ref.replaceChildren();
  for(const s of w.webhook_secrets||[]){const o=node('option',s.label);o.value=s.secret_id;ref.append(o);}
  if([...ref.options].some(o=>o.value===prev))ref.value=prev;
  const names=new Map(w.webhooks.map(x=>[x.id,x.name]));
  rows('p6-webhooks',w.webhooks.map(x=>{
   const actions=node('div',undefined,'p6-actions');
   actions.append(button(x.enabled?'Disable':'Enable',()=>guarded('p6-webhooks-state',async()=>{await api('/v4/webhooks/'+x.id+'/toggle','POST',{});await loadWebhooks();})));
   if(x.enabled)actions.append(button('Send test',()=>guarded('p6-webhooks-state',async()=>{el('p6-webhooks-state').textContent='Sending test event…';const r=await api('/v4/webhooks/'+x.id+'/test','POST',{});await loadWebhooks();el('p6-webhooks-state').textContent='Test delivery: '+r.status+(r.last_error?' — '+r.last_error:'');})));
   actions.append(button('Delete',()=>guarded('p6-webhooks-state',async()=>{if(!window.confirm('Delete webhook '+x.name+'?'))return;await api('/v4/webhooks/'+x.id,'DELETE');await loadWebhooks();})));
   return [x.name,x.url,x.topics.join(', '),x.secret_ref?'Vault '+short(x.secret_ref):'Unsigned',x.enabled?'Enabled':'Disabled',actions];
  }),6,'No webhook subscriptions yet.');
  rows('p6-deliveries',d.deliveries.map(x=>[when(x.created_at),names.get(x.subscription_id)||short(x.subscription_id),x.status,x.http_status,x.attempts,x.last_error]),6,'No webhook deliveries yet.');
 }
 async function loadApprovals(){
  const a=await api('/v4/approvals');
  rows('p6-approvals',a.approvals.map(x=>{
   let decision=x.decided_by_master_id?short(x.decided_by_master_id):'—';
   if(x.status==='Pending'&&a.can_decide){
    decision=node('div',undefined,'p6-actions');
    for(const [label,verb] of [['Approve','approve'],['Deny','deny']])decision.append(button(label,()=>guarded('p6-approvals-state',async()=>{
     try{await api('/v4/approvals/'+x.id+'/'+verb,'POST',{});el('p6-approvals-state').textContent=verb==='approve'?'Request approved.':'Request denied.';}
     finally{await loadApprovals();}
    })));
   }
   return [when(x.created_at),x.action_kind,x.target_summary,short(x.requested_by_pilot_id)+' ('+x.requested_by_kind+')',x.status,decision];
  }),6,'No approval requests yet.');
 }
 async function loadTransfers(){
  const t=await api('/v4/transfers');
  servers=t.servers||[];
  el('p6-tr-current').textContent=modeName(t.executor_mode_allowed);
  el('p6-tr-plan').textContent=({base_local:'Base / Local',standard_10g:'Standard (10 GB)',level3_pro_50g:'Level 3 Pro (50 GB)'})[t.plan_tier]||t.plan_tier;
  for(const [i,id] of ['p6-tr-source','p6-tr-dest'].entries()){
   const sel=el(id),prev=sel.value;sel.replaceChildren();
   for(const s of servers){const o=node('option',s.name+(s.address?' ('+s.address+')':''));o.value=s.id;sel.append(o);}
   if(servers.some(s=>s.id===prev))sel.value=prev;else if(servers.length)sel.value=servers[Math.min(i,servers.length-1)].id;
  }
  const name=id=>(servers.find(s=>s.id===id)||{}).name||short(id);
  rows('p6-transfers',t.transfers.map(x=>{
   let action='—';
   if(t.can_execute&&x.status==='Queued'&&x.executor_mode==='level3_backend_executor'){
    action=button('Execute',()=>guarded('p6-transfers-state',async()=>{
     el('p6-transfers-state').textContent='Executing transfer…';
     try{const r=await api('/v4/transfers/'+x.id+'/execute','POST',{});el('p6-transfers-state').textContent='Transfer '+r.transfer.status+'.';}
     finally{await loadTransfers();}
    }));
   }
   return [when(x.created_at),name(x.source_server_id)+':'+x.source_path,name(x.dest_server_id)+':'+x.dest_path,modeName(x.executor_mode),x.status,x.bytes_transferred,x.note,action];
  }),8,'No server transfers yet.');
 }
 function validActivityView(e,a,ship){
  return !!e&&!!a&&e.ship===ship&&a.ship===ship&&Array.isArray(e.events)&&Array.isArray(a.approvals)&&
   e.events.every(v=>v&&v.ship_id===ship&&['Human','AiAgent'].includes(v.actor_kind))&&
   a.approvals.every(v=>v&&v.ship_id===ship);
 }
 async function loadActivity(){
  const currentShip=shipId;
  el('p6-events').replaceChildren();el('p6-approval-history').replaceChildren();
  const [e,a]=await Promise.all([api('/v4/events'),api('/v4/approvals')]);
  if(shipId!==currentShip||document.body.dataset.page!=='activity')return;
  if(!validActivityView(e,a,currentShip))throw Error('Invalid Activity scope');
  rows('p6-events',e.events.map(x=>[when(x.created_at),x.topic,x.summary,short(x.actor_pilot_id)+' ('+x.actor_kind+')',short(x.authorized_by_master_id)]),5,'No Ship events yet.');
  rows('p6-approval-history',a.approvals.map(x=>[when(x.created_at),x.action_kind,x.target_summary,short(x.acted_by_pilot_id||x.requested_by_pilot_id),x.status,short(x.decided_by_master_id),x.decision_note]),7,'No approval history yet.');
 }
 async function loadPage(){
  const p=document.body.dataset.page;
  if(!['gateway','servers','inventory','activity'].includes(p))return;
  try{if(!identityShip||identityShip!==shipId)await identity();}catch(_){return;}
  if(p==='gateway'){
   await Promise.all([
    guarded('p6-webhooks-state',async()=>{el('p6-webhooks-state').textContent='';await loadWebhooks();}),
    guarded('p6-approvals-state',async()=>{await loadApprovals();})
   ]);
  }else if(p==='servers'||p==='inventory')await guarded('p6-transfers-state',loadTransfers);
  else if(p==='activity')await guarded('p6-events-state',async()=>{await loadActivity();el('p6-events-state').textContent='';});
 }
 function signing(){
  const v=el('p6-wh-signing').value;
  el('p6-wh-secret-label').hidden=v!=='custom';
  el('p6-wh-ref-label').hidden=v!=='existing';
  el('p6-wh-secret').required=v==='custom';
  el('p6-wh-ref').required=v==='existing';
 }
 el('p6-wh-signing').addEventListener('change',signing);
 el('p6-webhook-form').addEventListener('submit',e=>{
  e.preventDefault();
  guarded('p6-webhooks-state',async()=>{
   const v=el('p6-wh-signing').value;
   const body={name:el('p6-wh-name').value.trim(),url:el('p6-wh-url').value.trim(),topics:el('p6-wh-topics').value.split(',').map(x=>x.trim()).filter(Boolean),enabled:true};
   if(v==='generate')body.generate_secret=true;
   if(v==='custom')body.secret_value=el('p6-wh-secret').value;
   if(v==='existing')body.secret_ref=el('p6-wh-ref').value;
   const r=await api('/v4/webhooks','POST',body);
   el('p6-webhook-form').reset();signing();
   const box=el('p6-wh-generated');box.replaceChildren();box.hidden=!r.generated_secret;
   if(r.generated_secret)box.append(node('p','Save this signing secret now. It will not be shown again.'),node('code',r.generated_secret),button('Dismiss',()=>{box.replaceChildren();box.hidden=true;}));
   await loadWebhooks();el('p6-webhooks-state').textContent='Webhook saved.';
  });
 });
 el('p6-approval-form').addEventListener('submit',e=>{
  e.preventDefault();
  guarded('p6-approvals-state',async()=>{
   await api('/v4/approvals','POST',{action_kind:el('p6-ap-action').value,target_summary:el('p6-ap-target').value.trim(),payload_json:{},simulate_ai:master});
   el('p6-ap-target').value='';await loadApprovals();
   el('p6-approvals-state').textContent='Approval requested; the Master was notified in Radio Inbox.';
  });
 });
 el('p6-transfer-form').addEventListener('submit',e=>{
  e.preventDefault();
  guarded('p6-transfers-state',async()=>{
   try{
    const r=await api('/v4/transfers','POST',{source_server_id:el('p6-tr-source').value,dest_server_id:el('p6-tr-dest').value,source_path:el('p6-tr-source-path').value.trim(),dest_path:el('p6-tr-dest-path').value.trim(),executor_mode:el('p6-tr-mode').value,simulate_ai:master&&el('p6-tr-ai').checked});
    el('p6-transfers-state').textContent='Transfer '+r.transfer.status+'.';
   }finally{await loadTransfers();}
  });
 });
 el('p6-webhooks-refresh').addEventListener('click',()=>guarded('p6-webhooks-state',loadWebhooks));
 el('p6-approvals-refresh').addEventListener('click',()=>guarded('p6-approvals-state',loadApprovals));
 el('p6-transfers-refresh').addEventListener('click',()=>guarded('p6-transfers-state',loadTransfers));
 el('p6-events-refresh').addEventListener('click',()=>guarded('p6-events-state',loadActivity));
 const observer=new MutationObserver(()=>{loadPage();});
 observer.observe(document.body,{attributes:true,attributeFilter:['data-page']});
 window.addEventListener('arcum-ship-refreshed',()=>{identityShip=null;el('p6-wh-generated').replaceChildren();el('p6-wh-generated').hidden=true;loadPage();});
 setInterval(async()=>{
  if(busy||document.hidden||document.body.dataset.page!=='activity')return;
  busy=true;try{await guarded('p6-events-state',loadActivity);}finally{busy=false;}
 },10000);
 signing();
})();


// Phase 8 enrollment: new read-only bulk flow only in Servers / Inventory.
// Legacy per-device access remains the existing separate control.
function bulkState(){return resetBulkEnrollment.state??={epoch:0,controller:null,timer:null};}
function resetBulkEnrollment(close=false){
 const state=bulkState();state.epoch++;state.controller?.abort();state.controller=null;clearTimeout(state.timer);
 el('phase8-token').value='';el('phase8-install-command').textContent='';el('phase8-token-result').hidden=true;
 el('phase8-enroll-result').textContent='';el('phase8-enroll-form').querySelector('button[type=submit]').disabled=false;
 resetIdentityView();resetAgentAudit();
 if(close)el('phase8-enroll-panel').hidden=true;
}
function bulkAllowed(){return uuid(shipId)&&!el('enroll-open').hidden&&(page==='servers'||page==='inventory');}
function updateBulkEnrollment(){el('phase8-enroll-open').hidden=!bulkAllowed();if(!bulkAllowed())resetBulkEnrollment(true);}
el('phase8-enroll-open').addEventListener('click',()=>{
 if(!bulkAllowed())return;
 resetBulkEnrollment();el('phase8-enroll-panel').hidden=false;el('phase8-enroll-panel').scrollIntoView({block:'start'});
 const select=el('phase8-revoke-resource');select.replaceChildren();
 const blank=node('option','Select a server');blank.value='';select.append(blank);
 for(const r of inventoryData?.resources.filter(isServer)||[]){const o=node('option',r.name);o.value=r.id;select.append(o);}

});
el('phase8-enroll-close').addEventListener('click',()=>resetBulkEnrollment(true));
el('phase8-enroll-form').addEventListener('submit',async e=>{
 e.preventDefault();if(!bulkAllowed())return;
 resetBulkEnrollment();const ship=shipId,state=bulkState(),epoch=state.epoch;
 const count=Number(el('phase8-count').value),ttl=Number(el('phase8-ttl').value);
 if(!Number.isSafeInteger(count)||count<1||count>100||![300,600,900].includes(ttl))return;
 const expires_at=Math.floor(Date.now()/1000)+ttl;
 const controller=state.controller=new AbortController();
 const current=()=>state.epoch===epoch&&shipId===ship&&bulkAllowed()&&!el('phase8-enroll-panel').hidden;
 const button=e.target.querySelector('button[type=submit]');button.disabled=true;
 const timeout=setTimeout(()=>controller.abort(),READ_TIMEOUT_MS);
 try{
  const r=await fetch('/v4/enroll/tokens',{method:'POST',credentials:'same-origin',cache:'no-store',redirect:'error',
     headers:{'Content-Type':'application/json'},body:JSON.stringify({expected_ship:ship,count,expires_at}),signal:controller.signal});
  if(!current())return;
  if(!r.ok)throw Error('Enrollment token request refused ('+r.status+').');
  const j=await r.json();
  if(!current())return;
  if(j.count!==count||j.expires_at!==expires_at||j.initial_permissions!=='read-only'||!(/^[a-f0-9-]{36}\.[a-f0-9]{64}$/).test(j.token))throw Error('Invalid enrollment result.');
  el('phase8-token').value=j.token;
  el('phase8-install-command').textContent="curl --fail --proto '=https' --output arcum-install.sh "+location.origin+"/v4/enroll/install.sh && sh arcum-install.sh";
  el('phase8-token-result').hidden=false;
  el('phase8-enroll-result').textContent='Read-only enrollment for '+count+' server(s); token expires '+date(expires_at)+'.';
  state.timer=setTimeout(()=>{if(current()){resetBulkEnrollment();el('phase8-enroll-result').textContent='Enrollment token expired.';}},Math.max(0,expires_at*1000-Date.now()));
 }catch(err){if(current())el('phase8-enroll-result').textContent=err.name==='AbortError'?'Issuance unconfirmed. Read current inventory before retrying.':err.message;}
 finally{clearTimeout(timeout);if(current())button.disabled=false;}
});
el('phase8-token-copy').addEventListener('click',async()=>{
 if(!bulkAllowed()||el('phase8-token-result').hidden||!el('phase8-token').value)return;
 try{await navigator.clipboard.writeText(el('phase8-token').value);el('phase8-enroll-result').textContent='Token copied. Keep it private.';}catch{el('phase8-enroll-result').textContent='Clipboard unavailable.';}
});
el('phase8-command-copy').addEventListener('click',async()=>{
 if(!bulkAllowed()||el('phase8-token-result').hidden)return;
 try{await navigator.clipboard.writeText(el('phase8-install-command').textContent);}catch{el('phase8-enroll-result').textContent='Clipboard unavailable.';}
});

// Ship-local bindings only. Never infer runtime availability from registration.
function resetBindings(message=''){
 const state=resetBindings.state??={epoch:0};
 state.epoch++;
 state.controller?.abort();
 el('providers-list').replaceChildren();
 el('providers-status').textContent=message;
 el('providers-add').hidden=true;
 el('providers-add').reset();
 resetProviderKey();
 el('providers-read').disabled=false;
 return state;
}
async function shipBindings(change){
 const ship=shipId;
 if(!uuid(ship)||page!=='gateway')return;
 const master=!el('enroll-open').hidden;
 if(change&&(!master||change.ship!==ship))return;
 const state=resetBindings('Reading Ship bindings…'),epoch=state.epoch;
 const current=()=>state.epoch===epoch&&shipId===ship&&page==='gateway';
 const controller=state.controller=new AbortController();
 el('providers-read').disabled=true;
 const timer=setTimeout(()=>controller.abort(),READ_TIMEOUT_MS);
 let saved=false;
 try{
  if(change){
   const remove=change.id!==undefined;
   if(remove&&!uuid(change.id))throw Error();
   const request=fetch('/v4/gateway/providers'+(remove?'/'+change.id:''),{
    method:remove?'DELETE':'POST',credentials:'same-origin',cache:'no-store',redirect:'error',
    signal:controller.signal,headers:{'Content-Type':'application/json'},
    body:remove?undefined:JSON.stringify({expected_ship:ship,expected_pilot:resetBindings.pilot,provider:change.kind,name:change.name,secret_value:change.secret})
   });
   delete change.secret;
   const r=await request;
   if(!current())return;
   if(r.status!==(remove?204:201))throw Error();
   if(!remove){
    const result=await r.json();
    if(!current())return;
    if(result.binding?.ship!==ship||result.binding.kind!==change.kind||result.has_vault_secret!==(change.kind!=='local_llm')||!uuid(result.binding.id)
       ||result.canonical_activation!=='not_granted_by_registration')throw Error();
    change.id=result.binding.id;
   }
   saved=true;
  }
  const c=await get('/v4/gateway/catalog',{controller});
  if(!current())return;
  if(c.ship!==ship||!uuid(c.pilot)||c.pilot!==resetBindings.pilot||!Array.isArray(c.registered))throw Error();
  const ids=new Set(),rows=document.createDocumentFragment();
  for(const {binding:b,name,has_vault_secret:vault} of c.registered){
   if(b.ship!==ship||!uuid(b.id)||ids.has(b.id)||typeof name!=='string'||typeof vault!=='boolean'
      ||typeof b.enabled!=='boolean'||!Number.isSafeInteger(b.revision)||b.revision<1
      ||!['local_llm','open_ai','hugging_face'].includes(b.kind))throw Error();
   ids.add(b.id);
   const row=node('li',name+' · '+b.kind+' · '+(b.enabled?'Enabled':'Disabled')+' · revision '+b.revision+(vault?' · Vault linked':''));
   if(master&&b.enabled){
    const button=node('button','Disable binding');
    button.type='button';
    button.addEventListener('click',()=>{
     if(current()&&confirm('Disable this Ship binding?'))shipBindings({ship,id:b.id});
    });
    row.append(' ',button);
   }
   if(b.enabled&&uuid(c.pilot)&&vault===(b.kind!=='local_llm'))providerActions(row,c,b,current,controller,master);
   rows.append(row);
  }
  if(change&&!c.registered.some(({binding:b})=>b.id===change.id&&(change.name?b.kind===change.kind:!b.enabled)))throw Error();
  el('providers-list').replaceChildren(rows);
  el('providers-status').textContent=(saved?'Change verified. ':'')+ids.size+' registered on this Ship.';
  el('providers-add').hidden=!master;
 }catch{
  if(current())resetBindings(change?'Change unconfirmed. Read bindings before retrying.':'Ship bindings unavailable. Refresh your session or check access.');
 }finally{
  clearTimeout(timer);
  if(current())el('providers-read').disabled=false;
 }
}
el('providers-read').addEventListener('click',()=>shipBindings());
el('providers-add').addEventListener('submit',e=>{
 e.preventDefault();
 const name=el('providers-name').value.trim();
 const kind=el('providers-kind').value;
 const secret=kind==='local_llm'?undefined:el('providers-key').value;
 el('providers-key').value='';
 if(kind!=='local_llm'&&(!secret||!/^[!-~]{1,4096}$/.test(secret)||!isSecureContext||location.protocol!=='https:')){
  el('providers-status').textContent='A valid Vault key and HTTPS are required.';
  return;
 }
 if(name&&!e.currentTarget.hidden)shipBindings({ship:shipId,name,kind,secret});
});

function resetProviderKey(){
 const local=el('providers-kind').value==='local_llm',key=el('providers-key');
 key.value='';
 key.disabled=local;
 key.required=!local;
 el('providers-key-wrap').hidden=local;
 el('providers-submit').textContent=local?'Register local LLM':'Register with Vault';
}
el('providers-kind').addEventListener('change',resetProviderKey);
window.addEventListener('pagehide',()=>resetBindings());
const gatewayBytes=(v,n)=>Array.isArray(v)&&v.length===n&&v.every(x=>Number.isInteger(x)&&x>=0&&x<=255);
async function receiptText(reply,params,limit){
 const bytes=reply.payload;
 if(!bytes?.length||bytes.length>8192||!gatewayBytes(bytes,bytes.length))throw Error();
 const r=JSON.parse(new TextDecoder('utf-8',{fatal:true}).decode(Uint8Array.from(bytes)));
 const hash=await crypto.subtle.digest('SHA-256',Uint8Array.from(params.payload));
 const digest=Array.from(new Uint8Array(hash),x=>x.toString(16).padStart(2,'0')).join('');
 const proof=r.workload_receipt;
 if(JSON.stringify(r.nonce)!==JSON.stringify(params.nonce)||r.request_digest!==digest||
    !Number.isInteger(r.tokens)||r.tokens<1||r.tokens>limit||typeof r.text!=='string'||!r.text.trim()||
    new TextEncoder().encode(r.text).length>4096||r.text.includes('\0')||
    !/^[a-f0-9]{64}$/.test(r.metadata_digest)||!r.caller||
    proof?.mode!=='host_managed_not_fully_activated'||!(proof.task_id>0&&proof.attempt>0)||
    !/^[a-f0-9]{64}$/.test(proof.artifact_metadata_digest)||
    ![proof.admission,proof.execution].every(v=>gatewayBytes(v,32)&&v.some(Boolean)))throw Error();
 return r.text+'\n'+r.tokens+' measured tokens · Host-managed receipt · request '+digest;
}
function providerActions(row,c,b,current,controller,master){
 const p=c.platform,now=()=>Math.floor(Date.now()/1000);
 const provider={local_llm:'ai.local-llm',open_ai:'ai.openai',hugging_face:'ai.huggingface'}[b.kind];
 const out=node('pre','No qualified operation in the current catalogue.','mcp-output');
 out.setAttribute('role','status');
 row.append(out);
 if(c.platform_status!=='current'||p?.guard!=='required_per_call'||!Number.isSafeInteger(p.revision)||p.revision<1||
    !Number.isSafeInteger(p.expires)||p.expires<=now()||!/^[a-f0-9]{64}$/.test(p.digest)||!Array.isArray(p.services))return;
 const services=p.services.filter(s=>s.provider===provider);
 if(services.length!==1)return;
 const {service,operations}=services[0];
 const health=master&&operations.find(op=>op==='health'||op==='provider.health');
 const labVault=c.lab_vault_custody===true&&b.kind!=='local_llm';
 const vaultInfer=labVault&&operations.includes('ai.infer');
 const infer=(b.kind==='local_llm'&&service==='ai.local-inference'&&operations.includes('ai.infer'))||vaultInfer;
 if(!health&&!infer)return;
 const expected={ship:c.ship,pilot:c.pilot,revision:b.revision};
 const prompt=node('textarea'),limit=node('input'),buttons=[];
 prompt.placeholder='Prompt for the local model';
 prompt.maxLength=2048;
 limit.type='number';limit.min='1';limit.max='128';limit.value='12';
 out.textContent=service+' · catalogue '+p.revision+' · expires '+new Date(p.expires*1000).toISOString();
 function button(label,op){
  const control=node('button',label);
  control.type='button';
  control.addEventListener('click',()=>send(op));
  buttons.push(control);
  row.append(control);
 }
 if(health)button('Test provider',health);
 if(infer){
  const label=node('label',vaultInfer?'Prompt':'Local prompt'),count=node('label','Maximum tokens');
  label.append(prompt);count.append(limit);row.append(label,count);
  button(vaultInfer?'Prepare Vault invocation':'Run local inference','ai.infer');
 }
 let pending=null,busy=false,preparedVault=null;
 function expire(){
  if(!current())return;
  const remaining=(pending?.params.expires??p.expires)-now();
  if(remaining>0){timer=setTimeout(expire,Math.min(remaining*1000,2147483647));return;}
  pending=null;prompt.value='';buttons.forEach(x=>x.disabled=true);
  out.textContent='Expired. Read Ship providers again.';
 }
 let timer;
 controller.signal.addEventListener('abort',()=>clearTimeout(timer),{once:true});
 expire();
 async function send(operation){
  if(!current()||busy||now()>=p.expires)return;
  const test=operation!=='ai.infer',max_tokens=pending?.limit??Number(limit.value);
  if(!test&&!pending&&(!prompt.value.trim()||new TextEncoder().encode(prompt.value).length>2048||
     prompt.value.includes('\0')||!Number.isInteger(max_tokens)||max_tokens<1||max_tokens>128)){
   out.textContent='Enter a prompt up to 2048 bytes and a token limit from 1 to 128.';return;
  }
  const payload=Array.from(new TextEncoder().encode(JSON.stringify(test?{}:{prompt:prompt.value,max_tokens})));
  if(payload.length>4096){out.textContent='Encoded prompt exceeds 4096 bytes.';return;}
  if(labVault&&!preparedVault){
   preparedVault={service,operation,payload,revision:p.revision,digest:p.digest,
    expires:Math.min(p.expires,now()+120),nonce:Array.from(crypto.getRandomValues(new Uint8Array(16)))};
   buttons.forEach((x,n)=>{
    const ops=[];if(health)ops.push(health);if(infer)ops.push('ai.infer');
    x.disabled=ops[n]!==operation;
    if(ops[n]===operation)x.textContent='Submit approved Vault request';
   });
   prompt.disabled=limit.disabled=true;
   out.textContent='Awaiting Vault approval. Prepare the approval for this exact request, then submit it.\n'+
    JSON.stringify({action:test?'test':'invoke',provider_id:b.id,params:preparedVault},null,2);
   timer=setTimeout(()=>{if(current()){
    buttons.forEach(x=>x.disabled=true);preparedVault=null;
    out.textContent='Expired. Read Ship providers again.';busy=true;
   }},Math.max(0,preparedVault.expires-now())*1000);
   return;
  }
  if(labVault&&preparedVault.operation!==operation)return;
  const params=preparedVault??pending?.params??{service,operation,payload,revision:p.revision,digest:p.digest,
   expires:Math.min(p.expires,now()+120),nonce:Array.from(crypto.getRandomValues(new Uint8Array(16)))};
  if(now()>=params.expires||params.operation!==operation)return;
  if(!test)prompt.value='';
  const body=test?{expected,probe:params}:{expected,provider_id:b.id,params,approval_id:pending?.id};
  busy=true;buttons.forEach(x=>x.disabled=true);
  out.textContent='Waiting for canonical AMF…';
  const timeout=setTimeout(()=>{if(current())resetBindings('Outcome unknown. Check activity before retrying.');},125000);
  try{
   const response=await fetch(test?'/v4/gateway/providers/'+b.id+'/test':'/v4/gateway/invoke',{
    method:'POST',credentials:'same-origin',cache:'no-store',redirect:'error',signal:controller.signal,
    headers:{'Content-Type':'application/json'},body:JSON.stringify(body)});
   const result=await response.json();
   if(!current()||now()>=params.expires)throw Error();
   if(!test&&!pending&&response.status===403&&result.error==='approval_required'&&uuid(result.approval_id)){
    pending={id:result.approval_id,params,limit:max_tokens};
    prompt.disabled=limit.disabled=true;
    const retry=buttons.at(-1);
    retry.textContent='Submit approved request';retry.disabled=false;
    out.textContent='Awaiting Master approval '+pending.id+'. Submit only after approval.';
    busy=false;clearTimeout(timer);expire();return;
   }
   if(!response.ok)throw Error();
   if(labVault){
    if(result?.vault_closed!==true||!Number.isInteger(result.provider_status)||result.provider_status<100||result.provider_status>599)throw Error();
    preparedVault=null;busy=true;clearTimeout(timer);
    buttons.forEach(x=>x.disabled=true);
    out.textContent='Vault closed after provider response '+result.provider_status+'. Read Ship providers again before a new action.';
    return;
   }
   const message=test?'AMF probe returned. Health is unverified.':await receiptText(result,params,max_tokens);
   if(!current()||now()>=params.expires)throw Error();
   if(test){
    // A probe response without independent health evidence is not a
    // qualified success; require an explicit catalogue refresh.
    out.textContent=message+' Read Ship providers again before a new action.';
    return;
   }
   // Only a verified receipt permits a fresh, explicitly entered action.
   // Never reuse an approval, nonce or payload, and never auto-resubmit.
   pending=null;busy=false;prompt.disabled=limit.disabled=false;
   buttons.at(-1).textContent='Run local inference';
   clearTimeout(timer);
   if(now()<p.expires){
    buttons.forEach(x=>x.disabled=false);
    out.textContent=message;
    timer=setTimeout(expire,Math.min((p.expires-now())*1000,2147483647));
   }else expire();
  }catch{
   if(current())out.textContent='No verified result. Check activity before retrying.';
  }finally{clearTimeout(timeout);}
 }
}


// Exact current Phase 8 generation metadata. Never infer authority from a
// resource name, cached inventory card or previous status response.
function resetIdentityView(){
 const state=resetIdentityView.state??={epoch:0,controller:null,value:null};state.epoch++;
 state.controller?.abort();state.controller=null;state.value=null;
 el('phase8-revoke').hidden=true;el('phase8-renew').hidden=true;el('phase8-identity-result').textContent='';
 return state;
}
async function readEnrollmentIdentity(revoke=false){
 if(!bulkAllowed()||el('phase8-enroll-panel').hidden)return;
 const ship=shipId,resource=el('phase8-revoke-resource').value;
 if(!uuid(resource))return;
 const previous=resetIdentityView.state?.value;
 if(revoke&&(!previous?.active||previous.ship!==ship||previous.resource!==resource||!confirm('Revoke this exact enrolled identity?')))return;
 const state=resetIdentityView(),epoch=state.epoch,controller=state.controller=new AbortController();
 const current=()=>state.epoch===epoch&&shipId===ship&&bulkAllowed()&&!el('phase8-enroll-panel').hidden&&resource===el('phase8-revoke-resource').value;
 const timer=setTimeout(()=>controller.abort(),READ_TIMEOUT_MS);
 try{
  if(revoke){
   const r=await fetch('/v4/enroll/revoke',{method:'POST',credentials:'same-origin',cache:'no-store',redirect:'error',
     headers:{'Content-Type':'application/json'},body:JSON.stringify({resource,generation:previous.generation_id,request:crypto.randomUUID()}),signal:controller.signal});
   if(!current())return;
   if(r.status!==204)throw Error('Revocation refused or unconfirmed.');
  }
  const v=await get('/v4/enroll/identity/'+resource,{controller});
  if(!current())return;
  if(v.ship!==ship||v.resource!==resource||!uuid(v.generation_id)||!Number.isSafeInteger(v.generation)||v.generation<1||
      typeof v.active!=='boolean'||typeof v.expired!=='boolean'||v.read_only!==true||!Number.isSafeInteger(v.expires_at))throw Error('Identity evidence unavailable.');
  if(revoke&&(v.active||v.generation_id!==previous.generation_id))throw Error('Revocation unconfirmed.');
  state.value=v;
  el('phase8-identity-result').textContent=(revoke?'Revocation verified. ':'')+'Generation '+v.generation+' · '+(v.active?(v.expired?'Expired':'Active'):'Revoked')+' · read-only';
  el('phase8-revoke').hidden=!v.active;el('phase8-renew').hidden=!v.active;
 }catch(err){if(current())el('phase8-identity-result').textContent=err.name==='AbortError'?'Identity outcome unknown. Read again before acting.':err.message;}
 finally{clearTimeout(timer);}
}
el('phase8-revoke-resource').addEventListener('change',resetIdentityView);
el('phase8-identity-read').addEventListener('click',()=>readEnrollmentIdentity());
el('phase8-revoke').addEventListener('click',()=>readEnrollmentIdentity(true));

el('phase8-renew').addEventListener('click',async()=>{
 const v=resetIdentityView.state?.value;
 if(!bulkAllowed()||!v?.active||v.ship!==shipId||v.resource!==el('phase8-revoke-resource').value)return;
 const ship=shipId,resource=v.resource,generation=v.generation_id;
 resetBulkEnrollment();
 const state=bulkState(),epoch=state.epoch,controller=state.controller=new AbortController();
 const current=()=>state.epoch===epoch&&shipId===ship&&bulkAllowed()&&!el('phase8-enroll-panel').hidden&&el('phase8-revoke-resource').value===resource;
 const expires_at=Math.floor(Date.now()/1000)+600;
 const timer=setTimeout(()=>controller.abort(),READ_TIMEOUT_MS);
 el('phase8-enroll-result').textContent='Minting exact read-only renewal…';
 try{
  const response=await fetch('/v4/enroll/renew-token',{method:'POST',credentials:'same-origin',cache:'no-store',redirect:'error',
   headers:{'Content-Type':'application/json'},body:JSON.stringify({expected_ship:ship,resource,generation,expires_at}),signal:controller.signal});
  if(!current())return;
  if(!response.ok)throw Error('Renewal request refused ('+response.status+').');
  const j=await response.json();
  if(!current())return;
  if(j.renewal!==true||j.count!==1||j.expires_at!==expires_at||j.initial_permissions!=='read-only'||!(/^[a-f0-9-]{36}\.[a-f0-9]{64}$/).test(j.token))throw Error('Invalid renewal result.');
  el('phase8-token').value=j.token;
  el('phase8-install-command').textContent="curl --fail --proto '=https' --output arcum-install.sh "+location.origin+"/v4/enroll/install.sh && sh arcum-install.sh";
  el('phase8-token-result').hidden=false;
  el('phase8-enroll-result').textContent='Renew only on the same enrolled device; its permanent identity and read-only scope stay unchanged. Token expires '+date(expires_at)+'.';
  state.timer=setTimeout(()=>{if(current()){resetBulkEnrollment();el('phase8-enroll-result').textContent='Renewal token expired.';}},Math.max(0,expires_at*1000-Date.now()));
 }catch(err){if(current())el('phase8-enroll-result').textContent=err.name==='AbortError'?'Renewal issuance unconfirmed. Read identity before retrying.':err.message;}
 finally{clearTimeout(timer);}
});


// Explicit Master audit history request. No hidden refresh or trusted
// health/closure inference from the device's signed self-report.
function resetAgentAudit(){
 const state=resetAgentAudit.state??={epoch:0,controller:null};state.epoch++;
 state.controller?.abort();state.controller=null;
 el('phase8-audit-result').textContent='';
 el('phase8-audit-read').disabled=false;
 return state;
}
async function readAgentAudit(){
 if(!bulkAllowed()||el('phase8-enroll-panel').hidden)return;
 const ship=shipId,state=resetAgentAudit(),epoch=state.epoch,controller=state.controller=new AbortController();
 const current=()=>state.epoch===epoch&&shipId===ship&&bulkAllowed()&&!el('phase8-enroll-panel').hidden;
 const timer=setTimeout(()=>controller.abort(),READ_TIMEOUT_MS);
 el('phase8-audit-read').disabled=true;
 try{
  const v=await get('/v4/agent/audit',{controller});
  if(!current())return;
  if(v.ship!==ship||v.source!=='signed_device_self_report'||v.closure_authority!==false||
     !Array.isArray(v.events)||v.events.length>128)throw Error();
  const seen=new Set(), lines=[];
  for(const e of v.events){
   if(!uuid(e.id)||seen.has(e.id)||!uuid(e.resource)||!uuid(e.connector)||
      !Number.isSafeInteger(e.generation)||e.generation<1||!Number.isSafeInteger(e.observed_at)||e.observed_at<1||
      !['online','offline','audit'].includes(e.kind)||typeof e.code!=='string'||!(/^[a-z0-9._-]{1,64}$/).test(e.code))throw Error();
   seen.add(e.id);
   lines.push(date(e.observed_at)+' · '+e.code+' · '+e.resource+' · generation '+e.generation);
  }
  el('phase8-audit-result').textContent=lines.length?lines.join('\n'):'No signed device audit retained.';
 }catch{if(current())el('phase8-audit-result').textContent='Signed device audit unavailable.';}
 finally{clearTimeout(timer);if(current())el('phase8-audit-read').disabled=false;}
}
el('phase8-audit-read').addEventListener('click',readAgentAudit);

// Zero App Client · Account, Ship & Crew UI controller
(function initZeroAppAccountPanel() {
  const statusEl = document.getElementById("acc-status");
  if (!statusEl) return;
  let activeShipId = null, accountId = null, meGeneration = 0, crewGeneration = 0;

  function clearCrewView() {
    ++crewGeneration;
    document.getElementById("acc-crew-list").textContent = "";
    document.getElementById("acc-issued-invites").replaceChildren();
    document.getElementById("account-crew-activity").hidden = true;
    document.getElementById("acc-activity-ship").textContent = "";
    document.getElementById("acc-activity-events").replaceChildren();
  }

  function setStatus(msg) {
    statusEl.textContent = msg;
  }

  async function api(method, url, body) {
    const headers = { "Accept": "application/json" };
    if (body !== undefined) headers["Content-Type"] = "application/json";
    // The account session is held only by the HttpOnly account cookie.
    // Never duplicate it in a browser-readable bearer header.
    const res = await fetch(url, {
      method,
      headers,
      credentials: "same-origin",
      body: body !== undefined ? JSON.stringify(body) : undefined,
    });
    const data = await res.json().catch(() => ({}));
    if (!res.ok) throw new Error(data.error || ("HTTP " + res.status));
    return data;
  }

  async function refreshMe() {
    const generation = ++meGeneration;
    const previousAccount = accountId, previousShip = activeShipId;
    accountId = null;
    clearCrewView();
    try {
      const data = await api("GET", "/v4/accounts/me");
      if (generation !== meGeneration) return;
      const acc = data.account || {};
      if (!uuid(acc.account_id)) throw new Error("Invalid account identity");
      accountId = acc.account_id;
      document.getElementById("acc-handle").textContent = (acc.handle || "—") + " (" + (acc.account_kind || "") + ")";
      document.getElementById("acc-role").textContent = data.role || "spectator";
      document.getElementById("acc-level").textContent = acc.membership_level || "—";
      const slots = acc.server_slot_limit && acc.server_slot_limit.fixed !== undefined
        ? acc.server_slot_limit.fixed + " servers"
        : "100+ servers";
      const storage = acc.cloud_storage_quota_bytes !== null && acc.cloud_storage_quota_bytes !== undefined
        ? Math.round(acc.cloud_storage_quota_bytes / (1024 * 1024 * 1024)) + " GB"
        : "TBD";
      document.getElementById("acc-quotas").textContent = slots + " / " + storage;

      const ships = Array.isArray(data.ships) ? data.ships : [];
      activeShipId = ships.some((s) => previousAccount === accountId && s.ship?.ship_id === previousShip)
        ? previousShip : (ships[0]?.ship?.ship_id || null);
      document.getElementById("crew-ship-id").value = activeShipId || "";

      const invBox = document.getElementById("acc-pending-invites");
      const invites = data.pending_invites || [];
      invBox.innerHTML = "";
      if (invites.length > 0) {
        const h = document.createElement("h4");
        h.textContent = "Pending Crew Invitations";
        invBox.appendChild(h);
        invites.forEach((inv) => {
          const row = document.createElement("div");
          row.textContent = "Ship " + inv.ship_id + " (invited by " + inv.invited_by_account_id + ") ";
          const btn = document.createElement("button");
          btn.type = "button";
          btn.textContent = "Accept Invite";
          btn.addEventListener("click", async () => {
            if (generation !== meGeneration || !uuid(inv.invitation_id)) return;
            btn.disabled = true;
            try {
              await api("POST", "/v4/accounts/invites/" + inv.invitation_id + "/accept");
              if (generation !== meGeneration) return;
              setStatus("Invitation accepted. You are now Crew.");
              await refreshMe();
            } catch (err) {
              if (generation === meGeneration) setStatus("Accept failed: " + err.message);
            } finally {
              btn.disabled = false;
            }
          });
          row.appendChild(btn);
          invBox.appendChild(row);
        });
      }
      if (activeShipId) await refreshCrew(activeShipId);
    } catch (_) {
      if (generation !== meGeneration) return;
      accountId = null;
      activeShipId = null;
      for (const id of ["acc-handle", "acc-role", "acc-level", "acc-quotas"]) {
        document.getElementById(id).textContent = "—";
      }
      document.getElementById("crew-ship-id").value = "";
      document.getElementById("acc-pending-invites").replaceChildren();
      clearCrewView();
    }
  }

  async function refreshCrew(shipId) {
    clearCrewView();
    const generation = crewGeneration, expectedAccount = accountId;
    if (!uuid(shipId) || !uuid(expectedAccount)) return;
    const current = () => generation === crewGeneration && accountId === expectedAccount;
    const box = document.getElementById("acc-crew-list");
    try {
      const data = await api("GET", "/v4/accounts/ships/" + shipId + "/crew");
      if (!current()) return;
      const members = Array.isArray(data.memberships) ? data.memberships : [];
      const actor = members.find((m) => m.user_id === expectedAccount && m.active === true && m.ship_id === shipId);
      if (data.ship?.ship_id !== shipId || !actor || actor.role !== data.viewer_role) {
        throw new Error("No verified current Crew view");
      }
      activeShipId = shipId;
      box.textContent = "Ship " + shipId + " (" + (data.ship_type || "no servers yet") + ") — Members: " +
        members.map((m) => m.user_id + " [" + m.role + (m.active ? "" : ", revoked") + "]").join(", ");

      if (data.viewer_role === "Master") {
        const issued = document.getElementById("acc-issued-invites");
        for (const inv of (Array.isArray(data.invites) ? data.invites : [])) {
          if (inv.ship_id !== shipId || inv.state !== "pending" || !uuid(inv.invitation_id)) continue;
          const row = document.createElement("div");
          row.textContent = "Pending invitation to " + inv.invited_account_id + " ";
          const revoke = document.createElement("button");
          revoke.type = "button";
          revoke.textContent = "Revoke invitation";
          revoke.addEventListener("click", async () => {
            if (!current() || !window.confirm("Revoke this pending Crew invitation?")) return;
            revoke.disabled = true;
            try {
              await api("POST", "/v4/accounts/ships/" + shipId + "/invites/" + inv.invitation_id + "/revoke");
              if (!current()) return;
              setStatus("Crew invitation revoked.");
              await refreshCrew(shipId);
            } catch (err) {
              if (current()) setStatus("Revoke invitation failed: " + err.message);
            } finally {
              revoke.disabled = false;
            }
          });
          row.appendChild(revoke);
          issued.appendChild(row);
        }
      }

      const events = document.getElementById("acc-activity-events");
      for (const event of (Array.isArray(data.audit) ? data.audit : [])) {
        if (event.ship_id !== shipId) continue;
        const row = document.createElement("li");
        row.textContent = String(event.action) + " · Target " + String(event.target_account_id) +
          " · Registrar " + String(event.registrar_account_id) + " (" + String(event.registrar_kind) + ")" +
          " · " + String(event.occurred_at);
        events.appendChild(row);
      }
      if (!events.childElementCount) {
        const row = document.createElement("li");
        row.textContent = "No account/Crew events retained for this Ship.";
        events.appendChild(row);
      }
      document.getElementById("acc-activity-ship").textContent = "Ship " + shipId;
      document.getElementById("account-crew-activity").hidden = false;
    } catch (_) {
      if (current()) clearCrewView();
    }
  }

  const regForm = document.getElementById("acc-register-form");
  regForm.addEventListener("submit", async (e) => {
    e.preventDefault();
    const fd = new FormData(regForm);
    try {
      const data = await api("POST", "/v4/accounts/register", {
        handle: fd.get("handle"),
        display_name: fd.get("display_name"),
        account_kind: fd.get("account_kind"),
        password: fd.get("password"),
      });
      setStatus("Registered " + data.account.handle + " as " + data.role + " (" + data.account.membership_level + ").");
      regForm.reset();
    } catch (err) {
      setStatus("Register failed: " + err.message);
    }
  });

  const loginForm = document.getElementById("acc-login-form");
  loginForm.addEventListener("submit", async (e) => {
    e.preventDefault();
    const fd = new FormData(loginForm);
    try {
      const data = await api("POST", "/v4/accounts/login", {
        handle: fd.get("handle"),
        password: fd.get("password"),
      });
      setStatus("Signed in as " + data.account.handle + " (" + data.role + ").");
      loginForm.reset();
      await refreshMe();
    } catch (err) {
      setStatus("Login failed: " + err.message);
    }
  });

  const shipForm = document.getElementById("acc-create-ship-form");
  shipForm.addEventListener("submit", async (e) => {
    e.preventDefault();
    const fd = new FormData(shipForm);
    try {
      const data = await api("POST", "/v4/accounts/ships", { name: fd.get("name") });
      activeShipId = data.ship.ship_id;
      document.getElementById("crew-ship-id").value = activeShipId;
      setStatus("Created Ship " + data.ship.name + " (" + activeShipId + ") as sole Master.");
      shipForm.reset();
      await refreshMe();
    } catch (err) {
      setStatus("Create Ship failed: " + err.message);
    }
  });

  async function crewAction(kind) {
    const shipId = document.getElementById("crew-ship-id").value.trim();
    const handle = document.querySelector("#acc-crew-form input[name=target_handle]").value.trim();
    if (!shipId || !handle) {
      setStatus("Ship ID and target handle are required.");
      return;
    }
    try {
      if (kind === "invite") {
        await api("POST", "/v4/accounts/ships/" + shipId + "/invites", { invited_handle: handle });
        setStatus("Crew invitation sent to " + handle + ".");
      } else if (kind === "assign") {
        await api("POST", "/v4/accounts/ships/" + shipId + "/crew/assign", { target_handle: handle });
        setStatus("Assigned " + handle + " as Crew.");
      } else if (kind === "revoke") {
        await api("POST", "/v4/accounts/ships/" + shipId + "/crew/revoke", { target_handle: handle });
        setStatus("Revoked Crew membership for " + handle + ".");
      }
      await refreshCrew(shipId);
    } catch (err) {
      setStatus("Crew " + kind + " failed: " + err.message);
    }
  }

  document.getElementById("btn-crew-invite").addEventListener("click", () => crewAction("invite"));
  document.getElementById("btn-crew-assign").addEventListener("click", () => crewAction("assign"));
  document.getElementById("btn-crew-revoke").addEventListener("click", () => crewAction("revoke"));

  document.getElementById("pages").addEventListener("click", (event) => {
    const page = event.target.closest("button[data-page]")?.dataset.page;
    if (page === "ships" || page === "activity") refreshMe();
  });
  refreshMe();
})();
