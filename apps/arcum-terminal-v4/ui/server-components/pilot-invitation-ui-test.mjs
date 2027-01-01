// AI work, NOT RELEASE, not independently reviewed by a human specialist.
// Runs exact Bridge application snippets with synthetic DOM/fetch responses.
// This is not a native authority or real-browser qualification.
import assert from 'node:assert/strict';
import {readFile} from 'node:fs/promises';
const code=await readFile(new URL('../../crates/arcum-control/src/native_bridge_assets/bridge.js',import.meta.url),'utf8');
export async function testInvitationUi(code,assert){
 const slice=(start,end)=>{
  const a=code.indexOf(start),b=code.indexOf(end,a);
  assert.ok(a>=0&&b>a);return code.slice(a,b);
 };
 class Element {
  constructor(){this.children=[];this.dataset={};this.value='';this.hidden=false;this.disabled=false;this.type='';this._text='';}
  set textContent(v){this._text=String(v);this.children=[];}
  get textContent(){return this._text+this.children.map(c=>c.textContent).join('');}
  append(...items){this.children.push(...items);}
  replaceChildren(...items){this._text='';this.children=items;}
  addEventListener(type,handler){this['on'+type]=handler;}
  querySelectorAll(){return this.children.flatMap(e=>[...(e.dataset.invitationRevoke?[e]:[]),...e.querySelectorAll()]);}
 }
 const nodes=new Map(),listeners=new Map();
 const doc={hidden:false,getElementById:id=>{if(!nodes.has(id))nodes.set(id,new Element());return nodes.get(id);},
  createElement:()=>new Element(),addEventListener:(k,v)=>listeners.set(k,v)};
 const el=doc.getElementById,win={confirm:()=>true,addEventListener:(k,v)=>listeners.set(k,v)};
 const id=n=>'00000000-0000-4000-8000-'+String(n).padStart(12,'0');
 const ship=id(1),master=id(2),recipient=id(3),scope={ship,policy_revision:4};
 const member={id:id(4),user_id:master,ship_id:ship,role:'Master',pilot_kind:'Human',active:true,revision:1};
 const base={ship,policy_revision:4,fence:7,pilots:[member],revoked:[],revoked_total:0,pending:[]};
 const secret='ab'.repeat(32),queue=[],calls=[],timers=new Map();
 let next=20,tid=0;
 const fetch=async(path,options)=>{
  const body=JSON.parse(options.body);calls.push({path,body,options});
  assert.equal(options.credentials,'same-origin');assert.equal(options.cache,'no-store');
  assert.equal(options.redirect,'error');assert.equal(body.ship,ship);assert.equal(body.policy_revision,4);
  assert.ok(queue.length,'unexpected extra request');
  const response=await queue.shift()(path,body);
  return {status:response.status,json:async()=>response.value};
 };
 const post=(path,status,value)=>queue.push((actual,body)=>{assert.equal(actual,path);return {status,value:typeof value==='function'?value(body):value};});
 class FixtureAbort {constructor(){this.signal={};}abort(){this.signal.aborted=true;}}
 const program=new Function('document','window','fetch','crypto','setTimeout','clearTimeout','READ_TIMEOUT_MS','AbortController',
  slice('const el=','let gen=')+slice('const uuid=','const date=')+
  "let page='bridge';"+slice('function validDirectoryView(','function clear(){directoryShip=null;')+
  "return {validIssuedInvitation,validRevokedInvitation,invitationReadback,resetDirectory,"+
  "setScope:(s,m,first=false)=>{accountFirst=first;directoryShip=s;directoryMaster=m;resetDirectory();},"+
  "navigate:p=>{page=p;resetDirectory();},revokeDirectoryInvitation,view:()=>directoryView};");
 const ui=program(doc,win,fetch,{randomUUID:()=>id(next++)},
  (callback,delay)=>{const key=++tid;timers.set(key,{callback,delay});return key;},
  key=>timers.delete(key),70000,FixtureAbort);
 const directory='/v4/ship/pilots/directory',issue='/v4/ship/invitations/issue',revoke='/v4/ship/invitations/revoke';
 const metadata=(request,recipient= id(3))=>({id:request,ship,issuer:master,recipient,membership:id(10),policy_revision:4,issued:100,expires:400,revision:1,state:'Pending'});
 const read=async value=>{post(directory,200,value);await el('directory-refresh').onclick();};
 const submit=async()=>el('directory-invite-form').onsubmit({preventDefault(){}});
 ui.setScope(scope,master);
 assert.equal(el('directory-invite-form').hidden,true);
 await read(base);
 assert.equal(el('directory-invite-submit').disabled,false);
 let m=metadata(id(20));
 const issued={invitation:m,secret,session_issued:false},req={...scope,request:m.id,recipient,ttl_seconds:300};
 assert.equal(ui.validIssuedInvitation(issued,scope,master,req),true);
 for(const mutation of [
  r=>r.session_issued=true,r=>r.secret='0'.repeat(64),r=>r.secret='not-a-secret',
  r=>r.invitation.ship=id(99),r=>r.invitation.issuer=id(99),r=>r.invitation.recipient=id(99),
  r=>r.invitation.id=id(99),r=>r.invitation.policy_revision=3,r=>r.invitation.expires=399,
  r=>r.invitation.state='Revoked',r=>r.invitation.revision=2,r=>r.invitation.digest='leak',
  r=>r.unexpected='leak',
 ]){const bad=JSON.parse(JSON.stringify(issued));mutation(bad);assert.equal(ui.validIssuedInvitation(bad,scope,master,req),false);}
 const pending={...base,fence:8,pending:[m]};
 assert.equal(ui.invitationReadback(pending,scope,master,base,m,false),true);
 assert.equal(ui.invitationReadback({...pending,fence:6},scope,master,base,m,false),false);
 assert.equal(ui.invitationReadback({...pending,pending:[]},scope,master,base,m,false),false);
 // Issuance waits on independent directory readback before disclosing.
 el('directory-invite-recipient').value=recipient;el('directory-invite-ttl').value='300';
 post(issue,201,body=>{assert.equal(body.request,m.id);assert.equal(body.recipient,recipient);return issued;});
 let release,entered;
 const readEntered=new Promise(resolve=>{entered=resolve;});
 queue.push((path)=>{assert.equal(path,directory);entered();return new Promise(resolve=>{release=()=>resolve({status:200,value:pending});});});
 const submitting=submit();await readEntered;
 assert.equal(el('directory-invite-submit').disabled,true);
 assert.equal(el('directory-invite-secret').value,'');
 const before=calls.length;await submit();assert.equal(calls.length,before);
 release();await submitting;
 assert.equal(el('directory-invite-secret').value,secret);
 assert.equal(el('directory-invite-disclosure').hidden,false);
 assert.equal(el('directory-invite-secret').type,'password');
 assert.equal(el('directory-invite-id').textContent,m.id);
 assert.ok(!el('directory-results').textContent.includes(secret));
 assert.ok(!el('directory-action-state').textContent.includes(secret));
 el('directory-invite-reveal').onclick();assert.equal(el('directory-invite-secret').type,'text');
 el('directory-invite-close').onclick();assert.equal(el('directory-invite-secret').value,'');
 const revoked={...m,state:'Revoked',revision:2};
 assert.equal(ui.validRevokedInvitation(revoked,scope,master,m),true);
 assert.equal(ui.validRevokedInvitation({...revoked,membership:id(99)},scope,master,m),false);
 assert.equal(ui.invitationReadback(pending,scope,master,pending,revoked,true),false);
 post(revoke,200,body=>{assert.equal(body.invitation,m.id);assert.notEqual(body.request,m.id);return revoked;});
 post(directory,200,{...base,fence:9});await ui.revokeDirectoryInvitation(m.id);
 assert.equal(ui.view().pending.length,0);
 assert.ok(el('directory-action-state').textContent.includes('revoked and read back'));
 // No automatic retry/disclosure after a committed response with bad readback.
 m=metadata(id(22),id(5));el('directory-invite-recipient').value=id(5);
 post(issue,201,{invitation:m,secret,session_issued:false});post(directory,200,{...base,fence:9});
 await submit();assert.equal(el('directory-invite-secret').value,'');assert.equal(ui.view(),null);
 assert.equal(el('directory-invite-submit').disabled,true);
 assert.ok(el('directory-action-state').textContent.includes('not confirmed'));
 // Navigation invalidates in-flight result; never show a stale response.
 await read({...base,fence:9});m=metadata(id(23),id(6));el('directory-invite-recipient').value=id(6);
 let resolveMutation;
 queue.push(path=>{assert.equal(path,issue);return new Promise(resolve=>{resolveMutation=resolve;});});
 const inFlight=submit();ui.navigate('terminal');assert.equal(el('pilot-directory').hidden,true);
 resolveMutation({status:201,value:{invitation:m,secret,session_issued:false}});await inFlight;
 assert.equal(el('directory-invite-secret').value,'');assert.equal(ui.view(),null);assert.equal(queue.length,0);
 ui.navigate('bridge');await read({...base,fence:10});
 // Timed disclosure clears the DOM secret without storing or replaying it.
 m=metadata(id(24),id(7));el('directory-invite-recipient').value=id(7);
 post(issue,201,{invitation:m,secret,session_issued:false});
 post(directory,200,{...base,fence:11,pending:[m]});await submit();
 assert.equal(el('directory-invite-secret').value,secret);
 const disclosure=[...timers.values()].find(t=>t.delay===60000);
 assert.ok(disclosure);disclosure.callback();
 assert.equal(el('directory-invite-secret').value,'');
 assert.equal(el('directory-invite-disclosure').hidden,true);
 // Current pending recipient cannot accidentally trigger another issue request.
 el('directory-invite-recipient').value=id(7);const duplicateCalls=calls.length;
 await submit();assert.equal(calls.length,duplicateCalls);
 // Visibility loss invalidates the current directory and controls.
 doc.hidden=true;listeners.get('visibilitychange')();
 assert.equal(el('directory-invite-secret').value,'');assert.equal(ui.view(),null);
 doc.hidden=false;
 // Account-first mode retains read-only native directory data but cannot
 // issue/revoke through the superseded legacy invitation endpoints.
 ui.setScope(scope,master,true);await read({...base,fence:12,pending:[m]});
 assert.equal(el('directory-invite-form').hidden,true);
 assert.equal(el('directory-invite-submit').disabled,true);
 const accountFirstCalls=calls.length;
 await submit();await ui.revokeDirectoryInvitation(m.id);
 assert.equal(calls.length,accountFirstCalls);
 ui.setScope(null,null);assert.equal(el('pilot-directory').hidden,true);
 assert.equal(queue.length,0);
 return {calls:calls.length,status:'Pilot invitation UI synthetic regression passed'};
}
const result=await testInvitationUi(code,assert);
console.log(result.status+', requests='+result.calls);
