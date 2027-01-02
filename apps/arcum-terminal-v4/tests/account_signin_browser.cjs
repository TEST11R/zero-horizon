// AI work, NOT RELEASE, not independently reviewed by a human specialist.
// Browser acceptance against an isolated native runtime. HTTPS fixture-origin
// requests are forwarded to that loopback instance.
const fs = require('fs');
const path = require('path');
const assert = require('assert');
const http = require('http');
const { chromium } = require(path.join(process.env.T4_TOOLS,'pw','node_modules','playwright'));
const origin = process.env.T4_ORIGIN;
const [host, port] = process.env.T4_BIND.split(':');
const phase = Number(process.env.T4_PHASE);
const statePath = process.env.T4_STATE;
const password = 'Synthetic-Browser-Password-123';
const counts = {passed:0,failed:0,skipped:0};

function forward(route) {
 const req=route.request(), u=new URL(req.url());
 if(u.origin!==origin) return route.abort();
 const body=req.postDataBuffer();
 // The real sign-in document intentionally forbids fetch. Use a test-only
 // document as the caller; all API requests still go to the native runtime.
 if(u.pathname==='/__t4_browser_test') return route.fulfill({status:200,contentType:'text/html',body:'<!doctype html><title>Isolated browser test</title>'});
 return new Promise(async resolve=>{
  const headers=await req.allHeaders();
  try{
   const cookies=await req.frame().page().context().cookies(req.url());
   delete headers.cookie;
   if(cookies.length)headers.cookie=cookies.map(c=>c.name+'='+c.value).join('; ');
  }catch(_){}
  const r=http.request({host,port:Number(port),method:req.method(),path:u.pathname+u.search,
    headers:{...headers,host:host+':'+port}},res=>{
   const chunks=[];
   res.on('data',c=>chunks.push(c));
   res.on('end',async()=>{
    const h={};
    for(const [k,v] of Object.entries(res.headers))
     if(v!==undefined&&!['connection','transfer-encoding','content-length'].includes(k))
       h[k]=Array.isArray(v)?v.join('\n'):v;
    try{
     // Playwright interception does not reliably follow fulfilled redirects.
     // Return a redirect document for successful form navigation.
     if(res.statusCode===303&&req.isNavigationRequest()&&h.location&&h.location.startsWith('/')){
       if(h['set-cookie']){
         const values=Array.isArray(res.headers['set-cookie'])?res.headers['set-cookie']:[res.headers['set-cookie']];
         const cookies=values.map(v=>{
           const pair=v.split(';')[0], i=pair.indexOf('=');
           return {name:pair.slice(0,i),value:pair.slice(i+1),url:origin,secure:/;\s*Secure/i.test(v),httpOnly:/;\s*HttpOnly/i.test(v),sameSite:'Strict'};
         });
         await req.frame().page().context().addCookies(cookies);
         delete h['set-cookie'];
       }
       const safe=String(h.location).replace(/[^a-zA-Z0-9/_-]/g,'');
       await route.fulfill({status:200,headers:{'content-type':'text/html','refresh':'0;url='+safe},body:'<!doctype html><title>Redirecting</title><a href="'+safe+'">Continue</a>'});
     }else{
       await route.fulfill({status:res.statusCode,headers:h,body:Buffer.concat(chunks)});
     }
    }
    catch(_){try{await route.abort();}catch(_){}}
    resolve();
   });
  });
  r.on('error',async()=>{try{await route.abort();}catch(_){} resolve();});
  if(body)r.write(body);
  r.end();
 });
}

(async()=>{
 const browser=await chromium.launch({headless:true});
 const state=fs.existsSync(statePath)?JSON.parse(fs.readFileSync(statePath,'utf8')):{};
 const users={};
 const call=(n,method,p,body)=>users[n].page.evaluate(async({method,p,body})=>{
   const headers={};
   const init={method,credentials:'same-origin',headers,redirect:'manual'};
   if(body!==undefined){headers['Content-Type']='application/json';init.body=JSON.stringify(body);}
   const r=await fetch(p,init); let data=null;
   try{data=JSON.parse(await r.text());}catch(_){}
   return {status:r.status,data};
 },{method,p,body});
 const ok=(r,label='')=>{
   assert(r.status>=200&&r.status<300,label+' expected success, got '+r.status+' '+JSON.stringify(r.data&&r.data.error));
   return r.data;
 };
 const denied=(r,label='')=>assert([401,403,404].includes(r.status),label+' expected refusal, got '+r.status);
 const clientError=r=>assert(r.status>=400&&r.status<500,'expected client error, got '+r.status);
 const check=async(name,fn)=>{
   try{await fn();counts.passed++;console.log('PASS '+phase+': '+name);}
   catch(e){counts.failed++;console.log('FAIL '+phase+': '+name+': '+e.message.split('\n')[0]);throw e;}
 };
 const me=async n=>ok(await call(n,'GET','/v4/accounts/me'),'me');
 const login=n=>call(n,'POST','/v4/accounts/login',{handle:'browser-'+n,password});
 const sp=s=>'/v4/accounts/ships/'+state.ship+s;
 const role=m=>{
   const s=m.ships.find(x=>x.ship.ship_id===state.ship);
   return s?String(s.role).toLowerCase():null;
 };
 try{
  for(const n of ['master','crew','other','anonymous','operator']){
   const context=await browser.newContext({serviceWorkers:'block'});
   if(state.cookies&&state.cookies[n])await context.addCookies(state.cookies[n]);
   await context.route('**/*',forward);
   const page=await context.newPage();page.setDefaultTimeout(10000);
   await page.goto(origin+'/__t4_browser_test',{waitUntil:'domcontentloaded'});
   users[n]={context,page};
  }
  if(phase===1){
   await check('unauthenticated browser cannot read account',async()=>{
     assert.equal((await call('anonymous','GET','/v4/accounts/me')).status,401);
     denied(await call('anonymous','GET','/v4/ship/bootstrap'));
   });
   await check('three accounts register as spectators',async()=>{
    for(const n of ['master','crew','other']){
      const r=ok(await call(n,'POST','/v4/accounts/register',{handle:'browser-'+n,display_name:'Browser '+n,password}),'register');
      assert.equal(String(r.role).toLowerCase(),'spectator');
      state[n+'Id']=r.account.account_id;
    }
   });
   await check('wrong password is refused',async()=>{
    denied(await call('master','POST','/v4/accounts/login',{handle:'browser-master',password:'Wrong-Synthetic-Password-123'}));
   });
   await check('accounts sign in with private session cookies',async()=>{
    for(const n of ['master','crew','other']){
      ok(await login(n),'login');
      const c=(await users[n].context.cookies(origin)).find(x=>x.name==='__Host-arcum-v4-account');
      assert(c&&c.httpOnly&&c.secure&&c.sameSite==='Strict');
      assert.equal(String((await me(n)).role).toLowerCase(),'spectator');
    }
   });
   await check('foreign origin is refused',async()=>{
    const cookies=(await users.master.context.cookies(origin)).map(c=>c.name+'='+c.value).join('; ');
    const r=await users.master.context.request.fetch('http://'+host+':'+port+'/v4/accounts/ships',{
      method:'POST',headers:{Origin:'https://foreign.invalid',Cookie:cookies,'Content-Type':'application/json'},
      data:{name:'Foreign'}});
    assert.equal(r.status(),403);
   });
   await check('spectator cannot create a Ship before membership upgrade',async()=>{
    const r=await call('master','POST','/v4/accounts/ships',{name:'Browser Ship'});
    assert.equal(r.status,403);
   });
   await check('fixture admin upgrades account, which creates a Ship as Master',async()=>{
    const d=path.dirname(statePath);
    fs.writeFileSync(path.join(d,'upgrade.tmp'),state.masterId,{mode:0o600});
    fs.renameSync(path.join(d,'upgrade.tmp'),path.join(d,'upgrade-request'));
    for(let i=0;i<100&&!fs.existsSync(path.join(d,'upgrade-done'));i++)
      await new Promise(resolve=>setTimeout(resolve,50));
    assert.equal(fs.readFileSync(path.join(d,'upgrade-done'),'utf8'),'ok');
    const r=ok(await call('master','POST','/v4/accounts/ships',{name:'Browser Ship'}),'create ship');
    state.ship=r.ship.ship_id;
    assert.equal(role(await me('master')),'master');
   });
   await check('unauthenticated user cannot manage Crew',async()=>{
    denied(await call('anonymous','POST',sp('/invites'),{invited_handle:'browser-crew'}));
    denied(await call('anonymous','GET',sp('/crew')));
   });
   await check('Master invites an existing account',async()=>{
    const r=ok(await call('master','POST',sp('/invites'),{invited_handle:'browser-crew'}),'invite');
    state.invite=r.invitation.invitation_id;
   });
   await check('another account cannot accept the invitation',async()=>{
    clientError(await call('other','POST','/v4/accounts/invites/'+state.invite+'/accept'));
   });
   await check('invited account accepts and becomes Crew',async()=>{
    ok(await call('crew','POST','/v4/accounts/invites/'+state.invite+'/accept'),'accept');
    assert.equal(role(await me('crew')),'crew');
   });
   await check('used invitation cannot be reused',async()=>{
    clientError(await call('crew','POST','/v4/accounts/invites/'+state.invite+'/accept'));
   });
   await check('revoked invitation cannot be accepted',async()=>{
    const r=ok(await call('master','POST',sp('/invites'),{invited_handle:'browser-other'}),'invite other');
    const id=r.invitation.invitation_id;
    ok(await call('master','POST',sp('/invites/'+id+'/revoke')),'revoke invite');
    clientError(await call('other','POST','/v4/accounts/invites/'+id+'/accept'));
    assert.equal(role(await me('other')),null);
   });
   await check('Crew cannot manage Crew',async()=>{
    denied(await call('crew','POST',sp('/invites'),{invited_handle:'browser-other'}));
    denied(await call('crew','POST',sp('/crew/assign'),{target_handle:'browser-other'}));
    denied(await call('crew','POST',sp('/crew/revoke'),{target_handle:'browser-master'}));
   });
   await check('Master assigns Crew',async()=>{
    ok(await call('master','POST',sp('/crew/assign'),{target_handle:'browser-other'}),'assign');
    assert.equal(role(await me('other')),'crew');
   });
   await check('revoked Crew loses access',async()=>{
    ok(await call('master','POST',sp('/crew/revoke'),{target_handle:'browser-other'}),'revoke');
    assert.equal(role(await me('other')),null);
    denied(await call('other','GET',sp('/crew')));
   });
   await check('reload preserves session and membership',async()=>{
    await users.crew.page.reload({waitUntil:'domcontentloaded'});
    assert.equal(role(await me('crew')),'crew');
   });
   await check('operator token signs in through the login form',async()=>{
    const p=users.operator.page;
    await p.goto(origin+'/v4/session',{waitUntil:'domcontentloaded'});
    await p.locator('input[name=token]').fill('00'.repeat(32));
    await Promise.all([p.waitForNavigation({waitUntil:'domcontentloaded'}),p.locator('form button').click()]);
    await p.locator('[role=alert]').waitFor({state:'visible'});
    assert(!(await users.operator.context.cookies(origin)).some(c=>c.name==='__Host-arcum-v4'&&c.value));
    await p.goto(origin+'/v4/session',{waitUntil:'domcontentloaded'});
    await p.locator('input[name=token]').fill('15'.repeat(32));
    await p.locator('form button').click();
    await p.waitForURL(origin+'/v4/bridge',{waitUntil:'domcontentloaded'});
    await p.goto(origin+'/__t4_browser_test',{waitUntil:'domcontentloaded'});
    const r=ok(await call('operator','GET','/v4/ship/bootstrap'),'operator bootstrap');
    assert.equal(String(r.role).toLowerCase(),'master');
   });
   await check('operator Gateway and Terminal tabs remain isolated',async()=>{
    const p=users.operator.page;
    await p.goto(origin+'/v4/bridge',{waitUntil:'domcontentloaded'});
    await p.locator('#pages [data-page=gateway]').click();
    assert.equal(await p.evaluate(()=>document.body.dataset.page),'gateway');
    await p.locator('#connectors-panel').waitFor({state:'visible'});
    assert.equal(await p.locator('#orders-panel').isVisible(),false);
    await p.locator('#pages [data-page=terminal]').first().click();
    assert.equal(await p.evaluate(()=>document.body.dataset.page),'terminal');
    await p.locator('#orders-panel').waitFor({state:'visible'});
    for(const id of ['connectors-panel','account-crew-panel','mcp-panel'])
      assert.equal(await p.locator('#'+id).isVisible(),false,id+' visible in Terminal');
    await p.goto(origin+'/__t4_browser_test',{waitUntil:'domcontentloaded'});
   });
   await check('nonmember cannot open another Ship Bridge or Gateway',async()=>{
    denied(await call('other','GET','/v4/ship/bootstrap'));
    denied(await call('other','GET','/v4/gateway/catalog'));
   });
  }else if(phase===2){
   await check('sessions and membership persist after runtime restart',async()=>{
    assert.equal(role(await me('master')),'master');
    assert.equal(role(await me('crew')),'crew');
    assert.equal(role(await me('other')),null);
   });
   await check('account signs in again after runtime restart',async()=>{ok(await login('crew'),'login');});
  }else{
   await check('banned account loses existing session',async()=>{
    denied(await call('crew','GET','/v4/accounts/me'));
    denied(await call('crew','GET',sp('/crew')));
   });
   await check('banned account cannot sign in',async()=>{denied(await login('crew'));});
   await check('Master remains signed in after ban',async()=>{assert.equal(role(await me('master')),'master');});
  }
 }catch(e){
  if(!counts.failed)counts.failed++;
  console.error('browser test stopped: '+e.message.split('\n')[0]);
 }finally{
  state.cookies={};
  for(const [n,u] of Object.entries(users))state.cookies[n]=await u.context.cookies(origin);
  fs.writeFileSync(statePath,JSON.stringify(state),{mode:0o600});
  await browser.close();
  console.log('BROWSER phase '+phase+': '+counts.passed+' passed; '+counts.failed+' failed; '+counts.skipped+' skipped');
  if(counts.failed)process.exitCode=1;
 }
})().catch(e=>{console.error(e.message);process.exitCode=1;});
