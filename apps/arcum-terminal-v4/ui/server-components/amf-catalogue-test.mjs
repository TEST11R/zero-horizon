// AI work, NOT RELEASE, not independently reviewed by a human specialist.
// Offline product handler test; no browser, production port or token accessed.
import { readFile } from 'node:fs/promises';
import assert from 'node:assert/strict';
const js=await readFile(new URL('../../crates/arcum-control/src/native_bridge_assets/bridge.js',import.meta.url),'utf8');
const source=js.slice(js.indexOf('// A separate upstream observation'),js.indexOf("el('mcp-logs-refresh')"));
assert(source.includes('refreshPlatformAmf'));
const mock=()=>{
 const output={textContent:''},button={disabled:false,addEventListener(){}},calls=[];
 const events=new Map(),timers=new Map();let wall=Date.now(),mono=0,next=0,reply,ok=true,wait=null;
 class TestDate extends Date{static now(){return wall;}}
 const fetch=async(url,args)=>{
  calls.push([url,JSON.parse(args.body),args.credentials]);
  if(wait)await wait;
  return{ok,json:async()=>reply};
 };
 const listen={addEventListener:(name,fn)=>events.set(name,fn)};
 const setTimer=(fn,ms)=>{const id=++next;timers.set(id,{fn,at:mono+ms});return id;};
 const clearTimer=id=>timers.delete(id);
 const h=new Function('el','fetch','Date','performance','document','window','setTimeout','clearTimeout',source+'\nreturn {refreshPlatformAmf,resetPlatformAmf}')(
  id=>id==='amf-catalogue-refresh'?button:output,fetch,TestDate,{now:()=>mono},listen,listen,setTimer,clearTimer);
 const set=(r,success=true)=>{reply=r;ok=success;};
 const advance=(ms,wallDelta=ms,run=true)=>{
  mono+=ms;wall+=wallDelta;
  if(run)for(const [id,t] of [...timers])if(t.at<=mono){timers.delete(id);t.fn();}
 };
 return {h,output,button,calls,events,set,advance,now:()=>wall,pause:p=>wait=p};
};
const execute=async(reply,ok=true)=>{
 const m=mock();m.set(reply,ok);await m.h.refreshPlatformAmf();
 assert.equal(m.button.disabled,false);assert.equal(m.calls.length,1);
 assert.equal(m.calls[0][0],'/v4/mcp');assert.equal(m.calls[0][1].method,'amf/status');
 assert.equal(m.calls[0][2],'same-origin');
 return m.output.textContent;
};
const good={jsonrpc:'2.0',id:'platform-catalogue',result:{revision:7,digest:'a'.repeat(64),expires:Math.floor(Date.now()/1000)+60,guard:'required_per_call',anp_ready:false,services:[{service:'ai.distributed-intelligence',provider:'ai.r2d2',operations:['metric.calc']}]}};
const valid=await execute(good);
assert(valid.includes('ai.r2d2'));assert(valid.includes('discovery grants no access'));assert(valid.includes('transport closed'));
for(const [r,ok] of [
  [{...good,error:{code:-32003}},true],
  [good,false],
  [{...good,result:{...good.result,expires:1}},true],
  [{...good,result:{...good.result,services:[{service:'forged',provider:'x',operations:[7]}]}},true],
]){
  const s=await execute(r,ok);assert(s.includes('No local fallback'));assert(!s.includes('ai.r2d2'));
}
const m=mock();
const fresh=()=>({...good,result:{...good.result,expires:Math.floor(m.now()/1000)+2}});
const show=async()=>{m.set(fresh());await m.h.refreshPlatformAmf();assert(m.output.textContent.includes('ai.r2d2'));};
await show();m.advance(3000);
assert(!m.output.textContent.includes('ai.r2d2'));assert.equal(m.calls.length,1);
m.set(fresh(),false);await m.h.refreshPlatformAmf();assert(m.output.textContent.includes('No local fallback'));
await show();m.advance(3000,3000,false);m.events.get('visibilitychange')();
assert(!m.output.textContent.includes('ai.r2d2'));assert.equal(m.calls.length,3);
await show();m.advance(3000,-10000,false);m.events.get('pageshow')();
assert(!m.output.textContent.includes('ai.r2d2'));assert.equal(m.calls.length,4);
let release;m.pause(new Promise(r=>release=r));m.set(fresh());
const pending=m.h.refreshPlatformAmf();m.h.resetPlatformAmf('Ship refreshed');release();await pending;
assert.equal(m.output.textContent,'Ship refreshed');assert.equal(m.button.disabled,false);assert.equal(m.calls.length,5);
console.log('AMF catalogue view: validity, expiry, resume and stale response passed');
