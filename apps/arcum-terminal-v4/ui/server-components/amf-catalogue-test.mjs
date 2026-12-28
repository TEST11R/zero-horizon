// AI work, NOT RELEASE, not independently reviewed by a human specialist.
// Offline product handler test; no browser, production port or token accessed.
import { readFile } from 'node:fs/promises';
import assert from 'node:assert/strict';
const js=await readFile(new URL('../../crates/arcum-control/src/native_bridge_assets/bridge.js',import.meta.url),'utf8');
const source=js.slice(js.indexOf('// A separate upstream observation'),js.indexOf("el('mcp-logs-refresh')"));
assert(source.includes('refreshPlatformAmf'));
const execute=async(reply,ok=true)=>{
  const output={textContent:''},button={disabled:false,addEventListener(){}},calls=[];
  const fetch=async(url,args)=>{calls.push([url,JSON.parse(args.body),args.credentials]);return{ok,json:async()=>reply};};
  const fn=new Function('el','fetch',source+'\nreturn refreshPlatformAmf')(id=>id==='amf-catalogue-refresh'?button:output,fetch);
  await fn();
  assert.equal(button.disabled,false);assert.equal(calls.length,1);
  assert.equal(calls[0][0],'/v4/mcp');assert.equal(calls[0][1].method,'amf/status');
  assert.equal(calls[0][2],'same-origin');
  return output.textContent;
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
console.log('AMF catalogue view: 5 passed');
