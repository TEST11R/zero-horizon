// AI work, NOT RELEASE, not independently reviewed by a human specialist.
// Pure regression of actual Bridge scope validation; no auth/server/browser mock
// is represented as a native or Chromium test.
import assert from 'node:assert/strict';
import {readFile} from 'node:fs/promises';
import vm from 'node:vm';
const code=await readFile(new URL('../../crates/arcum-control/src/native_bridge_assets/bridge.js',import.meta.url),'utf8');
const context=vm.createContext({});
const slice=(start,end)=>{
 const a=code.indexOf(start),b=code.indexOf(end,a);
 assert.ok(a>=0&&b>a);
 return code.slice(a,b);
};
vm.runInContext(slice('const uuid=','const date='),context);
vm.runInContext(slice('function validDirectoryView(','let directoryShip='),context);
vm.runInContext(slice('function validActivityView(','async function loadActivity('),context);
const id=n=>'00000000-0000-4000-8000-'+String(n).padStart(12,'0');
const ship=id(1),other=id(2),master=id(3),scope={ship,policy_revision:4};
const member=(n,user,role,pilot_kind,active)=>({id:id(n),user_id:id(user),ship_id:ship,
 role,pilot_kind,active,revision:1});
const view={ship,policy_revision:4,fence:7,
 pilots:[member(4,3,'Master','Human',true),member(5,6,'Crew','AiAgent',true)],
 revoked:[member(7,8,'Crew','Human',false),member(9,10,'Crew','AiAgent',false)],revoked_total:2,
 pending:[{id:id(11),ship,issuer:master,recipient:id(12),membership:id(13),policy_revision:4,
  issued:10,expires:20,revision:1,state:'Pending'}]};
const valid=v=>context.validDirectoryView(v,scope,master);
assert.equal(valid(view),true);
for(const corrupt of [
 v=>v.ship=other,
 v=>v.policy_revision=3,
 v=>v.fence=0,
 v=>v.pilots[1].ship_id=other,
 v=>v.pilots[1].pilot_kind='unknown',
 v=>v.pilots[1].role='Admin',
 v=>v.pilots[0].user_id=id(42),
 v=>v.pilots[0].pilot_kind='AiAgent',
 v=>v.pilots[1].active=false,
 v=>v.pilots[1].id=v.pilots[0].id,
 v=>v.revoked[0].active=true,
 v=>v.revoked[0].ship_id=other,
 v=>v.revoked[0].id=v.pilots[0].id,
 v=>v.revoked_total=10,
 v=>v.pending[0].ship=other,
 v=>v.pending[0].issuer=id(42),
 v=>v.pending[0].recipient=master,
 v=>v.pending[0].state='Revoked',
 v=>v.pending[0].policy_revision=3,
 v=>v.pending[0].membership=v.pilots[1].id,
 v=>v.pending[0].expires=10,
 v=>v.pending[0].digest=[],
 v=>v.pending[0].secret='fixture',
 v=>v.pending.push({...v.pending[0]}),
]){
 const bad=structuredClone(view);corrupt(bad);
 assert.equal(valid(bad),false);
}
// Bounded history explicitly reports its total; no fake pagination.
const bounded=structuredClone(view);
bounded.revoked=Array.from({length:256},(_,i)=>member(100+i,400+i,'Crew','Human',false));
bounded.revoked_total=500;
assert.equal(valid(bounded),true);
const events={ship,events:[{ship_id:ship,actor_kind:'AiAgent'},{ship_id:ship,actor_kind:'Human'}]};
const approvals={ship,approvals:[{ship_id:ship}]};
assert.equal(context.validActivityView(events,approvals,ship),true);
assert.equal(context.validActivityView({...events,ship:other},approvals,ship),false);
assert.equal(context.validActivityView({ship,events:[{ship_id:other,actor_kind:'Human'}]},approvals,ship),false);
assert.equal(context.validActivityView({ship,events:[{ship_id:ship,actor_kind:'unknown'}]},approvals,ship),false);
assert.equal(context.validActivityView(events,{ship,approvals:[{ship_id:other}]},ship),false);
console.log('Pilot directory and Activity metadata scope regression passed.');
