import {test} from 'node:test';
import assert from 'node:assert/strict';
import {DatabaseSync} from 'node:sqlite';
import {readFileSync} from 'node:fs';
import vm from 'node:vm';
import {handleApi,expandEvent} from '../worker/api.mjs';

// Runs the actual Worker handlers against SQLite using the D1 statement/batch interface.
class D1 {
  constructor(){this.db=new DatabaseSync(':memory:');this.db.exec('PRAGMA foreign_keys=ON');this.db.exec(readFileSync(new URL('../drizzle/0000_initial.sql',import.meta.url),'utf8'));}
  prepare(sql){let args=[];const db=this.db;const execute=()=>{const prepared=db.prepare(sql);const results=prepared.all(...args);return {success:true,results,meta:{changes:db.prepare('SELECT changes() n').get().n}};};return {bind(...values){args=values;return this;},async first(){return execute().results[0]||null;},async all(){return execute();},async run(){return execute();},execute};}
  async batch(statements){this.db.exec('BEGIN');try{const result=statements.map(s=>s.execute());this.db.exec('COMMIT');return result;}catch(error){this.db.exec('ROLLBACK');throw error;}}
}
function environment(){const files=new Map();return {DB:new D1(),BUCKET:{async put(key,value){files.set(key,new Uint8Array(value));},async get(key){return files.has(key)?{body:new Blob([files.get(key)]).stream()}:null;},async delete(key){files.delete(key);}},files};}
function vaultApi(){const context={crypto,TextEncoder,TextDecoder,Uint8Array,Blob,atob,btoa,window:{}};vm.runInNewContext(readFileSync(new URL('../static/vault.js',import.meta.url),'utf8'),context);return context.window.PTVault;}
function client(env){let cookie='',csrf='';return {get cookie(){return cookie;},get csrf(){return csrf;},async request(path,method='GET',body,opts={}){
  const headers={'Cookie':cookie,...opts.headers};if(method!=='GET'){headers.Origin='https://test.invalid';if(!opts.noCsrf)headers['X-CSRF-Token']=csrf;if(!(body instanceof FormData))headers['Content-Type']='application/json';}
  const response=await handleApi(new Request('https://test.invalid'+path,{method,headers,body:body===undefined?undefined:body instanceof FormData?body:JSON.stringify(body)}),env);
  if(response.headers.has('set-cookie'))cookie=response.headers.get('set-cookie').split(';')[0];
  const type=response.headers.get('content-type')||'';const data=type.includes('json')?await response.json():await response.arrayBuffer();if(data.csrf)csrf=data.csrf;
  return {response,data,status:response.status};
}};}
async function register(c,cryptoApi,email,name){const created=await cryptoApi.create('Vault-password-29');const result=await c.request('/api/auth/register','POST',{name,email,password:'Login-password-29',timezone_name:'Europe/London',calendar_color:'#8a74ff',vault_envelope:created.envelope});assert.equal(result.status,201,JSON.stringify(result.data));return {created,me:result.data};}
async function connect(a,b,cryptoApi,vault){const invite=await cryptoApi.createInvite(vault);assert.equal((await a.request('/api/family/invite','POST',invite)).status,201);const lookup=await cryptoApi.inviteLookup(invite.code);const resolved=await b.request('/api/family/invite/resolve','POST',{lookup});assert.equal(resolved.status,200);const accepted=await cryptoApi.acceptInvite(invite.code,resolved.data.payload,{value:'Vault-password-29',type:'password'});const joined=await b.request('/api/family/join','POST',{invite_lookup:lookup,envelope:accepted.envelope});assert.equal(joined.status,200,JSON.stringify(joined.data));return {lookup,accepted,joined};}

test('two parents share ciphertext, read receipts, calendar, decisions, handovers, expenses and receipts',async()=>{
  const env=environment(),v=vaultApi(),a=client(env),b=client(env),outside=client(env);
  const parent=await register(a,v,'a@example.test','Parent A');await register(b,v,'b@example.test','Parent B');await register(outside,v,'outsider@example.test','Outside Parent');
  assert.equal((await client(env).request('/api/messages')).status,401);
  const {lookup,accepted}=await connect(a,b,v,parent.created.vault),shared=accepted.vault;
  assert.equal((await outside.request('/api/family/join','POST',{invite_lookup:lookup,envelope:parent.created.envelope})).status,404);
  const beforeSync=(await b.request('/api/sync')).data.revision;
  const encrypted=await parent.created.vault.encrypt('Collect at nursery at 3pm');
  const sent=await a.request('/api/messages','POST',{body:encrypted});assert.equal(sent.status,201,JSON.stringify(sent.data));
  assert.notEqual((await b.request('/api/sync')).data.revision,beforeSync);
  const received=await b.request('/api/messages');assert.equal(received.data.length,1);assert.equal(await shared.decrypt(received.data[0].body),'Collect at nursery at 3pm');
  assert.ok((await a.request('/api/messages/status')).data.reads[sent.data.id]);
  assert.equal((await outside.request('/api/messages')).data.length,0);
  assert.equal((await a.request('/api/messages','POST',{body:'Unencrypted family message'})).status,400);
  assert.equal((await a.request('/api/messages','POST',{body:encrypted},{noCsrf:true})).status,403);
  const calendar=await a.request('/api/events','POST',{title:await shared.encrypt('School collection'),notes:await shared.encrypt('Bring book bag'),start_at:'2027-01-31T15:00',end_at:'2027-01-31T16:00',category:'school',recurrence:'monthly',recurrence_until:'2027-03-31',reminder_minutes:30});assert.equal(calendar.status,201,JSON.stringify(calendar.data));
  const events=await b.request('/api/events?start=2027-01-01&end=2027-04-01');assert.equal(events.data.length,3);assert.deepEqual(events.data.map(x=>x.start_at.slice(0,10)),['2027-01-31','2027-02-28','2027-03-31']);assert.equal(await shared.decrypt(events.data[0].title),'School collection');
  assert.equal((await outside.request('/api/events/'+calendar.data.id,'DELETE',{})).status,404);
  const decision=await a.request('/api/decisions','POST',{title:await shared.encrypt('School trip'),details:await shared.encrypt('Can we agree?'),deadline:'2027-01-20'});assert.equal(decision.status,201);
  assert.equal((await a.request('/api/decisions/'+decision.data.id+'/respond','POST',{status:'accepted',response_note:''})).status,403);
  assert.equal((await b.request('/api/decisions/'+decision.data.id+'/respond','POST',{status:'accepted',response_note:await shared.encrypt('Agreed')})).status,200);
  const handover=await a.request('/api/handovers','POST',{title:await shared.encrypt('Friday handover'),location:await shared.encrypt('School gate'),scheduled_at:'2027-01-22T15:00'});assert.equal(handover.status,201);
  assert.equal((await b.request('/api/handovers/'+handover.data.id+'/respond','POST',{status:'accepted',response_note:''})).status,200);
  assert.equal((await b.request('/api/handovers/'+handover.data.id+'/complete','POST',{})).status,200);
  const rule=await a.request('/api/rules','POST',{title:await shared.encrypt('Holiday notice'),value_text:await shared.encrypt('14'),rule_type:'holiday_notice_days'});assert.equal(rule.status,201);
  const child=await a.request('/api/children','POST',{name:await shared.encrypt('Test Child'),birthday:await shared.encrypt('2021-01-02')});assert.equal(child.status,201);
  assert.equal((await b.request('/api/me')).data.children.length,1);
  const file=await shared.encryptFile(new Blob(['receipt content']));const form=new FormData();form.set('title',await shared.encrypt('School shoes'));form.set('amount','23.45');form.set('split_percent','50');form.set('receipt',file,'receipt.ptenc');
  const expense=await a.request('/api/expenses','POST',form);assert.equal(expense.status,201,JSON.stringify(expense.data));
  const expenses=(await b.request('/api/expenses')).data;assert.equal(expenses[0].amount_pence,2345);
  const downloaded=await b.request('/api/receipts/'+expenses[0].receipt_path);assert.equal(downloaded.status,200);assert.equal(new TextDecoder().decode(await shared.decryptFile(downloaded.data)),'receipt content');
  assert.equal((await outside.request('/api/receipts/'+expenses[0].receipt_path)).status,404);
  assert.equal((await b.request('/api/expenses/'+expense.data.id+'/respond','POST',{status:'approved'})).status,200);
  assert.ok((await b.request('/api/notifications')).data.items.length);
  assert.ok((await a.request('/api/timeline')).data.some(x=>x.entity_type==='message'));
  assert.equal((await a.request('/api/messages/verify')).data.verified,true);
  // The database and object store contain encrypted protected values, never these plaintexts.
  const dump=JSON.stringify(env.DB.db.prepare('SELECT body FROM messages').all());assert.ok(!dump.includes('Collect at nursery'));
  assert.throws(()=>env.DB.db.exec("UPDATE messages SET body='changed'"),/immutable/);
  assert.throws(()=>env.DB.db.exec('DELETE FROM audit'),/immutable/);
});

test('same parent can sign in on another device and recover the same encrypted family vault',async()=>{
  const env=environment(),v=vaultApi(),a=client(env);const parent=await register(a,v,'a@example.test','Parent A');
  const second=client(env);const login=await second.request('/api/auth/login','POST',{identifier:'a@example.test',password:'Login-password-29'});assert.equal(login.status,200);assert.equal(login.data.user.id,parent.me.user.id);assert.notEqual(a.cookie,second.cookie);
  assert.equal((await second.request('/api/auth/logout','POST',{})).status,200);assert.equal((await second.request('/api/messages')).status,401);assert.equal((await a.request('/api/messages')).status,200);
  assert.equal((await second.request('/api/auth/login','POST',{identifier:'a@example.test',password:'wrong'})).status,401);
});

test('concurrent messages preserve one ordered hash chain',async()=>{
  const env=environment(),v=vaultApi(),a=client(env),b=client(env);const parent=await register(a,v,'a@example.test','Parent A');await register(b,v,'b@example.test','Parent B');const {accepted}=await connect(a,b,v,parent.created.vault);
  const bodies=await Promise.all(Array.from({length:6},(_,i)=>accepted.vault.encrypt('Concurrent '+i)));
  const results=await Promise.all(bodies.map((body,i)=>(i%2?a:b).request('/api/messages','POST',{body})));assert.ok(results.every(r=>r.status===201),JSON.stringify(results.map(r=>r.data)));
  const verify=await a.request('/api/messages/verify');assert.equal(verify.data.verified,true);assert.equal(verify.data.count,6);
});

test('invites are single use even with two simultaneous claims',async()=>{
  const env=environment(),v=vaultApi(),a=client(env),b=client(env),c=client(env);const parent=await register(a,v,'a@example.test','Parent A');await register(b,v,'b@example.test','Parent B');await register(c,v,'c@example.test','Parent C');
  const invite=await v.createInvite(parent.created.vault);assert.equal((await a.request('/api/family/invite','POST',invite)).status,201);
  const accepted=await v.acceptInvite(invite.code,invite.payload,{value:'Vault-password-29',type:'password'}),body={invite_lookup:invite.lookup,envelope:accepted.envelope};
  const results=await Promise.all([b.request('/api/family/join','POST',body),c.request('/api/family/join','POST',body)]);assert.equal(results.filter(r=>r.status===200).length,1,JSON.stringify(results.map(r=>r.data)));
  assert.equal(env.DB.db.prepare('SELECT COUNT(*) n FROM family_members WHERE family_id=?').get(parent.me.family.id).n,2);
  assert.equal(env.DB.db.prepare('SELECT COUNT(*) n FROM family_members').get().n,3);
});

test('repeating dates keep the intended wall-clock time across month ends',()=>{
  const items=expandEvent({id:1,start_at:'2027-01-31T15:00',end_at:'2027-01-31T16:00',recurrence:'monthly',recurrence_until:'2027-03-31'},new Date('2027-01-01'),new Date('2027-04-01'));
  assert.deepEqual(items.map(x=>x.start_at),['2027-01-31T15:00','2027-02-28T15:00','2027-03-31T15:00']);
});
