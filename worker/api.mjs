// The browser encrypts family content. This service authorizes and routes ciphertext.
const encoder = new TextEncoder();
const colors = ['#8a74ff','#3b82f6','#14b8a6','#22c55e','#f97316','#ec4899'];
export const VERSION = 'v2-1';
class HttpError extends Error { constructor(status,message){super(message);this.status=status;} }
const fail = (status,message) => { throw new HttpError(status,message); };
const now = () => new Date().toISOString();
const seconds = () => Math.floor(Date.now()/1000);
const token = () => Array.from(crypto.getRandomValues(new Uint8Array(32)),b=>b.toString(16).padStart(2,'0')).join('');
const json = (value,status=200,headers={}) => new Response(JSON.stringify(value),{status,headers:{'Content-Type':'application/json; charset=utf-8','Cache-Control':'no-store',...headers}});
export async function sha(value){ return Array.from(new Uint8Array(await crypto.subtle.digest('SHA-256',encoder.encode(value))),b=>b.toString(16).padStart(2,'0')).join(''); }
const stmt = (env,sql,...args) => env.DB.prepare(sql).bind(...args);
const one = (env,sql,...args) => stmt(env,sql,...args).first();
const rows = async (env,sql,...args) => (await stmt(env,sql,...args).all()).results;
const run = (env,sql,...args) => stmt(env,sql,...args).run();
function text(value,max=50000){ if(typeof value!=='string'||value.length>max)fail(400,'Invalid text.');return value.trim(); }
function encrypted(value,required=false){
  if(value==null||value===''){if(required)fail(400,'Encrypted content is required.');return value||'';}
  value=text(value);if(!/^pt1:[A-Za-z0-9_-]{16}:[A-Za-z0-9_-]{22,}$/.test(value))fail(400,'Unlock your encrypted vault before saving.');return value;
}
function envelope(value){
  if(!value||![1,2].includes(value.v)||value.kdf!=='PBKDF2-SHA256'||value.iterations!==600000||
    !/^[A-Za-z0-9_-]{22}$/.test(value.salt||'')||!/^[A-Za-z0-9_-]{16}$/.test(value.iv||'')||
    !/^[A-Za-z0-9_-]{64}$/.test(value.data||''))fail(400,'Invalid encrypted vault envelope.');
  return JSON.stringify(value);
}
function zone(value){try{new Intl.DateTimeFormat('en',{timeZone:value}).format();return value;}catch{fail(400,'Choose a valid timezone.');}}
function date(value,optional=false){if(optional&&!value)return null;value=text(value,50);if(!/^\d{4}-\d{2}-\d{2}(?:T\d{2}:\d{2}(?::\d{2}(?:\.\d+)?)?(?:Z|[+-]\d{2}:\d{2})?)?$/.test(value)||!Number.isFinite(Date.parse(value)))fail(400,'Enter a valid date and time.');return value;}
async function passwordHash(password,salt=token()){
  const key=await crypto.subtle.importKey('raw',encoder.encode(password),'PBKDF2',false,['deriveBits']);
  const out=await crypto.subtle.deriveBits({name:'PBKDF2',salt:encoder.encode(salt),iterations:100000,hash:'SHA-256'},key,256);
  return 'pbkdf2:100000:'+salt+':'+Array.from(new Uint8Array(out),b=>b.toString(16).padStart(2,'0')).join('');
}
function same(a,b){if(a.length!==b.length)return false;let difference=0;for(let i=0;i<a.length;i++)difference|=a.charCodeAt(i)^b.charCodeAt(i);return difference===0;}
async function rate(env,key,limit,window){
  const slot=Math.floor(seconds()/window),hash=await sha(key+':'+slot);
  const result=await stmt(env,'INSERT INTO rate_limits(key,count,expires_at) VALUES(?,1,?) ON CONFLICT(key) DO UPDATE SET count=count+1 RETURNING count',hash,seconds()+window).first();
  if(result.count>limit)fail(429,'Too many attempts. Please try again later.');
}
function cookie(value,age=2592000){return '__Host-ptv2='+value+'; Path=/; HttpOnly; Secure; SameSite=Lax; Max-Age='+age;}
async function newSession(env,uid){const raw=token(),csrf=token();await run(env,'INSERT INTO sessions VALUES(?,?,?,?)',await sha(raw),uid,csrf,seconds()+2592000);return {raw,csrf};}
async function sessionFor(request,env){const value=(request.headers.get('Cookie')||'').split(';').map(x=>x.trim()).find(x=>x.startsWith('__Host-ptv2='))?.slice(12);if(!value||!/^[a-f0-9]{64}$/.test(value))return null;return one(env,'SELECT * FROM sessions WHERE token_hash=? AND expires_at>?',await sha(value),seconds());}
async function payload(env,uid,csrf){
  const user=await one(env,'SELECT id,name,username,email,timezone_name,calendar_color,created_at FROM users WHERE id=?',uid);
  const family=await one(env,'SELECT f.id,f.name,f.invite_code,f.created_at FROM families f JOIN family_members fm ON fm.family_id=f.id WHERE fm.user_id=?',uid);
  const vault=await one(env,'SELECT envelope_json FROM user_vaults WHERE user_id=?',uid);
  const members=family?await rows(env,'SELECT u.id,u.name,u.username,u.email,u.timezone_name,u.calendar_color,fm.role,fm.joined_at FROM users u JOIN family_members fm ON fm.user_id=u.id WHERE fm.family_id=? ORDER BY fm.joined_at,u.id',family.id):[];
  const children=family?await rows(env,'SELECT * FROM children WHERE family_id=? ORDER BY id',family.id):[];
  return {authenticated:true,user,family,members,children,vault_envelope:vault?JSON.parse(vault.envelope_json):null,family_vault_ready:!!vault,csrf};
}
function audit(env,fid,uid,event,type,id,summary,metadata={}){return stmt(env,'INSERT INTO audit(family_id,user_id,event_type,entity_type,entity_id,summary,metadata_json,created_at) VALUES(?,?,?,?,?,?,?,?)',fid,uid,event,type,id,summary,JSON.stringify(metadata),now());}
function notify(env,fid,uid,event,title,body,type,id,value=null){return stmt(env,'INSERT INTO notifications(family_id,user_id,actor_id,notification_type,title,body,target_type,target_id,target_value,created_at) SELECT ?,user_id,?,?,?,?,?,?,?,? FROM family_members WHERE family_id=? AND user_id<>?',fid,uid,event,title,body||'',type,id,value,now(),fid,uid);}
async function record(env,ctx,table,fields,event,type,summary){
  const stamp=now(),columns=['family_id','creator_id',...Object.keys(fields),'created_at'];
  const values=[ctx.fid,ctx.uid,...Object.values(fields),stamp];
  if(!['rules'].includes(table)){columns.push('updated_at');values.push(stamp);}
  // Batch statements share one transaction. last_insert_rowid is captured before audit/notifications.
  const write=stmt(env,`INSERT INTO ${table}(${columns.join(',')}) VALUES(${values.map(()=>'?').join(',')}) RETURNING id`,...values);
  const log=stmt(env,'INSERT INTO audit(family_id,user_id,event_type,entity_type,entity_id,summary,metadata_json,created_at) VALUES(?,?,?,?,last_insert_rowid(),?,?,?)',ctx.fid,ctx.uid,event,type,summary,JSON.stringify(fields),stamp);
  const result=await env.DB.batch([write,log]);const id=result[0].results[0].id;
  await notify(env,ctx.fid,ctx.uid,type,summary,fields.title,type,id,fields.start_at||fields.scheduled_at||fields.deadline||fields.due_date||null).run();
  return id;
}
export function expandEvent(item,rangeStart,rangeEnd){
  if(item.cancelled_at)return [];
  const naive=s=>new Date(s.replace(/(?:Z|[+-]\d\d:\d\d)$/,'')+'Z');
  const start=naive(item.start_at),end=item.end_at?naive(item.end_at):null;
  const duration=end?end-start:null,preferred=start.getUTCDate();
  const until=item.recurrence_until?naive(item.recurrence_until+(item.recurrence_until.length===10?'T23:59:59':'')):null;
  const output=[];let current=new Date(start);
  for(let count=0;count<10000;count++){
    if(until&&current>until||rangeEnd&&current>rangeEnd)break;
    if(!rangeStart||current>=rangeStart){const at=current.toISOString().slice(0,16);output.push({...item,series_start_at:item.start_at,series_end_at:item.end_at,start_at:at,end_at:duration?new Date(+current+duration).toISOString().slice(0,16):null,occurrence_key:item.id+':'+at,is_recurring:item.recurrence!=='none'});if(output.length>=2000)break;}
    if(item.recurrence==='daily')current.setUTCDate(current.getUTCDate()+1);
    else if(item.recurrence==='weekly')current.setUTCDate(current.getUTCDate()+7);
    else if(item.recurrence==='monthly'){current.setUTCDate(1);current.setUTCMonth(current.getUTCMonth()+1);const max=new Date(Date.UTC(current.getUTCFullYear(),current.getUTCMonth()+1,0)).getUTCDate();current.setUTCDate(Math.min(preferred,max));}
    else break;
  }return output;
}
function zonedUtc(value,timeZone){
  const intended=Date.parse(value+'Z');let result=intended;
  const formatter=new Intl.DateTimeFormat('en-GB',{timeZone,year:'numeric',month:'2-digit',day:'2-digit',hour:'2-digit',minute:'2-digit',second:'2-digit',hourCycle:'h23'});
  for(let i=0;i<3;i++){const parts=Object.fromEntries(formatter.formatToParts(result).filter(p=>p.type!=='literal').map(p=>[p.type,p.value]));const shown=Date.UTC(+parts.year,+parts.month-1,+parts.day,+parts.hour,+parts.minute,+parts.second);result+=intended-shown;}return result;
}
async function reminders(env,ctx){
  const events=await rows(env,'SELECT * FROM events WHERE family_id=? AND creator_id<>? AND cancelled_at IS NULL AND reminder_minutes>0',ctx.fid,ctx.uid);
  const writes=[],time=Date.now();
  for(const event of events)for(const occurrence of expandEvent(event,new Date(time-8*86400000),new Date(time+8*86400000))){
    const start=zonedUtc(occurrence.start_at,event.timezone_name);if(time>=start-event.reminder_minutes*60000&&time<start){
      writes.push(stmt(env,'INSERT OR IGNORE INTO notifications(family_id,user_id,actor_id,notification_type,title,body,target_type,target_id,target_value,dedupe_key,created_at) VALUES(?,?,?,?,?,?,?,?,?,?,?)',ctx.fid,ctx.uid,event.creator_id,'event_reminder','Event reminder',event.title,'event',event.id,occurrence.start_at,'event-reminder:'+occurrence.occurrence_key,now()));break;
    }
  }if(writes.length)await env.DB.batch(writes);
}
function validatedEvent(data,tz){
  const title=encrypted(data.title,true),notes=encrypted(data.notes),start_at=date(data.start_at),end_at=date(data.end_at,true),recurrence=data.recurrence||'none';
  const recurrence_until=date(data.recurrence_until,true),reminder_minutes=Number(data.reminder_minutes||0),timezone_offset=Number(data.timezone_offset||0);
  if(!['none','daily','weekly','monthly'].includes(recurrence)||end_at&&Date.parse(end_at)<=Date.parse(start_at)||recurrence_until&&recurrence_until.slice(0,10)<start_at.slice(0,10)||!Number.isInteger(reminder_minutes)||reminder_minutes<0||reminder_minutes>10080)fail(400,'Check the event dates, repeat option and reminder.');
  return {title,notes,category:text(data.category||'general',40),start_at,end_at,recurrence,recurrence_until,reminder_minutes,timezone_offset:Number.isInteger(timezone_offset)&&Math.abs(timezone_offset)<=840?timezone_offset:0,timezone_name:tz};
}
async function auth(request,env,path,data){
  const ip=request.headers.get('CF-Connecting-IP')||request.headers.get('oai-authenticated-user-id')||'local';
  const identifier=text(data.identifier||data.email||'',254).toLowerCase();
  const password=data.password;
  if(typeof password!=='string'||password.length>1024)fail(400,'Enter a valid password.');
  await rate(env,'auth-ip:'+ip,100,900);await rate(env,'auth-account:'+identifier,30,900);
  if(path==='/api/auth/login'){
    const user=await one(env,'SELECT * FROM users WHERE lower(email)=? OR lower(username)=?',identifier,identifier);
    const expected=await passwordHash(password,user?.password_hash.split(':')[2]||'unregistered-account-padding');
    if(!user||!same(expected,user.password_hash))fail(401,'Email or password is incorrect.');
    const session=await newSession(env,user.id);return json(await payload(env,user.id,session.csrf),200,{'Set-Cookie':cookie(session.raw)});
  }
  await rate(env,'register:'+ip,20,3600);
  const name=text(data.name||'',100),email=identifier,tz=zone(data.timezone_name||'Europe/London'),color=data.calendar_color||'#8a74ff';
  if(name.length<2||!/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email)||password.length<8||!colors.includes(color))fail(400,'Use your name, a valid email and a password of at least 8 characters.');
  const vault=envelope(data.vault_envelope),hash=await passwordHash(password),stamp=now(),raw=token(),csrf=token();
  const username=(email.split('@')[0].replace(/[^a-z0-9._-]/g,'').slice(0,20)||'parent')+'-'+token().slice(0,8);
  try{await env.DB.batch([
    stmt(env,'INSERT INTO users(name,email,username,timezone_name,calendar_color,password_hash,created_at) VALUES(?,?,?,?,?,?,?)',name,email,username,tz,color,hash,stamp),
    stmt(env,"INSERT INTO families(name,owner_id,invite_code,created_at) SELECT 'Our family',id,?,? FROM users WHERE email=?",token(),stamp,email),
    stmt(env,"INSERT INTO family_members(family_id,user_id,role,joined_at) SELECT f.id,u.id,'parent',? FROM families f JOIN users u ON f.owner_id=u.id WHERE u.email=?",stamp,email),
    stmt(env,'INSERT INTO user_vaults(user_id,envelope_json,created_at,updated_at) SELECT id,?,?,? FROM users WHERE email=?',vault,stamp,stamp,email),
    stmt(env,"INSERT INTO audit(family_id,user_id,event_type,entity_type,entity_id,summary,metadata_json,created_at) SELECT f.id,u.id,'created','family',f.id,'Created family space','{}',? FROM families f JOIN users u ON f.owner_id=u.id WHERE u.email=?",stamp,email),
    stmt(env,'INSERT INTO sessions(token_hash,user_id,csrf,expires_at) SELECT ?,id,?,? FROM users WHERE email=?',await sha(raw),csrf,seconds()+2592000,email)
  ]);}catch(error){if(/unique/i.test(error.message))fail(409,'That email address is already in use.');throw error;}
  const user=await one(env,'SELECT id FROM users WHERE email=?',email);return json(await payload(env,user.id,csrf),201,{'Set-Cookie':cookie(raw)});
}
async function secureInvite(env,ctx,data,path){
  const lookup=text(data.lookup||data.invite_lookup||'',43);if(!/^[A-Za-z0-9_-]{43}$/.test(lookup))fail(400,'Invalid secure invite code.');
  if(path==='/api/family/invite'){
    if((await one(env,'SELECT COUNT(*) n FROM family_members WHERE family_id=?',ctx.fid)).n>=2)fail(409,'This family space already has two parents.');
    const p=data.payload;if(!p||p.v!==1||!/^[A-Za-z0-9_-]{16}$/.test(p.iv||'')||!/^[A-Za-z0-9_-]{64}$/.test(p.data||''))fail(400,'Invalid encrypted invitation.');
    const expires=new Date(Date.now()+7*86400000).toISOString();
    await env.DB.batch([stmt(env,'DELETE FROM family_invites WHERE family_id=?',ctx.fid),stmt(env,'INSERT INTO family_invites(lookup_hash,family_id,created_by,payload_json,created_at,expires_at) VALUES(?,?,?,?,?,?)',lookup,ctx.fid,ctx.uid,JSON.stringify(p),now(),expires)]);
    return json({ok:true,expires_at:expires},201);
  }
  const invite=await one(env,'SELECT * FROM family_invites WHERE lookup_hash=? AND expires_at>? AND claimed_by IS NULL',lookup,now());
  if(!invite)fail(404,'That invite code is invalid or has expired.');
  if(invite.family_id===ctx.fid)fail(409,'This account is already in that family space.');
  if((await one(env,'SELECT COUNT(*) n FROM family_members WHERE family_id=?',invite.family_id)).n>=2)fail(409,'This family space already has two parents.');
  if(path.endsWith('/resolve'))return json({payload:JSON.parse(invite.payload_json)});
  const wrapped=envelope(data.envelope);
  for(const table of ['messages','events','handovers','decisions','expenses','children','rules'])if((await one(env,`SELECT COUNT(*) n FROM ${table} WHERE family_id=?`,ctx.fid)).n)fail(409,'This account already has family records. Joining would leave them behind.');
  if((await one(env,'SELECT COUNT(*) n FROM family_members WHERE family_id=?',ctx.fid)).n!==1)fail(409,'This account already belongs to a shared family.');
  // A claim and every membership/key write are one transaction. All statements depend on the claim.
  const valid='EXISTS(SELECT 1 FROM family_invites WHERE lookup_hash=? AND claimed_by=?)';
  const result=await env.DB.batch([
    stmt(env,'UPDATE family_invites SET claimed_by=? WHERE lookup_hash=? AND claimed_by IS NULL AND expires_at>? AND (SELECT COUNT(*) FROM family_members WHERE family_id=family_invites.family_id)<2',ctx.uid,lookup,now()),
    stmt(env,`DELETE FROM family_members WHERE user_id=? AND family_id=? AND ${valid}`,ctx.uid,ctx.fid,lookup,ctx.uid),
    stmt(env,`INSERT INTO family_members(family_id,user_id,role,joined_at) SELECT ?,?,'parent',? WHERE ${valid}`,invite.family_id,ctx.uid,now(),lookup,ctx.uid),
    stmt(env,`UPDATE user_vaults SET envelope_json=?,updated_at=? WHERE user_id=? AND ${valid}`,wrapped,now(),ctx.uid,lookup,ctx.uid),
    stmt(env,`INSERT INTO audit(family_id,user_id,event_type,entity_type,entity_id,summary,metadata_json,created_at) SELECT ?,?,'joined','family',?,'Joined family space','{}',? WHERE ${valid}`,invite.family_id,ctx.uid,invite.family_id,now(),lookup,ctx.uid),
    stmt(env,'DELETE FROM family_invites WHERE family_id=? AND claimed_by=?',invite.family_id,ctx.uid)
  ]);
  if(!result[0].meta.changes)fail(409,'That invitation has already been used.');
  await notify(env,invite.family_id,ctx.uid,'family_joined','Co-parent connected',ctx.user.name+' joined your family space','home',invite.family_id).run();
  return json(await payload(env,ctx.uid,ctx.session.csrf));
}
const messageSelect='SELECT m.*,u.name sender_name,(SELECT MIN(read_at) FROM message_reads mr WHERE mr.message_id=m.id AND mr.user_id<>m.sender_id) read_at FROM messages m JOIN users u ON u.id=m.sender_id';
async function messages(request,env,ctx,path,data,url){
  if(path==='/api/messages/verify'){
    const items=await rows(env,'SELECT * FROM messages WHERE family_id=? ORDER BY id',ctx.fid);let previous='GENESIS';
    for(const item of items){const expected=await sha([ctx.fid,item.sender_id,item.created_at,item.body,previous].join('|'));if(item.prev_hash!==previous||item.record_hash!==expected)return json({verified:false,broken_at:item.id});previous=expected;}
    return json({verified:true,count:items.length,head_hash:previous});
  }
  if(path==='/api/messages/status'){
    const unread=await one(env,'SELECT COUNT(*) n FROM messages m WHERE m.family_id=? AND m.sender_id<>? AND NOT EXISTS(SELECT 1 FROM message_reads r WHERE r.message_id=m.id AND r.user_id=?)',ctx.fid,ctx.uid,ctx.uid);
    const typing=await one(env,'SELECT u.name FROM typing_status t JOIN users u ON u.id=t.user_id WHERE t.family_id=? AND t.user_id<>? AND t.expires_at>? LIMIT 1',ctx.fid,ctx.uid,seconds());
    const read=await rows(env,'SELECT m.id,r.read_at FROM messages m JOIN message_reads r ON r.message_id=m.id WHERE m.family_id=? AND m.sender_id=? AND r.user_id<>? ORDER BY m.id DESC LIMIT 100',ctx.fid,ctx.uid,ctx.uid);
    return json({unread:unread.n,typing_name:typing?.name||null,reads:Object.fromEntries(read.map(r=>[r.id,r.read_at]))});
  }
  if(path==='/api/messages/typing'){
    if(typeof data.typing!=='boolean')fail(400,'Invalid typing status.');
    if(data.typing)await run(env,'INSERT INTO typing_status VALUES(?,?,?) ON CONFLICT(family_id,user_id) DO UPDATE SET expires_at=excluded.expires_at',ctx.fid,ctx.uid,seconds()+6);
    else await run(env,'DELETE FROM typing_status WHERE family_id=? AND user_id=?',ctx.fid,ctx.uid);return json({ok:true});
  }
  if(request.method==='POST'){
    const body=encrypted(data.body,true);if(body.length>12000)fail(400,'Message is too long.');
    for(let attempt=0;attempt<8;attempt++){
      const head=(await one(env,'SELECT message_head FROM families WHERE id=?',ctx.fid)).message_head,stamp=now();
      const hash=await sha([ctx.fid,ctx.uid,stamp,body,head].join('|'));
      const result=await env.DB.batch([
        stmt(env,'INSERT INTO messages(family_id,sender_id,body,prev_hash,record_hash,created_at) SELECT ?,?,?,?,?,? FROM families WHERE id=? AND message_head=? RETURNING id',ctx.fid,ctx.uid,body,head,hash,stamp,ctx.fid,head),
        stmt(env,'UPDATE families SET message_head=? WHERE id=? AND message_head=? AND EXISTS(SELECT 1 FROM messages WHERE record_hash=?)',hash,ctx.fid,head,hash),
        stmt(env,"INSERT INTO audit(family_id,user_id,event_type,entity_type,entity_id,summary,metadata_json,created_at) SELECT ?,?,'sent','message',id,'Sent message',?,? FROM messages WHERE record_hash=?",ctx.fid,ctx.uid,JSON.stringify({hash}),stamp,hash)
      ]);
      const id=result[0].results[0]?.id;if(!id)continue;
      await notify(env,ctx.fid,ctx.uid,'message','New message from '+ctx.user.name,body,'message',id,String(id)).run();return json({ok:true,id,hash},201);
    }fail(409,'Messages are busy. Please send again.');
  }
  const cursors=['before','after','around'].filter(k=>url.searchParams.has(k));if(cursors.length>1)fail(400,'Invalid message cursor.');
  const kind=cursors[0],cursor=kind?Number(url.searchParams.get(kind)):null;if(kind&&(!Number.isSafeInteger(cursor)||cursor<(kind==='after'?0:1)))fail(400,'Invalid message cursor.');
  let items;
  if(kind==='around'){
    if(!await one(env,'SELECT id FROM messages WHERE id=? AND family_id=?',cursor,ctx.fid))fail(404,'Message not found.');
    const before=await rows(env,messageSelect+' WHERE m.family_id=? AND m.id<=? ORDER BY m.id DESC LIMIT 25',ctx.fid,cursor);
    const after=await rows(env,messageSelect+' WHERE m.family_id=? AND m.id>? ORDER BY m.id ASC LIMIT 25',ctx.fid,cursor);items=before.reverse().concat(after);
  }else{items=await rows(env,messageSelect+' WHERE m.family_id=?'+(kind?' AND m.id'+(kind==='before'?'<':'>')+'?':'')+' ORDER BY m.id '+(kind==='after'?'ASC':'DESC')+' LIMIT 50',...([ctx.fid].concat(kind?[cursor]:[])));if(kind!=='after')items.reverse();}
  const unread=items.filter(m=>m.sender_id!==ctx.uid);if(unread.length)await env.DB.batch(unread.map(m=>stmt(env,'INSERT OR IGNORE INTO message_reads VALUES(?,?,?)',m.id,ctx.uid,now())));
  if(kind==='around')return json({messages:items,has_older:!!await one(env,'SELECT 1 FROM messages WHERE family_id=? AND id<? LIMIT 1',ctx.fid,items[0].id),has_newer:!!await one(env,'SELECT 1 FROM messages WHERE family_id=? AND id>? LIMIT 1',ctx.fid,items.at(-1).id),target_id:cursor});
  return json(items);
}
async function notifications(env,ctx,data,path){
  if(path.endsWith('/read')){
    let where='family_id=? AND user_id=? AND read_at IS NULL',args=[now(),ctx.fid,ctx.uid];
    if(data.id){where+=' AND id=?';args.push(Number(data.id));}
    if(data.page){const mapping={messages:['message'],calendar:['event'],handovers:['handover'],decisions:['decision'],expenses:['expense'],rules:['rule'],evidence:['activity'],home:['home','family','child']};const types=mapping[data.page]||[];if(!types.length)fail(400,'Unknown notification page.');where+=' AND target_type IN ('+types.map(()=>'?').join(',')+') AND id<=?';args.push(...types,Number(data.through_id)||0);}
    await run(env,'UPDATE notifications SET read_at=? WHERE '+where,...args);return json({ok:true});
  }
  await reminders(env,ctx);return json({unread:(await one(env,'SELECT COUNT(*) n FROM notifications WHERE family_id=? AND user_id=? AND read_at IS NULL',ctx.fid,ctx.uid)).n,items:await rows(env,'SELECT * FROM notifications WHERE family_id=? AND user_id=? AND read_at IS NULL ORDER BY id DESC LIMIT 100',ctx.fid,ctx.uid)});
}
async function routes(request,env){
  const url=new URL(request.url),path=url.pathname,method=request.method,write=!['GET','HEAD'].includes(method);
  if(path==='/api/version')return json({version:VERSION});
  if(path==='/health')return json({ok:true,version:VERSION});
  if(!env.DB)fail(503,'Storage is being prepared. Please try again shortly.');
  if(write){const origin=request.headers.get('Origin');if(origin&&origin!==url.origin)fail(403,'Request origin is not allowed.');}
  let data={};if(write&&!(request.headers.get('Content-Type')||'').startsWith('multipart/form-data')){
    if(!(request.headers.get('Content-Type')||'').startsWith('application/json'))fail(415,'JSON is required.');
    try{const body=await request.text();if(body.length>100000)fail(413,'Request is too large.');data=JSON.parse(body);if(!data||typeof data!=='object'||Array.isArray(data))fail(400,'Invalid request.');}catch(error){if(error.status)throw error;fail(400,'Invalid JSON.');}
  }
  if(['/api/auth/register','/api/auth/login'].includes(path)&&method==='POST')return auth(request,env,path,data);
  const session=await sessionFor(request,env);if(path==='/api/me'&&!session)return json({authenticated:false});if(!session)fail(401,'Sign in required');
  if(write&&!same(request.headers.get('X-CSRF-Token')||'',session.csrf))fail(403,'Security token expired. Refresh and try again.');
  const user=await one(env,'SELECT id,name,timezone_name FROM users WHERE id=?',session.user_id);
  const member=await one(env,'SELECT family_id FROM family_members WHERE user_id=?',session.user_id);if(!user||!member)fail(401,'Sign in required');
  const ctx={uid:user.id,fid:member.family_id,user,session};
  if(path==='/api/me'&&method==='GET')return json(await payload(env,ctx.uid,session.csrf));
  if(path==='/api/sync'&&method==='GET'){
    const state=await one(env,`SELECT
      (SELECT COALESCE(MAX(id),0) FROM audit WHERE family_id=?) audit,
      (SELECT COALESCE(MAX(r.read_at),'') FROM message_reads r JOIN messages m ON m.id=r.message_id WHERE m.family_id=?) reads,
      (SELECT COUNT(*) FROM notifications WHERE family_id=? AND user_id=? AND read_at IS NULL) unread,
      (SELECT COALESCE(group_concat(user_id || ':' || expires_at),'') FROM typing_status WHERE family_id=? AND expires_at>?) typing`,ctx.fid,ctx.fid,ctx.fid,ctx.uid,ctx.fid,seconds());
    return json({revision:await sha(JSON.stringify([ctx.fid,state]))});
  }
  if(path==='/api/auth/logout'&&method==='POST'){await run(env,'DELETE FROM sessions WHERE token_hash=?',session.token_hash);return json({ok:true},200,{'Set-Cookie':cookie('',0)});}
  if(path==='/api/vault/legacy'&&method==='GET')return json([]);
  if(path==='/api/vault/setup'&&method==='POST'){
    if(data.records?.length)fail(400,'Legacy data migration is not available in v2.');const wrapped=envelope(data.envelope);await run(env,'UPDATE user_vaults SET envelope_json=?,updated_at=? WHERE user_id=?',wrapped,now(),ctx.uid);return json({ok:true,vault_envelope:data.envelope});
  }
  if(['/api/family/invite','/api/family/invite/resolve','/api/family/join'].includes(path)&&method==='POST')return secureInvite(env,ctx,data,path);
  if(path.startsWith('/api/messages')&&((method==='GET'&&['/api/messages','/api/messages/verify','/api/messages/status'].includes(path))||(method==='POST'&&['/api/messages','/api/messages/typing'].includes(path))))return messages(request,env,ctx,path,data,url);
  if(path==='/api/live')return json({error:'Automatic refresh is active.'},404);
  if((path==='/api/notifications'&&method==='GET')||(path==='/api/notifications/read'&&method==='POST'))return notifications(env,ctx,data,path);
  if(path==='/api/children'&&method==='POST'){
    const name=encrypted(data.name,true),birthday=encrypted(data.birthday);const result=await env.DB.batch([
      stmt(env,'INSERT INTO children(family_id,name,birthday,created_at) VALUES(?,?,?,?) RETURNING id',ctx.fid,name,birthday,now()),
      stmt(env,"INSERT INTO audit(family_id,user_id,event_type,entity_type,entity_id,summary,metadata_json,created_at) VALUES(?,?,'created','child',last_insert_rowid(),'Added child profile','{}',?)",ctx.fid,ctx.uid,now())
    ]);return json({ok:true,id:result[0].results[0].id},201);
  }
  if(path==='/api/events/status'&&method==='GET'){const items=await rows(env,'SELECT * FROM events WHERE family_id=? ORDER BY id',ctx.fid);return json({revision:await sha(JSON.stringify(items)),count:items.length});}
  if(path==='/api/events'&&method==='GET'){
    const start=url.searchParams.get('start'),end=url.searchParams.get('end');if(start)date(start);if(end)date(end);
    const items=await rows(env,'SELECT e.*,u.name creator_name,u.calendar_color creator_color FROM events e JOIN users u ON u.id=e.creator_id WHERE e.family_id=? AND e.cancelled_at IS NULL ORDER BY e.start_at',ctx.fid);
    return json(items.flatMap(e=>expandEvent(e,new Date(start||Date.now()-365*86400000),new Date(end||Date.now()+730*86400000))).sort((a,b)=>a.start_at.localeCompare(b.start_at)).slice(0,1000));
  }
  if(path==='/api/events'&&method==='POST'){const fields=validatedEvent(data,ctx.user.timezone_name);return json({ok:true,id:await record(env,ctx,'events',fields,'created','event','Calendar event added'),warnings:[]},201);}
  const eventMatch=path.match(/^\/api\/events\/(\d+)$/);
  if(eventMatch&&['PUT','DELETE'].includes(method)){
    const id=Number(eventMatch[1]),previous=await one(env,'SELECT * FROM events WHERE id=? AND family_id=? AND cancelled_at IS NULL',id,ctx.fid);if(!previous)fail(404,'Event not found.');
    const fields=method==='DELETE'?{cancelled_at:now()}:validatedEvent(data,ctx.user.timezone_name);fields.updated_at=now();
    await env.DB.batch([stmt(env,'UPDATE events SET '+Object.keys(fields).map(k=>k+'=?').join(',')+' WHERE id=? AND family_id=?',...Object.values(fields),id,ctx.fid),audit(env,ctx.fid,ctx.uid,method==='DELETE'?'cancelled':'updated','event',id,'Calendar event '+(method==='DELETE'?'cancelled':'updated'),{before:previous,after:fields})]);
    await notify(env,ctx.fid,ctx.uid,'event_updated','Calendar event changed',fields.title||previous.title,method==='DELETE'?'activity':'event',id,fields.start_at||previous.start_at).run();return json({ok:true,warnings:[]});
  }
  const lists={handovers:'scheduled_at DESC',decisions:'id DESC',expenses:'id DESC',rules:'id DESC'};
  const table=path.slice('/api/'.length);
  if(lists[table]&&method==='GET')return json(await rows(env,`SELECT t.*,u.name creator_name FROM ${table} t JOIN users u ON u.id=t.creator_id WHERE t.family_id=? ORDER BY t.${lists[table]}`,ctx.fid));
  if(method==='POST'&&['handovers','decisions','rules'].includes(table)){
    let fields={title:encrypted(data.title,true)},type=table==='rules'?'rule':table.slice(0,-1);
    if(table==='handovers')Object.assign(fields,{scheduled_at:date(data.scheduled_at),location:encrypted(data.location),timezone_name:ctx.user.timezone_name,status:'pending'});
    if(table==='decisions')Object.assign(fields,{details:encrypted(data.details),deadline:date(data.deadline,true),status:'pending'});
    if(table==='rules')Object.assign(fields,{rule_type:text(data.rule_type||'custom',50),value_text:encrypted(data.value_text,true)});
    const summary={handovers:'Handover requested',decisions:'Decision requested',rules:'Agreement rule added'}[table];
    return json({ok:true,id:await record(env,ctx,table,fields,table==='rules'?'created':'requested',type,summary)},201);
  }
  const responseMatch=path.match(/^\/api\/(handovers|decisions|expenses)\/(\d+)\/(respond|complete)$/);
  if(responseMatch&&method==='POST'){
    const [,table,idText,action]=responseMatch,id=Number(idText),type=table.slice(0,-1);
    const item=await one(env,`SELECT * FROM ${table} WHERE id=? AND family_id=?`,id,ctx.fid);if(!item)fail(404,'Record not found.');
    if(action==='complete'&&table!=='handovers')fail(404,'Action not found.');
    const status=action==='complete'?'completed':data.status;
    const allowed=table==='expenses'?['approved','declined','paid']:action==='complete'?['completed']:['accepted','declined','countered'];if(!allowed.includes(status))fail(400,'Invalid response.');
    if(action==='respond'&&status!=='paid'&&item.creator_id===ctx.uid)fail(403,'The other parent must respond to this request.');
    if(item.status==='completed')fail(409,'This handover is already complete.');
    const fields={status,updated_at:now()};if(table!=='expenses'&&action==='respond')fields.response_note=encrypted(data.response_note);if(action==='complete')fields.completed_at=now();
    await env.DB.batch([stmt(env,`UPDATE ${table} SET `+Object.keys(fields).map(k=>k+'=?').join(',')+' WHERE id=? AND family_id=?',...Object.values(fields),id,ctx.fid),audit(env,ctx.fid,ctx.uid,status,type,id,type.charAt(0).toUpperCase()+type.slice(1)+' '+status,{before:item,after:fields})]);
    await notify(env,ctx.fid,ctx.uid,type+'_response',type.charAt(0).toUpperCase()+type.slice(1)+' '+status,item.title,type,id,item.scheduled_at||item.deadline||item.due_date||null).run();return json({ok:true,...(fields.completed_at?{completed_at:fields.completed_at}:{})});
  }
  if(path==='/api/expenses'&&method==='POST'){
    const form=await request.formData(),title=encrypted(form.get('title'),true),amount=String(form.get('amount')||''),split=Number(form.get('split_percent')||50);
    if(!/^\d{1,8}(?:\.\d{1,2})?$/.test(amount)||Number(amount)<=0||!Number.isInteger(split)||split<0||split>100)fail(400,'Enter a valid expense amount and split.');
    const amount_pence=Math.round(Number(amount)*100),due_date=date(form.get('due_date'),true),file=form.get('receipt');let receipt_path=null;
    if(file&&file.size){if(!env.BUCKET)fail(503,'Receipt storage is being prepared.');if(file.size>8*1024*1024)fail(413,'Receipt must be smaller than 8 MB.');const bytes=await file.arrayBuffer();if(new TextDecoder().decode(bytes.slice(0,4))!=='PTF1'||bytes.byteLength<32)fail(400,'An encrypted receipt is required.');receipt_path=crypto.randomUUID()+'.ptenc';await env.BUCKET.put('receipts/'+ctx.fid+'/'+receipt_path,bytes,{httpMetadata:{contentType:'application/octet-stream'}});}
    try{return json({ok:true,id:await record(env,ctx,'expenses',{title,amount_pence,split_percent:split,due_date,status:'pending',receipt_path},'requested','expense','Expense requested')},201);}catch(error){if(receipt_path)await env.BUCKET.delete('receipts/'+ctx.fid+'/'+receipt_path);throw error;}
  }
  if(path.startsWith('/api/receipts/')&&method==='GET'){
    const filename=decodeURIComponent(path.slice('/api/receipts/'.length));if(!/^[a-f0-9-]{36}\.ptenc$/.test(filename))fail(404,'Receipt not found.');
    if(!await one(env,'SELECT id FROM expenses WHERE receipt_path=? AND family_id=?',filename,ctx.fid))fail(404,'Receipt not found.');
    const file=await env.BUCKET.get('receipts/'+ctx.fid+'/'+filename);if(!file)fail(404,'Receipt not found.');return new Response(file.body,{headers:{'Content-Type':'application/octet-stream','Content-Disposition':'attachment; filename="encrypted-receipt.ptenc"','Cache-Control':'no-store'}});
  }
  if(path==='/api/timeline'&&method==='GET'){
    const limit=Math.min(1000,Math.max(1,Number(url.searchParams.get('limit'))||300));return json(await rows(env,"SELECT a.*,u.name actor_name,m.body detail FROM audit a LEFT JOIN users u ON u.id=a.user_id LEFT JOIN messages m ON a.entity_type='message' AND m.id=a.entity_id AND m.family_id=a.family_id WHERE a.family_id=? ORDER BY a.id DESC LIMIT ?",ctx.fid,limit));
  }
  if(path==='/api/feature-requests'&&method==='POST'){const body=text(data.body||'',100);if(!body)fail(400,'Type your feature request first.');const result=await stmt(env,'INSERT INTO feature_requests(family_id,user_id,body,created_at) VALUES(?,?,?,?) RETURNING id',ctx.fid,ctx.uid,body,now()).first();return json({ok:true,id:result.id},201);}
  fail(404,'Not found.');
}
export async function handleApi(request,env){try{return await routes(request,env);}catch(error){if(error.status)return json({error:error.message},error.status);console.error('Request failed:',error.name);return json({error:'The request could not be completed. Please try again.'},500);}}
