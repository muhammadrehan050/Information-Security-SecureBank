import {test} from 'node:test';
import assert from 'node:assert/strict';
import {spawn} from 'node:child_process';
import {mkdtempSync,rmSync} from 'node:fs';
import {tmpdir} from 'node:os';
import {join} from 'node:path';
import {DatabaseSync} from 'node:sqlite';

test('Security hardening regression suite',async t=>{
 const dir=mkdtempSync(join(tmpdir(),'securebank-sec-')),port=29000+Math.floor(Math.random()*20000),base=`http://127.0.0.1:${port}`;
 let output='';const p=spawn(process.execPath,['server.mjs'],{cwd:process.cwd(),env:{...process.env,DATA_DIR:dir,PORT:String(port),DEMO_MODE:'1',COOKIE_SECURE:'0'},stdio:['ignore','pipe','pipe']});
 p.stdout.on('data',d=>output+=d);p.stderr.on('data',d=>output+=d);
 t.after(async()=>{p.kill();if(p.exitCode===null)await new Promise(r=>p.once('exit',r));rmSync(dir,{recursive:true,force:true});});
 for(let i=0;i<120&&!output.includes('SecureBank running');i++)await new Promise(r=>setTimeout(r,50));assert.match(output,/SecureBank running/);
 async function req(path,data,extra={}){const r=await fetch(base+'/api/'+path,{method:data===undefined?'GET':'POST',headers:{...(data===undefined?{}:{'Content-Type':'application/json'}),...extra},body:data===undefined?undefined:JSON.stringify(data)});return {status:r.status,data:await r.json(),cookie:r.headers.get('set-cookie')?.split(';')[0],headers:r.headers};}
 const ali=await req('login',{email:'ali@securebank.test',password:'DemoBank!2026'});assert.equal(ali.status,200);
 const account=(await req('accounts',undefined,{Cookie:ali.cookie})).data[0];
 await t.test('cross-site writes blocked even with authenticated cookie',async()=>{
   assert.equal((await req('logout',{}, {Cookie:ali.cookie,Origin:'https://evil.example'})).status,403);
   assert.equal((await req('logout',{}, {Cookie:ali.cookie,'Sec-Fetch-Site':'cross-site'})).status,403);
   assert.equal((await req('logout',{}, {Cookie:ali.cookie,Referer:'https://evil.example/page'})).status,403);
   assert.equal((await req('me',undefined,{Cookie:ali.cookie})).status,200);
 });
 await t.test('same-origin requests continue working',async()=>{
   assert.equal((await req('accounts',undefined,{Cookie:ali.cookie})).status,200);
   assert.equal((await req('accounts',{type:'CURRENT'},{Cookie:ali.cookie,'Sec-Fetch-Site':'same-origin'})).status,200);
 });
 await t.test('SQL injection payloads are data, not executable SQL',async()=>{
   const q=await req('register',{name:"Robert'); DROP TABLE users;--",email:'injection@example.test',password:'SafePassword!123'});
   assert.equal(q.status,200);
   const injection=await req('login',{email:"' OR 1=1 --@example.test",password:'SafePassword!123'});
   assert.ok([400,401].includes(injection.status));
   assert.equal((await req('me',undefined,{Cookie:ali.cookie})).status,200);
 });
 await t.test('invalid note types rejected and balances unchanged',async()=>{
   const before=(await req('accounts',undefined,{Cookie:ali.cookie})).data.find(a=>a.id===account.id).balance;
   const bad=await req('transfer',{sender:account.id,recipient:'100000000002',amount:100,note:{attack:'payload'},requestId:'security-test-request-0001'},{Cookie:ali.cookie,'Sec-Fetch-Site':'same-origin'});
   assert.equal(bad.status,400);
   const after=(await req('accounts',undefined,{Cookie:ali.cookie})).data.find(a=>a.id===account.id).balance;
   assert.equal(after,before);
 });
 await t.test('encrypted database fields and append-only audit remain enforced',async()=>{
   const db=new DatabaseSync(join(dir,'bank.sqlite'));
   assert.ok(!db.prepare('SELECT details FROM accounts WHERE id=?').get(account.id).details.includes(account.number));
   assert.throws(()=>db.exec('UPDATE audit SET action="forged" WHERE seq=1'));
   assert.throws(()=>db.exec('DELETE FROM audit'));
   db.close();
 });
 await t.test('security headers and response data minimization',async()=>{
   const r=await req('me',undefined,{Cookie:ali.cookie});
   assert.equal(r.headers.get('x-content-type-options'),'nosniff');
   assert.equal(r.headers.get('cache-control'),'no-store');
   assert.equal(r.data.pass,undefined);
   assert.equal(r.data.session,undefined);
   assert.equal(r.data.name,'Ali Khan');
 });
});
