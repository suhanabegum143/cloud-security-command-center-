import { test } from 'node:test';
import assert from 'node:assert/strict';
import { spawn } from 'node:child_process';
import { mkdtempSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import path from 'node:path';
import net from 'node:net';
import { once } from 'node:events';
import { totpCode, passwordPolicy } from './security.mjs';
import { inspectText } from './scanner.mjs';
function getPort(){return new Promise((resolve,reject)=>{const s=net.createServer();s.once('error',reject);s.listen(0,'127.0.0.1',()=>{let port=s.address().port;s.close(()=>resolve(port));});});}

test('TOTP and offline scanner sanity checks',()=>{
  assert.equal(totpCode('JBSWY3DPEHPK3PXP', 1).length,6);
  assert.equal(passwordPolicy('short'), 'Use a password of 12–128 characters.');
  assert.equal(passwordPolicy('Winding river berries 42!'),null);
  assert.ok(inspectText('cidr_blocks = ["0.0.0.0/0"]\nfrom_port = 22').length>=1);
  assert.equal(inspectText('private_only: true').length,0);
});

test('secure local auth + TOTP enrollment + scan workflow',async(t)=>{
  const dir=mkdtempSync(path.join(tmpdir(),'cscc-test-'));
  const port=await getPort();
  const base=`http://127.0.0.1:${port}`;
  const child=spawn(process.execPath,['server.mjs'],{cwd:process.cwd(),env:{...process.env,PORT:String(port),CSCC_DB_FILE:path.join(dir,'test.sqlite'),CSCC_LOGIN_OTP:'required'},stdio:['ignore','pipe','pipe']});
  let logs='';child.stdout.on('data',x=>logs+=x.toString());child.stderr.on('data',x=>logs+=x.toString());
  t.after(async()=>{child.kill();if(child.exitCode===null){try{await Promise.race([once(child,'exit'),new Promise(r=>setTimeout(r,600))]);}catch{}} rmSync(dir,{recursive:true,force:true});});
  for(let i=0;i<100;i++){
    if(logs.includes('Prototype is running'))break;
    if(child.exitCode!==null)throw Error('Server exited: '+logs);
    await new Promise(r=>setTimeout(r,70));
  }
  assert.ok(logs.includes('Prototype is running'),logs);
  let cookie='';
  async function req(uri,body=null, extra={}){
    const res=await fetch(base+uri,{method:body?'POST':'GET',headers:{...(body?{'Content-Type':'application/json'}:{}),...(cookie?{Cookie:cookie}:{}),...extra},...(body?{body:JSON.stringify(body)}:{})});
    const got=res.headers.get('set-cookie');if(got)cookie=got.split(';')[0];
    const type=res.headers.get('content-type')||'';
    return {status:res.status,headers:res.headers,data:type.includes('json')?await res.json():await res.text()};
  }
  assert.equal((await req('/api/status')).data.needsSetup,true);
  assert.equal((await req('/api/me')).status,401);
  assert.equal((await req('/api/overview')).status,401);
  const password='Winter clouds are violet! 347';
  const start=await req('/api/setup/start',{name:'Demo Admin',email:'admin@example.com',password});
  assert.equal(start.status,200,JSON.stringify(start.data));
  assert.ok(start.data.secret);
  assert.equal((await req('/api/status')).data.needsSetup,true,'Not provisioned until verification');
  assert.equal((await req('/api/setup/verify',{setupToken:start.data.setupToken,code:'123456'})).status,401);
  const setup=await req('/api/setup/verify',{setupToken:start.data.setupToken,code:totpCode(start.data.secret)});
  assert.equal(setup.status,201,JSON.stringify(setup.data));
  assert.equal(setup.data.recoveryCodes.length,8);
  assert.equal((await req('/api/status')).data.needsSetup,false);
  assert.equal((await req('/api/me')).data.role,'admin');
  assert.ok(cookie.includes('cscc_session='));
  let scan=await req('/api/scan',{label:'Test IaC',text:'from_port = 22\ncidr_blocks = ["0.0.0.0/0"]\nprivileged: true'});
  assert.equal(scan.status,200,JSON.stringify(scan.data));assert.ok(scan.data.detected>=2);
  const findingRes=await req('/api/findings');assert.equal(findingRes.status,200);
  assert.ok(findingRes.data.findings.length>=2);
  const id=findingRes.data.findings[0].id;
  assert.equal((await req(`/api/findings/${id}/status`,{status:'resolved'})).status,200);
  assert.ok((await req('/api/overview')).data.resolved>=1);
  assert.equal((await req('/api/report.csv')).status,200);
  assert.equal((await req('/api/demo/load',{})).status,200);
  assert.equal((await req('/api/demo/load',{})).status,200);
  assert.equal((await req('/api/demo/reset',{})).status,200);
  assert.equal((await req('/api/logout',{})).status,200);
  assert.equal((await req('/api/me')).status,401);
  let login=await req('/api/login/start',{email:'admin@example.com',password});
  assert.equal(login.status,200,JSON.stringify(login.data));
  assert.equal((await req('/api/me')).status,401,'Password is not sufficient for a session');
  assert.equal((await req('/api/login/verify',{challenge:login.data.challenge,code:'000000'})).status,401);
  const verified=await req('/api/login/verify',{challenge:login.data.challenge,code:setup.data.recoveryCodes[0]});
  assert.equal(verified.status,200,JSON.stringify(verified.data));
  assert.equal((await req('/api/me')).status,200);
  // A used recovery code is rejected in a fresh login challenge.
  await req('/api/logout',{});
  login=await req('/api/login/start',{email:'admin@example.com',password});
  assert.equal((await req('/api/login/verify',{challenge:login.data.challenge,code:setup.data.recoveryCodes[0]})).status,401);
  assert.equal((await req('/api/login/verify',{challenge:login.data.challenge,code:setup.data.recoveryCodes[1]})).status,200);
  const hostile=await req('/api/scan',{label:'Cross-origin',text:'123456'}, {Origin:'https://example.org'});
  assert.equal(hostile.status,403);
  assert.equal((await req('/api/health')).data.ok,true);
  assert.equal((await req('/')).status,200);
});
