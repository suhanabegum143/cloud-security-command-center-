import http from 'node:http';
import { readFileSync, mkdirSync, existsSync } from 'node:fs';
import { join, resolve, dirname } from 'node:path';
import { fileURLToPath } from 'node:url';
import { DatabaseSync } from 'node:sqlite';
import {
  randomToken, sha256, makeTotpSecret, checkTotp, passwordHash,
  passwordVerify, passwordPolicy, recoveryCodes, normalizeRecovery
} from './security.mjs';
import { inspectText, SAMPLE_TEXT } from './scanner.mjs';
import { randomInt, timingSafeEqual } from 'node:crypto';
import { sendMail, mailEnabled, ownerEmail } from './email.mjs';
import { createFullDashboard } from './dashboard.mjs';

const ROOT = dirname(fileURLToPath(import.meta.url));
const FILE = process.env.CSCC_DB_FILE || join(ROOT,'data','command-center.sqlite');
mkdirSync(dirname(FILE),{recursive:true});
const db = new DatabaseSync(FILE);
db.exec(`PRAGMA journal_mode=WAL; PRAGMA foreign_keys=ON;
CREATE TABLE IF NOT EXISTS users (
 id INTEGER PRIMARY KEY, name TEXT NOT NULL, email TEXT NOT NULL UNIQUE COLLATE NOCASE,
 password_hash TEXT NOT NULL, totp_secret TEXT NOT NULL, last_totp_step INTEGER NOT NULL DEFAULT -1,
 created_at INTEGER NOT NULL
);
CREATE TABLE IF NOT EXISTS setup_pending (
 token_hash TEXT PRIMARY KEY, name TEXT NOT NULL, email TEXT NOT NULL,
 password_hash TEXT NOT NULL, totp_secret TEXT NOT NULL, expires_at INTEGER NOT NULL,
 attempts INTEGER NOT NULL DEFAULT 0
);
CREATE TABLE IF NOT EXISTS login_challenges (
 token_hash TEXT PRIMARY KEY, user_id INTEGER NOT NULL REFERENCES users(id),
 expires_at INTEGER NOT NULL, attempts INTEGER NOT NULL DEFAULT 0
);
CREATE TABLE IF NOT EXISTS recovery_codes (
 id INTEGER PRIMARY KEY, user_id INTEGER NOT NULL REFERENCES users(id), code_hash TEXT NOT NULL UNIQUE
);
CREATE TABLE IF NOT EXISTS sessions (
 token_hash TEXT PRIMARY KEY, user_id INTEGER NOT NULL REFERENCES users(id), expires_at INTEGER NOT NULL
);
CREATE TABLE IF NOT EXISTS findings (
 id INTEGER PRIMARY KEY AUTOINCREMENT, rule_id TEXT NOT NULL, title TEXT NOT NULL,
 category TEXT NOT NULL, severity TEXT NOT NULL, description TEXT NOT NULL,
 recommendation TEXT NOT NULL, status TEXT NOT NULL DEFAULT 'open', source TEXT NOT NULL,
 label TEXT NOT NULL, created_at INTEGER NOT NULL
);
CREATE TABLE IF NOT EXISTS scans (
 id INTEGER PRIMARY KEY AUTOINCREMENT, label TEXT NOT NULL, detected INTEGER NOT NULL,
 source TEXT NOT NULL, created_at INTEGER NOT NULL
);
CREATE TABLE IF NOT EXISTS audit (
 id INTEGER PRIMARY KEY AUTOINCREMENT, action TEXT NOT NULL, detail TEXT NOT NULL, created_at INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS ix_findings_created ON findings(created_at DESC);
CREATE INDEX IF NOT EXISTS ix_audit_created ON audit(created_at DESC);
`);

// Upgrade older local databases without deleting user information.
function addColumn(table,column,definition) {
  if (!db.prepare(`PRAGMA table_info(${table})`).all().some(x=>x.name===column)) {
    db.exec(`ALTER TABLE ${table} ADD COLUMN ${column} ${definition}`);
  }
}
addColumn('users','role',"TEXT NOT NULL DEFAULT 'admin'");
addColumn('users','last_login_at','INTEGER');
addColumn('users','email_verified_at','INTEGER');
addColumn('setup_pending','email_code_hash','TEXT');
addColumn('setup_pending','delivery',"TEXT NOT NULL DEFAULT 'totp'");
addColumn('login_challenges','email_code_hash','TEXT');
addColumn('login_challenges','delivery',"TEXT NOT NULL DEFAULT 'totp'");
addColumn('findings','owner_id','INTEGER NOT NULL DEFAULT 1');
addColumn('scans','owner_id','INTEGER NOT NULL DEFAULT 1');
addColumn('audit','user_id','INTEGER');
db.exec(`
CREATE TABLE IF NOT EXISTS signup_pending (
 token_hash TEXT PRIMARY KEY, name TEXT NOT NULL, email TEXT NOT NULL,
 password_hash TEXT NOT NULL, code_hash TEXT NOT NULL,
 expires_at INTEGER NOT NULL, attempts INTEGER NOT NULL DEFAULT 0
);
CREATE TABLE IF NOT EXISTS email_change_codes (
 user_id INTEGER PRIMARY KEY REFERENCES users(id), code_hash TEXT NOT NULL, nonce TEXT NOT NULL,
 expires_at INTEGER NOT NULL, attempts INTEGER NOT NULL DEFAULT 0
);
CREATE TABLE IF NOT EXISTS email_recovery_codes (
 user_id INTEGER PRIMARY KEY REFERENCES users(id), code_hash TEXT NOT NULL, nonce TEXT NOT NULL,
 expires_at INTEGER NOT NULL, attempts INTEGER NOT NULL DEFAULT 0
);
CREATE TABLE IF NOT EXISTS admin_notifications (
 id INTEGER PRIMARY KEY AUTOINCREMENT, user_id INTEGER NOT NULL, action TEXT NOT NULL,
 status TEXT NOT NULL, created_at INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS ix_findings_owner ON findings(owner_id);
CREATE INDEX IF NOT EXISTS ix_scans_owner ON scans(owner_id);
`);
const DAY = 24 * 60 * 60 * 1000;
const COOKIE = 'cscc_session';
// Password-only login by default for a simpler local demo.
// Set CSCC_LOGIN_OTP=required to restore a code at every sign-in.
const LOGIN_OTP_REQUIRED = process.env.CSCC_LOGIN_OTP === 'required';
const SESSION_MS = 8 * 60 * 60 * 1000;
const ipAttempts = new Map();
const JSON_HEADERS = {'Content-Type':'application/json; charset=utf-8','Cache-Control':'no-store'};
const files = new Map([
  ['/','index.html','text/html; charset=utf-8'],
  ['/index.html','index.html','text/html; charset=utf-8'],
  ['/app.js','app.js','text/javascript; charset=utf-8'],
  ['/full-dashboard.js','full-dashboard.js','text/javascript; charset=utf-8'],
  ['/style.css','style.css','text/css; charset=utf-8'],
  ['/favicon.svg','favicon.svg','image/svg+xml'],
].map(([route,file,mime])=>[route,{file,mime}]));
const now = () => Date.now();
const usersCount = () => db.prepare('SELECT COUNT(*) AS n FROM users').get().n;
const audit = (action,detail,userId=null) => db.prepare('INSERT INTO audit(action,detail,created_at,user_id) VALUES(?,?,?,?)').run(action, String(detail).slice(0,300),now(),userId);
const fail = (status,msg) => Object.assign(new Error(msg),{status});
function rateLimit(key,limit=7,window=15*60*1000) {
  const entries = (ipAttempts.get(key)||[]).filter(t=>now()-t<window);
  if(entries.length>=limit){ ipAttempts.set(key,entries); throw fail(429,'Too many attempts. Please retry in 15 minutes.'); }
  entries.push(now()); ipAttempts.set(key,entries);
  if(ipAttempts.size>1000) for(const [k,v] of ipAttempts) if(v.every(t=>now()-t>window)) ipAttempts.delete(k);
}
function send(res,status,body,more={}) {
  res.writeHead(status,{...JSON_HEADERS,...more}); res.end(JSON.stringify(body));
}
function cookieValue(req){
  return (req.headers.cookie||'').split(';').map(x=>x.trim()).find(x=>x.startsWith(`${COOKIE}=`))?.slice(COOKIE.length+1);
}
function session(req){
  const token=cookieValue(req);
  if(!token || !/^[0-9a-f]{64}$/.test(token)) return null;
  return db.prepare(`SELECT s.token_hash,u.id,u.name,u.email,u.role,u.created_at FROM sessions s JOIN users u ON u.id=s.user_id WHERE s.token_hash=? AND s.expires_at>?`).get(sha256(token),now())||null;
}
function requireUser(req){ const u=session(req); if(!u) throw fail(401,'Sign in to continue.'); return u; }
function setCookie(res,token){ res.setHeader('Set-Cookie',`${COOKIE}=${token}; HttpOnly; SameSite=Strict; Path=/; Max-Age=${SESSION_MS/1000}`); }
function clearCookie(res){ res.setHeader('Set-Cookie',`${COOKIE}=; HttpOnly; SameSite=Strict; Path=/; Max-Age=0`); }
function startSession(userId,res){
  db.prepare('DELETE FROM sessions WHERE expires_at<?').run(now());
  const token=randomToken();
  db.prepare('INSERT INTO sessions(token_hash,user_id,expires_at) VALUES(?,?,?)').run(sha256(token),userId,now()+SESSION_MS);
  setCookie(res,token);
}
function getUser(id){ return db.prepare('SELECT * FROM users WHERE id=?').get(id); }
function isEmail(v){ return typeof v==='string' && v.length<=254 && /^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(v); }
function cleanEmail(v){ return String(v||'').trim().toLowerCase(); }
function safeLabel(v){ return String(v||'Untitled').trim().slice(0,80).replace(/[\x00-\x1f]/g,' '); }
async function bodyJson(req,maxBytes=65_536){
  if(!String(req.headers['content-type']||'').startsWith('application/json')) throw fail(415,'Use application/json.');
  let size=0, chunks=[];
  for await (const chunk of req) {
    size+=chunk.length;
    if(size>maxBytes) throw fail(413,'Request too large.');
    chunks.push(chunk);
  }
  try {const obj=JSON.parse(Buffer.concat(chunks).toString('utf8')); if(!obj || typeof obj!=='object' || Array.isArray(obj)) throw new Error();return obj;}
  catch{throw fail(400,'Invalid JSON request.');}
}
function otpCode(){return String(randomInt(0,1000000)).padStart(6,'0');}
function hashOtp(nonce,code){return sha256(`${nonce}:${code}`);}
function matchingOtp(stored,nonce,code){
  if(!stored || typeof code!=='string' || !/^\d{6}$/.test(code))return false;
  const a=Buffer.from(stored,'hex'), b=Buffer.from(hashOtp(nonce,code),'hex');
  return a.length===b.length && timingSafeEqual(a,b);
}
function deliveryError(e){
  // Never print the SMTP password or the recipient's OTP to logs.
  console.error('[Email] delivery failed:', e?.message?.replace(/[A-Za-z0-9]{16,}/g,'[redacted]') || 'SMTP error');
  return fail(503,'Cannot send verification email. Check SMTP settings, internet access and Gmail App Password.');
}
async function sendOtp(email,code,purpose){
  await sendMail(email,'CSCC verification code',`Your CSCC code for ${purpose} is: ${code}\n\nExpires in 10 minutes (login codes expire in 5 minutes).\nIf you did not request this, ignore this email. Do not share this code.`);
}
async function notifyOwner(user,action){
  if(!mailEnabled || !ownerEmail || process.env.CSCC_NOTIFY_OWNER==='0') return;
  let status='delivered';
  try{
    await sendMail(ownerEmail,`CSCC notice: ${action}`,`Cloud Security Command Center\nEvent: ${action}\nName: ${user.name}\nEmail: ${user.email}\nRole: ${user.role}\nWhen: ${new Date().toISOString()}\n\nNo passwords, verification codes, recovery codes or security secrets are included.\nThis is an account activity notification, not a full export of personal data.`);
  }catch(e){status='failed';console.error('[Email] administrator notification was not delivered (no credentials logged).');}
  db.prepare('INSERT INTO admin_notifications(user_id,action,status,created_at) VALUES(?,?,?,?)').run(user.id,action,status,now());
}
function verifyAuthFactor(user,code){
  const normalized=normalizeRecovery(code);
  if(normalized.length===12){
    const hash=sha256(`${user.id}:${normalized}`);
    const entry=db.prepare('SELECT id FROM recovery_codes WHERE user_id=? AND code_hash=?').get(user.id,hash);
    if(entry){ db.prepare('DELETE FROM recovery_codes WHERE id=?').run(entry.id); return true; }
  }
  if(!user.totp_secret)return false;
  const step=checkTotp(user.totp_secret,String(code??''),user.last_totp_step);
  if(step===null) return false;
  db.prepare('UPDATE users SET last_totp_step=? WHERE id=?').run(step,user.id);
  return true;
}
function ruleCounts(ownerId){
  const rows=db.prepare('SELECT severity,status,COUNT(*) as n FROM findings WHERE owner_id=? GROUP BY severity,status').all(ownerId);
  const summary={all:0,open:0,critical:0,high:0,resolved:0,scans:db.prepare('SELECT COUNT(*) as n FROM scans WHERE owner_id=?').get(ownerId).n};
  for(const row of rows){summary.all+=row.n;if(row.status==='resolved')summary.resolved+=row.n;else{ summary.open+=row.n;if(row.severity==='CRITICAL')summary.critical+=row.n;if(row.severity==='HIGH')summary.high+=row.n; }}
  summary.demo=db.prepare("SELECT COUNT(*) AS n FROM findings WHERE source='demo' AND owner_id=?").get(ownerId).n;
  return summary;
}
function listFindings(ownerId){ return db.prepare('SELECT * FROM findings WHERE owner_id=? ORDER BY created_at DESC,id DESC LIMIT 250').all(ownerId); }
function scanSource(content,label,source,ownerId,projectId=null){
  const matched=inspectText(content);
  const stmt=db.prepare(`INSERT INTO findings(rule_id,title,category,severity,description,recommendation,status,source,label,created_at,owner_id,project_id) VALUES(?,?,?,?,?,?,'open',?,?,?,?,?)`);
  db.exec('BEGIN');
  try {
    for(const item of matched) stmt.run(item.id,item.title,item.category,item.severity,item.description,item.recommendation,source,label,now(),ownerId,projectId);
    db.prepare('INSERT INTO scans(label,detected,source,created_at,owner_id,project_id) VALUES(?,?,?,?,?,?)').run(label,matched.length,source,now(),ownerId,projectId);
    audit('scan.completed',`${label}: ${matched.length} possible issue(s) (${source})`,ownerId);
    db.exec('COMMIT');
  } catch(e) { db.exec('ROLLBACK'); throw e; }
  return matched.length;
}
function csvSafe(v){
  const text=String(v??'');
  const guarded=/^[\s]*[=+\-@\t\r]/.test(text)?`'${text}`:text;
  return `"${guarded.replaceAll('"','""')}"`;
}
const fullDashboard = createFullDashboard({ db, now, audit, fail, bodyJson, send });
async function api(req,res,pathname){
  if(req.method==='GET' && pathname==='/api/health')return send(res,200,{ok:true,mode:'offline-local',version:'6.1'});
  if(req.method==='GET' && pathname==='/api/status')return send(res,200,{needsSetup:usersCount()===0,local:true,otpRequired:LOGIN_OTP_REQUIRED,emailEnabled:mailEnabled,ownerAlertsConfigured:Boolean(mailEnabled&&ownerEmail&&process.env.CSCC_NOTIFY_OWNER!=='0'),loginMode:LOGIN_OTP_REQUIRED?'password-and-code':'password-only'});

  const ip=req.socket.remoteAddress||'local';
  if(req.method==='POST' && pathname==='/api/setup/start'){
    rateLimit(`setup:${ip}`,8);
    if(usersCount())throw fail(403,'Administrator already exists.');
    const b=await bodyJson(req),email=cleanEmail(b.email),name=String(b.name||'').trim(),password=b.password;
    if(!isEmail(email)||name.length<2||name.length>80)throw fail(400,'Enter a display name and a valid email.');
    const issue=passwordPolicy(password,email);if(issue)throw fail(400,issue);
    const token=randomToken(),secret=makeTotpSecret(),hash=await passwordHash(password);
    const delivery=mailEnabled?'email':'totp', code=delivery==='email'?otpCode():null;
    db.prepare('DELETE FROM setup_pending WHERE expires_at<?').run(now());
    db.prepare('INSERT INTO setup_pending(token_hash,name,email,password_hash,totp_secret,expires_at,email_code_hash,delivery) VALUES(?,?,?,?,?,?,?,?)').run(sha256(token),name,email,hash,secret,now()+10*60*1000,code?hashOtp(token,code):null,delivery);
    if(code){try{await sendOtp(email,code,'administrator registration');}catch(e){db.prepare('DELETE FROM setup_pending WHERE token_hash=?').run(sha256(token));throw deliveryError(e);}}
    const uri=`otpauth://totp/${encodeURIComponent('CSCC Local:'+email)}?secret=${secret}&issuer=${encodeURIComponent('CSCC Local')}&algorithm=SHA1&digits=6&period=30`;
    return send(res,200,{setupToken:token,delivery,secret:delivery==='totp'?secret:undefined,uri:delivery==='totp'?uri:undefined,expiresInSeconds:600});
  }
  if(req.method==='POST' && pathname==='/api/setup/verify'){
    rateLimit(`setupverify:${ip}`,12);
    if(usersCount())throw fail(403,'Administrator already exists.');
    const b=await bodyJson(req);
    if(typeof b.setupToken!=='string'||!/^[a-f0-9]{64}$/.test(b.setupToken))throw fail(400,'Setup expired. Restart registration.');
    const pending=db.prepare('SELECT * FROM setup_pending WHERE token_hash=? AND expires_at>?').get(sha256(b.setupToken),now());
    if(!pending)throw fail(400,'Setup expired. Restart registration.');
    if(pending.attempts>=5)throw fail(429,'Too many OTP attempts. Restart setup.');
    db.prepare('UPDATE setup_pending SET attempts=attempts+1 WHERE token_hash=?').run(pending.token_hash);
    const slot=pending.delivery==='email'? -1 : checkTotp(pending.totp_secret,String(b.code||''));
    if(pending.delivery==='email'?!matchingOtp(pending.email_code_hash,b.setupToken,b.code):slot===null)throw fail(401,'Invalid or expired verification code.');
    const recovery=recoveryCodes();
    db.exec('BEGIN');
    try {
      if(usersCount())throw fail(403,'Administrator already exists.');
      const r=db.prepare('INSERT INTO users(name,email,password_hash,totp_secret,last_totp_step,created_at,email_verified_at,role,last_login_at) VALUES(?,?,?,?,?,?,?,?,?)').run(pending.name,pending.email,pending.password_hash,pending.delivery==='totp'?pending.totp_secret:'',slot,now(),pending.delivery==='email'?now():null,'admin',now());
      const id=Number(r.lastInsertRowid);
      for(const code of recovery)db.prepare('INSERT INTO recovery_codes(user_id,code_hash) VALUES(?,?)').run(id,sha256(`${id}:${normalizeRecovery(code)}`));
      db.prepare('DELETE FROM setup_pending').run();
      audit('account.created','Local administrator created with verified second factor',id);
      db.exec('COMMIT');
      startSession(id,res);
    }catch(e){db.exec('ROLLBACK');throw e;}
    await notifyOwner(getUser(1),'Administrator registered');
    return send(res,201,{ok:true,recoveryCodes:recovery});
  }
  if(req.method==='POST' && pathname==='/api/signup/start'){
    rateLimit(`signup:${ip}`,6);
    if(!usersCount())throw fail(403,'The local administrator must set up the workspace first.');
    if(!mailEnabled)throw fail(503,'New user registration requires configured SMTP email.');
    const b=await bodyJson(req),name=String(b.name||'').trim(),email=cleanEmail(b.email),password=b.password;
    if(name.length<2||name.length>80||!isEmail(email))throw fail(400,'Enter a valid name and email address.');
    const policy=passwordPolicy(password,email);if(policy)throw fail(400,policy);
    if(db.prepare('SELECT id FROM users WHERE email=?').get(email))throw fail(409,'This email is already registered. Sign in instead.');
    rateLimit(`signupaddr:${email}`,3,30*60*1000);
    const token=randomToken(),code=otpCode();
    db.prepare('DELETE FROM signup_pending WHERE expires_at<?').run(now());
    db.prepare('DELETE FROM signup_pending WHERE email=?').run(email);
    db.prepare('INSERT INTO signup_pending(token_hash,name,email,password_hash,code_hash,expires_at) VALUES(?,?,?,?,?,?)')
      .run(sha256(token),name,email,await passwordHash(password),hashOtp(token,code),now()+10*60*1000);
    try{await sendOtp(email,code,'new user registration');}catch(e){db.prepare('DELETE FROM signup_pending WHERE token_hash=?').run(sha256(token));throw deliveryError(e);}
    return send(res,200,{signupToken:token,expiresInSeconds:600,delivery:'email'});
  }
  if(req.method==='POST' && pathname==='/api/signup/verify'){
    rateLimit(`signupcheck:${ip}`,15);
    const b=await bodyJson(req);
    if(typeof b.signupToken!=='string'||!/^[a-f0-9]{64}$/.test(b.signupToken))throw fail(400,'Signup challenge expired.');
    const pending=db.prepare('SELECT * FROM signup_pending WHERE token_hash=? AND expires_at>?').get(sha256(b.signupToken),now());
    if(!pending)throw fail(400,'Signup challenge expired. Start again.');
    if(pending.attempts>=5)throw fail(429,'Too many verification attempts. Start again.');
    db.prepare('UPDATE signup_pending SET attempts=attempts+1 WHERE token_hash=?').run(pending.token_hash);
    if(!matchingOtp(pending.code_hash,b.signupToken,String(b.code||'')))throw fail(401,'Incorrect verification code.');
    const result=db.prepare("INSERT INTO users(name,email,password_hash,totp_secret,created_at,role,email_verified_at,last_login_at) VALUES(?,?,?,'',?,'member',?,?)")
      .run(pending.name,pending.email,pending.password_hash,now(),now(),now());
    const id=Number(result.lastInsertRowid);
    db.prepare('DELETE FROM signup_pending WHERE email=?').run(pending.email);
    startSession(id,res);
    audit('account.created',`Email-verified member registered: ${pending.email}`,id);
    await notifyOwner(getUser(id),'New user registered');
    return send(res,201,{ok:true});
  }
  if(req.method==='POST' && pathname==='/api/login/start'){
    rateLimit(`login:${ip}`,12);
    const b=await bodyJson(req),email=cleanEmail(b.email),password=b.password;
    if(!isEmail(email)||typeof password!=='string'||password.length>128) throw fail(401,'Invalid email or password.');
    const user=db.prepare('SELECT * FROM users WHERE email=?').get(email);
    // Burn similar scrypt work even when no username matches; generic error prevents enumeration.
    const correct=await passwordVerify(password,user?.password_hash || DUMMY_HASH);
    if(!user||!correct)throw fail(401,'Invalid email or password.');
    if(!LOGIN_OTP_REQUIRED){
      startSession(user.id,res);
      db.prepare('UPDATE users SET last_login_at=? WHERE id=?').run(now(),user.id);
      audit('auth.login',`Password sign-in: ${user.email}`,user.id);
      await notifyOwner(getUser(user.id),'User signed in');
      return send(res,200,{ok:true,authenticated:true,user:{name:user.name,email:user.email,role:user.role}});
    }
    const challenge=randomToken();
    db.prepare('DELETE FROM login_challenges WHERE expires_at<?').run(now());
    const backupAvailable=user.role==='admin' && db.prepare('SELECT COUNT(*) AS n FROM recovery_codes WHERE user_id=?').get(user.id).n>0;
    const offline=Boolean(b.preferOffline)&&user.role==='admin'&&(Boolean(user.totp_secret)||backupAvailable);
    const delivery=mailEnabled&&!offline?'email':'totp';
    if(delivery==='totp'&&!user.totp_secret&&!backupAvailable)throw fail(503,'Email delivery is unavailable. Contact the administrator.');
    const code=delivery==='email'?otpCode():null;
    db.prepare('DELETE FROM login_challenges WHERE user_id=?').run(user.id);
    db.prepare('INSERT INTO login_challenges(token_hash,user_id,expires_at,email_code_hash,delivery) VALUES(?,?,?,?,?)').run(sha256(challenge),user.id,now()+5*60*1000,code?hashOtp(challenge,code):null,delivery);
    if(code){try{await sendOtp(user.email,code,'sign-in');}catch(e){db.prepare('DELETE FROM login_challenges WHERE token_hash=?').run(sha256(challenge));throw deliveryError(e);}}
    return send(res,200,{challenge,delivery,expiresInSeconds:300});
  }
  if(req.method==='POST' && pathname==='/api/login/verify'){
    rateLimit(`otp:${ip}`,20);
    const b=await bodyJson(req);
    if(typeof b.challenge!=='string'||!/^[a-f0-9]{64}$/.test(b.challenge))throw fail(400,'Login challenge expired.');
    const challenge=db.prepare('SELECT * FROM login_challenges WHERE token_hash=? AND expires_at>?').get(sha256(b.challenge),now());
    if(!challenge)throw fail(401,'Login challenge expired. Start sign-in again.');
    if(challenge.attempts>=5){db.prepare('DELETE FROM login_challenges WHERE token_hash=?').run(challenge.token_hash); throw fail(429,'Too many incorrect codes. Start sign-in again.');}
    db.prepare('UPDATE login_challenges SET attempts=attempts+1 WHERE token_hash=?').run(challenge.token_hash);
    const user=getUser(challenge.user_id);
    let verified=false;
    if(user && challenge.delivery==='email'){
      verified=matchingOtp(challenge.email_code_hash,b.challenge,String(b.code||''));
      if(!verified && user.role==='admin')verified=verifyAuthFactor(user,b.code);
    }else if(user)verified=verifyAuthFactor(user,b.code);
    if(!verified)throw fail(401,'Invalid, expired, or already-used verification code.');
    db.prepare('DELETE FROM login_challenges WHERE user_id=?').run(user.id);
    startSession(user.id,res);db.prepare('UPDATE users SET last_login_at=? WHERE id=?').run(now(),user.id);audit('auth.login',`Signed in: ${user.email}`,user.id);
    await notifyOwner(getUser(user.id),'User signed in');
    return send(res,200,{ok:true,user:{name:user.name,email:user.email}});
  }
  if(req.method==='POST' && pathname==='/api/recovery/email/start'){
    rateLimit(`reset:${ip}`,5,30*60*1000);
    if(!mailEnabled)throw fail(503,'Email password recovery requires configured SMTP.');
    const b=await bodyJson(req),email=cleanEmail(b.email);
    if(!isEmail(email))throw fail(400,'Enter a valid email address.');
    const user=db.prepare('SELECT id,email FROM users WHERE email=?').get(email);
    if(user){
      rateLimit(`resetaddr:${email}`,3,30*60*1000);
      const code=otpCode(), nonce=randomToken(16);
      db.prepare('INSERT INTO email_recovery_codes(user_id,code_hash,nonce,expires_at,attempts) VALUES(?,?,?,?,0) ON CONFLICT(user_id) DO UPDATE SET code_hash=excluded.code_hash,nonce=excluded.nonce,expires_at=excluded.expires_at,attempts=0')
        .run(user.id,hashOtp(nonce,code),nonce,now()+10*60*1000);
      try{await sendOtp(user.email,code,'password recovery');}catch(e){db.prepare('DELETE FROM email_recovery_codes WHERE user_id=?').run(user.id);throw deliveryError(e);}
    }
    return send(res,200,{ok:true,message:'If an account exists, a recovery code has been sent.'});
  }
  if(req.method==='POST' && pathname==='/api/recovery/email/verify'){
    rateLimit(`resetverify:${ip}`,12);
    const b=await bodyJson(req),email=cleanEmail(b.email);
    if(!isEmail(email)||typeof b.code!=='string')throw fail(400,'Enter your email and code.');
    const user=db.prepare('SELECT * FROM users WHERE email=?').get(email);
    const challenge=user?db.prepare('SELECT * FROM email_recovery_codes WHERE user_id=? AND expires_at>?').get(user.id,now()):null;
    if(!challenge||challenge.attempts>=5)throw fail(401,'Recovery code invalid or expired.');
    db.prepare('UPDATE email_recovery_codes SET attempts=attempts+1 WHERE user_id=?').run(user.id);
    if(!matchingOtp(challenge.code_hash,challenge.nonce,b.code))throw fail(401,'Recovery code invalid or expired.');
    const policy=passwordPolicy(b.newPassword,email);if(policy)throw fail(400,policy);
    db.prepare('UPDATE users SET password_hash=? WHERE id=?').run(await passwordHash(b.newPassword),user.id);
    db.prepare('DELETE FROM sessions WHERE user_id=?').run(user.id);
    db.prepare('DELETE FROM login_challenges WHERE user_id=?').run(user.id);
    db.prepare('DELETE FROM email_recovery_codes WHERE user_id=?').run(user.id);
    audit('account.password.reset',`Verified email password reset: ${user.email}`,user.id);
    await notifyOwner(getUser(user.id),'Password reset');
    return send(res,200,{ok:true});
  }
  if(req.method==='POST' && pathname==='/api/recovery/reset'){
    rateLimit(`recovery:${ip}`,7);
    const b=await bodyJson(req),email=cleanEmail(b.email);
    if(!isEmail(email)||typeof b.code1!=='string'||typeof b.code2!=='string')throw fail(400,'Enter the email and two different backup codes.');
    const user=db.prepare('SELECT * FROM users WHERE email=?').get(email);
    if(!user||normalizeRecovery(b.code1)===normalizeRecovery(b.code2)||normalizeRecovery(b.code1).length!==12||normalizeRecovery(b.code2).length!==12)throw fail(401,'Recovery details are invalid.');
    const error=passwordPolicy(b.newPassword,email);if(error)throw fail(400,error);
    const ids=[];
    for(const code of [b.code1,b.code2]){
      const row=db.prepare('SELECT id FROM recovery_codes WHERE user_id=? AND code_hash=?').get(user.id,sha256(`${user.id}:${normalizeRecovery(code)}`));
      if(!row)throw fail(401,'Recovery details are invalid.'); ids.push(row.id);
    }
    const hashed=await passwordHash(b.newPassword);
    db.exec('BEGIN');
    try {
      for(const id of ids) { const r=db.prepare('DELETE FROM recovery_codes WHERE id=? AND user_id=?').run(id,user.id); if(r.changes !== 1)throw fail(401,'Recovery details are invalid.'); }
      db.prepare('UPDATE users SET password_hash=? WHERE id=?').run(hashed,user.id);
      db.prepare('DELETE FROM sessions WHERE user_id=?').run(user.id);
      db.prepare('DELETE FROM login_challenges WHERE user_id=?').run(user.id);
      audit('auth.recovery','Administrator password reset with two one-time recovery codes');
      db.exec('COMMIT');
    }catch(e){db.exec('ROLLBACK');throw e;}
    return send(res,200,{ok:true,message:'Password reset. Sign in with the new password and your authenticator.'});
  }
  if(req.method==='POST' && pathname==='/api/logout'){
    const token=cookieValue(req);
    if(token && /^[a-f0-9]{64}$/.test(token)) db.prepare('DELETE FROM sessions WHERE token_hash=?').run(sha256(token));
    clearCookie(res);return send(res,200,{ok:true});
  }
  const current=requireUser(req);
  if(await fullDashboard.handle(req,res,pathname,current)) return;
  if(req.method==='GET' && pathname==='/api/me')return send(res,200,{name:current.name,email:current.email,role:current.role,totp:Boolean(getUser(current.id).totp_secret),emailEnabled:mailEnabled});
  if(req.method==='POST' && pathname==='/api/admin/mail/test'){
    if(current.role!=='admin')throw fail(403,'Administrator permission required.');
    rateLimit(`mailtest:${current.id}`,3,15*60*1000);
    if(!mailEnabled)throw fail(503,'SMTP is not configured. Copy .env.example to .env, set your Gmail address and Google App Password, then restart.');
    if(!ownerEmail || process.env.CSCC_NOTIFY_OWNER==='0')throw fail(503,'Owner email notifications are disabled. Set CSCC_OWNER_EMAIL and CSCC_NOTIFY_OWNER=1 in .env, then restart.');
    const recipients=[...new Set([current.email,ownerEmail])];
    for(const address of recipients){
      try{ await sendMail(address,'CSCC email test',`This is a test from CSCC Local.\nDelivered to: ${address}\nTime: ${new Date().toISOString()}\n\nIf you received this, your SMTP configuration works for this mailbox.`); }
      catch(e){throw deliveryError(e);}
    }
    audit('mail.test',`Administrator requested SMTP test (${recipients.length} recipient(s))`,current.id);
    return send(res,200,{ok:true,message:'Test email accepted by the SMTP server. Check the administrator and account inboxes (and Spam).',recipientCount:recipients.length});
  }
  if(req.method==='GET' && pathname==='/api/admin/users'){
    if(current.role!=='admin')throw fail(403,'Administrator permission required.');
    return send(res,200,{users:db.prepare('SELECT id,name,email,role,created_at,last_login_at,email_verified_at FROM users ORDER BY id DESC LIMIT 500').all(),notices:db.prepare('SELECT n.id,n.action,n.status,n.created_at,u.email FROM admin_notifications n JOIN users u ON u.id=n.user_id ORDER BY n.id DESC LIMIT 50').all()});
  }
  if(req.method==='GET' && pathname==='/api/overview' && new URL(req.url,'http://localhost').searchParams.has('projectId')){
    const ws=fullDashboard.workspace(current.id,new URL(req.url,'http://localhost').searchParams.get('projectId'));
    return send(res,200,{all:ws.findings.length,open:ws.metrics.open,critical:ws.metrics.critical,high:ws.findings.filter(f=>f.severity==='HIGH'&&f.status!=='resolved').length,resolved:ws.findings.filter(f=>f.status==='resolved').length,scans:ws.scans.length,demo:ws.findings.filter(f=>f.source==='demo').length,recent:ws.events.slice(0,5)});
  }
  if(req.method==='GET' && pathname==='/api/overview')return send(res,200,{...ruleCounts(current.id),recent:db.prepare('SELECT id,action,detail,created_at FROM audit WHERE user_id=? ORDER BY id DESC LIMIT 5').all(current.id)});
  if(req.method==='GET' && pathname==='/api/findings'){
    const url=new URL(req.url,'http://localhost');
    return send(res,200,{findings:url.searchParams.has('projectId')?fullDashboard.workspace(current.id,url.searchParams.get('projectId')).findings:listFindings(current.id)});
  }
  if(req.method==='GET' && pathname==='/api/activity')return send(res,200,{audit:db.prepare('SELECT * FROM audit WHERE user_id=? ORDER BY id DESC LIMIT 120').all(current.id),scans:db.prepare('SELECT * FROM scans WHERE owner_id=? ORDER BY id DESC LIMIT 60').all(current.id)});
  if(req.method==='POST' && pathname==='/api/scan'){
    const b=await bodyJson(req),label=safeLabel(b.label);
    if(typeof b.text!=='string'||b.text.length<5||b.text.length>50000)throw fail(400,'Paste between 5 and 50,000 characters of configuration text.');
    if(label.length<2)throw fail(400,'Give the scan a short name.');
    const project=fullDashboard.ownedProject(current.id,b.projectId);
    const detected=scanSource(b.text,label,'local-scan',current.id,project.id);
    return send(res,200,{detected,message:detected?`${detected} potential issue(s) found.`:'No configured patterns matched. This does not prove a file is secure.'});
  }
  if(req.method==='POST' && pathname==='/api/demo/load'){
    const b=await bodyJson(req);
    const project=fullDashboard.ownedProject(current.id,b.projectId);
    // Only seed once per project and never pretend these are live findings.
    if(!db.prepare("SELECT COUNT(*) AS n FROM scans WHERE source='demo' AND owner_id=? AND project_id=?").get(current.id,project.id).n)scanSource(SAMPLE_TEXT,'Built-in training example','demo',current.id,project.id);
    return send(res,200,{ok:true,count:ruleCounts(current.id).demo});
  }
  if(req.method==='POST' && pathname==='/api/demo/reset'){
    const b=await bodyJson(req);
    const p=fullDashboard.ownedProject(current.id,b.projectId);
    db.exec('BEGIN');
    try {db.prepare("DELETE FROM findings WHERE source='demo' AND owner_id=? AND project_id=?").run(current.id,p.id); db.prepare("DELETE FROM scans WHERE source='demo' AND owner_id=? AND project_id=?").run(current.id,p.id);audit('demo.cleared','Training data removed',current.id);db.exec('COMMIT');}catch(e){db.exec('ROLLBACK');throw e;}
    return send(res,200,{ok:true});
  }
  const match = /^\/api\/findings\/(\d+)\/status$/.exec(pathname);
  if(req.method==='POST' && match){
    const b=await bodyJson(req),status=b.status;
    if(!['open','investigating','resolved'].includes(status))throw fail(400,'Status must be open, investigating or resolved.');
    const finding=db.prepare('SELECT id FROM findings WHERE id=? AND owner_id=?').get(Number(match[1]),current.id);
    if(!finding)throw fail(404,'Finding not found.');
    db.prepare('UPDATE findings SET status=? WHERE id=?').run(status,finding.id);
    audit('finding.updated',`Finding #${finding.id} changed to ${status}`,current.id);
    return send(res,200,{ok:true});
  }
  if(req.method==='GET' && pathname==='/api/report.csv'){
    const url=new URL(req.url,'http://localhost');
    const rows=url.searchParams.has('projectId')?fullDashboard.workspace(current.id,url.searchParams.get('projectId')).findings:listFindings(current.id);
    const keys=['id','title','severity','category','status','source','label','created_at','description','recommendation'];
    const csv=[keys.join(','),...rows.map(row=>keys.map(key=>csvSafe(row[key])).join(','))].join('\r\n');
    res.writeHead(200,{'Content-Type':'text/csv; charset=utf-8','Content-Disposition':'attachment; filename="cscc-findings.csv"','Cache-Control':'no-store'});res.end(csv);return;
  }
  if(req.method==='POST' && pathname==='/api/account/password/code'){
    rateLimit(`changemail:${current.id}`,5,30*60*1000);
    if(!mailEnabled)throw fail(503,'Email is not configured. Use your authenticator code instead.');
    const code=otpCode(),nonce=randomToken(16);
    db.prepare('INSERT INTO email_change_codes(user_id,code_hash,nonce,expires_at,attempts) VALUES(?,?,?,?,0) ON CONFLICT(user_id) DO UPDATE SET code_hash=excluded.code_hash,nonce=excluded.nonce,expires_at=excluded.expires_at,attempts=0').run(current.id,hashOtp(nonce,code),nonce,now()+10*60*1000);
    try{await sendOtp(current.email,code,'password change');}catch(e){db.prepare('DELETE FROM email_change_codes WHERE user_id=?').run(current.id);throw deliveryError(e);}
    return send(res,200,{ok:true});
  }
  if(req.method==='POST' && pathname==='/api/account/password'){
    rateLimit(`change:${ip}`,8);
    const b=await bodyJson(req),user=getUser(current.id);
    if(typeof b.currentPassword!=='string'||!await passwordVerify(b.currentPassword,user.password_hash))throw fail(401,'Current password is incorrect.');
    const err=passwordPolicy(b.newPassword,user.email);if(err)throw fail(400,err);
    let accepted=false;
    if(mailEnabled){
      const change=db.prepare('SELECT * FROM email_change_codes WHERE user_id=? AND expires_at>?').get(user.id,now());
      if(change&&change.attempts<5){
        db.prepare('UPDATE email_change_codes SET attempts=attempts+1 WHERE user_id=?').run(user.id);
        accepted=matchingOtp(change.code_hash,change.nonce,String(b.code||''));
      }
    }
    if(!accepted&&user.totp_secret)accepted=verifyAuthFactor(user,b.code);
    if(!accepted)throw fail(401,'Invalid email verification or authenticator code.');
    db.prepare('DELETE FROM email_change_codes WHERE user_id=?').run(user.id);
    const hash=await passwordHash(b.newPassword);
    db.prepare('UPDATE users SET password_hash=? WHERE id=?').run(hash,user.id);
    db.prepare('DELETE FROM sessions WHERE user_id=?').run(user.id);
    clearCookie(res);audit('account.password.changed','Password changed and sessions revoked',user.id);
    await notifyOwner(getUser(user.id),'Password changed');
    return send(res,200,{ok:true,message:'Password changed. Sign in again.'});
  }
  if(req.method==='POST' && pathname==='/api/account/revoke'){
    db.prepare('DELETE FROM sessions WHERE user_id=?').run(current.id);
    clearCookie(res);audit('auth.revoke','All sessions ended',current.id);
    return send(res,200,{ok:true});
  }
  throw fail(404,'API endpoint not found.');
}

// Dummy scrypt hash for nonexistent email, so login errors remain generic.
const DUMMY_HASH = 'scrypt$16384$0123456789abcdef0123456789abcdef$0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef';

function handler(req,res){
  res.setHeader('X-Content-Type-Options','nosniff');
  res.setHeader('X-Frame-Options','DENY');
  res.setHeader('Referrer-Policy','no-referrer');
  res.setHeader('Content-Security-Policy',"default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self' data:; connect-src 'self'; font-src 'self'; object-src 'none'; base-uri 'none'; frame-ancestors 'none'; form-action 'self'");
  res.setHeader('Cross-Origin-Resource-Policy','same-origin');
  const activePort = Number(server.address()?.port || port);
  const host=req.headers.host||'';
  if(![`localhost:${activePort}`,`127.0.0.1:${activePort}`].includes(host))return send(res,403,{error:'Use http://localhost:'+activePort});
  let pathname;
  try {pathname=new URL(req.url,'http://localhost').pathname;} catch {return send(res,400,{error:'Invalid URL'});}
  if(pathname.startsWith('/api/')){
    if(!['GET','POST'].includes(req.method))return send(res,405,{error:'Method not allowed'});
    if(req.method==='POST'){
      const origin=req.headers.origin;
      if(origin && ![`http://localhost:${activePort}`,`http://127.0.0.1:${activePort}`].includes(origin))return send(res,403,{error:'Cross-origin request rejected'});
      if(['cross-site','same-site'].includes(req.headers['sec-fetch-site']))return send(res,403,{error:'Cross-site request rejected'});
    }
    api(req,res,pathname).catch(e=>{
      const code=Number(e.status)||500;
      if(code>=500)console.error('[CSCC]',e);
      if(!res.headersSent)send(res,code,{error:code===500?'Internal server error. Check the terminal.':e.message});
    });
    return;
  }
  const item=files.get(pathname);
  if(req.method!=='GET'||!item)return send(res,404,{error:'Not found'});
  try{
    const file=readFileSync(resolve(ROOT,'public',item.file));
    res.writeHead(200,{'Content-Type':item.mime,'Cache-Control':item.file==='index.html'?'no-store':'public, max-age=3600'});
    res.end(file);
  }catch(e){console.error('[CSCC] static',e);send(res,500,{error:'Unable to load application file.'});}
}

let port = Number(process.env.PORT||3000);
if(!Number.isInteger(port)||port<1024||port>65515)throw new Error('PORT must be between 1024 and 65515');
const firstPort = port;
const server = http.createServer(handler);
server.on('error', e => {
  if(e.code==='EADDRINUSE' && port < firstPort + 15) { port++; server.listen(port,'127.0.0.1'); }
  else { console.error('Unable to start local server:',e.message); process.exitCode=1; }
});
server.on('listening',()=>console.log(`\nCSCC v6.1 Prototype is running at http://localhost:${port}\nLocal SQLite database: ${FILE}\nLogin: ${LOGIN_OTP_REQUIRED?'PASSWORD + CODE':'PASSWORD ONLY (email verification stays on registration)'}\nSMTP email: ${mailEnabled?'CONFIGURED (delivery not yet tested)':'DISABLED — add .env and restart'}\nAdministrator notifications: ${mailEnabled&&ownerEmail&&process.env.CSCC_NOTIFY_OWNER!=='0'?'CONFIGURED (delivery not yet tested)':'DISABLED'}\n`));
server.listen(port,'127.0.0.1');
