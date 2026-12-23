'use strict';
const $ = (id) => document.getElementById(id);
let stage = '', challenge = '', signupToken = '', recoveryEmail = '', setupToken = '', setupSecret = '', backupCodes = [], me = null, findings = [], view = 'overview', toastTimeout;
const demoText = `# TRAINING EXAMPLE — not real cloud telemetry\nresource "aws_security_group_rule" "public_ssh" {\n  from_port = 22\n  to_port = 22\n  cidr_blocks = ["0.0.0.0/0"]\n}\n{ "Effect": "Allow", "Action": "*", "Resource": "*" }\nsecurityContext:\n  privileged: true`;
const escapeHtml=(v)=>String(v??'').replace(/[&<>"']/g,c=>({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[c]));
const formatTime=(ms)=>new Date(Number(ms)).toLocaleString(undefined,{dateStyle:'medium',timeStyle:'short'});
function toast(message, isError=false) { const el=$('toast'); el.textContent=message;el.style.borderColor=isError?'#ff9ca5':'#65dab8';el.hidden=false;clearTimeout(toastTimeout);toastTimeout=setTimeout(()=>el.hidden=true,4800); }
function authError(msg=''){ $('auth-error').textContent=msg; $('auth-error').hidden=!msg; }
async function request(path,options={}){
  let response;
  try{ response=await fetch(path,{credentials:'same-origin',headers:{'Content-Type':'application/json',...(options.headers||{})},...options}); }
  catch{throw new Error('Cannot reach the local server. Start it with node server.mjs.');}
  const type=response.headers.get('content-type')||'';
  const data=type.includes('application/json')?await response.json():{};
  if(!response.ok){if(response.status===401&&me&&path!=='/api/account/password'){me=null;showAuth('login');}throw new Error(data.error||`Request failed (${response.status})`);}
  return data;
}
function post(path,data={}){return request(path,{method:'POST',body:JSON.stringify(data)});}
function showAuth(which){stage=which; $('workspace').hidden=true;$('auth').hidden=false;for(const s of document.querySelectorAll('.auth-stage'))s.hidden=s.id!==`auth-${which}`;authError();window.scrollTo(0,0);}
function showWorkspace(){ $('auth').hidden=true;$('workspace').hidden=false;globalThis.CSCCFull?.init();$('user-avatar').textContent=(me?.name||'S').slice(0,1).toUpperCase();$('settings-email').textContent=me?.email||'—';$('account-role').textContent=me?.role==='admin'?'Workspace administrator':'Member';$('admin-users-panel').hidden=me?.role!=='admin';$('send-change-code').hidden=!me?.emailEnabled;openView('overview');refreshAll(); }
async function refreshAll(){try{const [overview,items]=await Promise.all([request('/api/overview'+(document.getElementById('full-project-switch')?.value?'?projectId='+encodeURIComponent(document.getElementById('full-project-switch').value):'')),request('/api/findings'+(document.getElementById('full-project-switch')?.value?'?projectId='+encodeURIComponent(document.getElementById('full-project-switch').value):''))]);findings=items.findings; $('metric-total').textContent=overview.all;$('metric-open').textContent=overview.open;$('metric-critical').textContent=overview.critical;$('metric-resolved').textContent=overview.resolved;$('nav-count').textContent=overview.open;const activity=overview.recent||[];$('overview-activity').innerHTML=activity.length?activity.map(a=>`<div class="activity-row"><span class="event-icon">✓</span><div><strong>${escapeHtml(a.action)}</strong><small>${escapeHtml(a.detail)}</small></div><time>${formatTime(a.created_at)}</time></div>`).join(''):'<p class="empty">No activity yet. Try loading the training example to begin.</p>';renderFindings();globalThis.CSCCFull?.refresh();}catch(e){toast(e.message,true);}}
function openView(name){view=name;for(const el of document.querySelectorAll('.view'))el.hidden=el.id!==`view-${name}`;document.querySelectorAll('.nav-item').forEach(b=>b.classList.toggle('active',b.dataset.view===name));$('sidebar').classList.remove('open');const t={overview:['Overview','Your security workspace at a glance'],scan:['Scan Lab','Analyze local configuration text'],findings:['Findings','Review risks and suggested fixes'],activity:['Activity','Local audit history'],settings:['Settings & Security','Your account protection'],help:['Getting Started','Simple project walkthrough']}[name]||globalThis.CSCCFull?.names?.[name]||[name,'Local security workspace'];globalThis.CSCCFull?.renderView(name);$('page-title').textContent=t[0];$('page-subtitle').textContent=t[1];if(name==='activity')void loadActivity();if(name==='settings'&&me?.role==='admin')void loadAdminUsers();if(name==='findings')void refreshAll();window.scrollTo(0,0);}
function scorePassword(value,email=''){if(!value)return 0;let score=0;const variety=[/[a-z]/,/[A-Z]/,/[0-9]/,/[^a-z0-9]/i].filter(r=>r.test(value)).length;if(value.length>=12)score++;if(value.length>=16)score++;if(variety>=3)score++;if(value.length>=20&&variety>=3)score++;if(/password|qwerty|admin123|123456|welcome|cloudsecurity/i.test(value)||value.length>=12&&/^(.)\1+$/.test(value))score=Math.min(score,1);if(email&&value.toLowerCase().includes(email.split('@')[0].toLowerCase())&&email.split('@')[0].length>3)score=Math.min(score,1);return score;}
function updateStrength(){const v=$('setup-password').value,score=scorePassword(v,$('setup-email').value),labels=['Very weak','Weak','Fair','Good','Strong'];$('password-strength').textContent=`Password strength: ${v?labels[score]:'Enter a password'} · 12+ characters and a unique passphrase recommended`;$('password-strength').style.color=score>=3?'#8ae6c1':score>=2?'#ffcd92':'#e7a0a2';document.querySelectorAll('.strength-bars i').forEach((el,i)=>el.classList.toggle('on',i<score));}
function createPassword(){const a='ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz23456789!@#%+-_',bytes=new Uint32Array(24);crypto.getRandomValues(bytes);const password=[...bytes].map(x=>a[x%a.length]).join('');$('setup-password').value=password;$('setup-confirm').value=password;$('setup-password').type='text';updateStrength();toast('Generated a 24-character password. Save it in your password manager.');}
async function runForm(form,event,action){event.preventDefault();const button=form.querySelector('button[type=submit]');if(button)button.disabled=true;try{await action();}catch(e){if($('auth').hidden)toast(e.message,true);else authError(e.message);}finally{if(button)button.disabled=false;}}
function downloadText(filename,text){const blob=new Blob([text],{type:'text/plain;charset=utf-8'}),url=URL.createObjectURL(blob),link=document.createElement('a');link.href=url;link.download=filename;document.body.appendChild(link);link.click();link.remove();setTimeout(()=>URL.revokeObjectURL(url),1000);}
function renderFindings(){let term=$('findings-search').value.toLowerCase(),status=$('findings-filter').value;const filtered=findings.filter(f=>(status==='all'||f.status===status)&&[f.title,f.category,f.label,f.source,f.severity].join(' ').toLowerCase().includes(term));$('findings-count').textContent=`${filtered.length} shown`;$('findings-list').innerHTML=filtered.length?filtered.map(f=>`<article class="finding"><div class="finding-top"><div><div class="finding-title"><span class="severity ${escapeHtml(f.severity)}">${escapeHtml(f.severity)}</span><h3>${escapeHtml(f.title)}</h3></div><div class="finding-meta">${escapeHtml(f.category)} · ${escapeHtml(f.label)} · ${formatTime(f.created_at)}</div></div><span class="source-pill ${f.source==='demo'?'demo':''}">${f.source==='demo'?'TRAINING EXAMPLE':'LOCAL TEXT SCAN'}</span></div><p>${escapeHtml(f.description)}</p><div class="finding-recommendation"><strong>Suggested next step</strong>${escapeHtml(f.recommendation)}</div><div class="finding-bottom"><small class="muted">Status changes record manual review only; they do not modify infrastructure.</small><select data-finding="${f.id}" aria-label="Status for ${escapeHtml(f.title)}"><option value="open" ${f.status==='open'?'selected':''}>Open</option><option value="investigating" ${f.status==='investigating'?'selected':''}>Investigating</option><option value="resolved" ${f.status==='resolved'?'selected':''}>Resolved</option></select></div></article>`).join(''):'<div class="empty">No findings match this filter. Run a scan or load a training example.</div>';}
async function loadActivity(){try{const data=await request('/api/activity');$('audit-list').innerHTML=data.audit.length?data.audit.map(a=>`<div class="activity-row"><span class="event-icon">◷</span><div><strong>${escapeHtml(a.action)}</strong><small>${escapeHtml(a.detail)}</small></div><time>${formatTime(a.created_at)}</time></div>`).join(''):'<p class="empty">No recorded activity yet.</p>';$('scans-list').innerHTML=data.scans.length?data.scans.map(s=>`<div class="activity-row"><span class="event-icon">⌕</span><div><strong>${escapeHtml(s.label)}</strong><small>${s.detected} matched pattern(s) · ${s.source==='demo'?'Training demo':'Local text scan'}</small></div><time>${formatTime(s.created_at)}</time></div>`).join(''):'<p class="empty">No scans yet.</p>';}catch(e){toast(e.message,true);}}
async function loadAdminUsers(){
  try{
    const data=await request('/api/admin/users');
    $('admin-users-list').innerHTML=data.users.map(u=>`<div class="activity-row"><div><strong>${escapeHtml(u.name)} · ${escapeHtml(u.role)}</strong><small>${escapeHtml(u.email)} · Created ${formatTime(u.created_at)} · Last login ${u.last_login_at?formatTime(u.last_login_at):'Never'}</small></div></div>`).join('')||'<p class="muted">No accounts yet.</p>';
    $('admin-notice-list').innerHTML=data.notices.map(n=>`<div class="activity-row"><div><strong>${escapeHtml(n.action)}</strong><small>${escapeHtml(n.email)} · ${formatTime(n.created_at)} · ${escapeHtml(n.status)}</small></div></div>`).join('')||'<p class="muted">No email notices yet.</p>';
  }catch(e){toast(e.message,true);}
}
function wire(){
  $('setup-password').addEventListener('input',updateStrength);$('setup-email').addEventListener('input',updateStrength);$('generate-password').addEventListener('click',createPassword);
  document.querySelectorAll('[data-show]').forEach(b=>b.addEventListener('click',()=>{const i=$(b.dataset.show);i.type=i.type==='password'?'text':'password';b.textContent=i.type==='password'?'Show':'Hide';}));
  $('setup-form').addEventListener('submit',e=>runForm(e.currentTarget,e,async()=>{const password=$('setup-password').value;if(password!==$('setup-confirm').value)throw new Error('Passwords do not match.');if(scorePassword(password,$('setup-email').value)<2)throw new Error('Please choose a stronger, less predictable password.');const data=await post('/api/setup/start',{name:$('setup-name').value,email:$('setup-email').value,password});setupToken=data.setupToken;setupSecret=data.secret||'';
    const byEmail=data.delivery==='email';
    $('enroll-title').textContent=byEmail?'Verify your email':'Connect your authenticator';
    $('enroll-help').textContent=byEmail?'We sent a six-digit code to your email. Enter it below; the code expires after 10 minutes.':'On your phone, open an authenticator app and choose Add account → Enter a setup key.';
    $('totp-panel').hidden=byEmail;
    $('totp-secret').textContent=byEmail?'':setupSecret.replace(/(.{4})/g,'$1 ');
    $('enroll-footnote').textContent=byEmail?'Check your inbox and spam folder. Email requires internet.':'The code rotates every 30 seconds. Do not share the setup key.';
    showAuth('enroll');}));
  $('copy-secret').addEventListener('click',async()=>{try{await navigator.clipboard.writeText(setupSecret);toast('Authenticator setup key copied.');}catch{toast('Select and copy the displayed setup key.');}});
  $('enroll-form').addEventListener('submit',e=>runForm(e.currentTarget,e,async()=>{const data=await post('/api/setup/verify',{setupToken,code:$('enroll-code').value.trim()});backupCodes=data.recoveryCodes;setupToken='';setupSecret='';$('backup-codes').innerHTML=backupCodes.map(x=>`<code>${escapeHtml(x)}</code>`).join('');showAuth('backup');}));
  $('download-backup').addEventListener('click',()=>downloadText('CSCC-RECOVERY-CODES.txt',`CSCC LOCAL - PRIVATE RECOVERY CODES\nStore these securely outside this computer. Each code can be used only once.\n\n${backupCodes.join('\n')}\n`));
  $('backup-confirm').addEventListener('change',()=>{$('finish-setup').disabled=!$('backup-confirm').checked;});
  $('finish-setup').addEventListener('click',async()=>{if(!$('backup-confirm').checked)return;backupCodes=[];await init();});
  $('login-form').addEventListener('submit',e=>runForm(e.currentTarget,e,async()=>{const data=await post('/api/login/start',{email:$('login-email').value,password:$('login-password').value});if(data.authenticated){$('login-password').value='';await init();return;}challenge=data.challenge;$('login-password').value='';$('login-otp-help').textContent=data.delivery==='email'?'Enter the six-digit code emailed to you. It expires after 5 minutes. Do not share it.':'Use the current six-digit authenticator code or an unused recovery code.';showAuth('otp');$('login-code').focus();}));
  $('login-offline').addEventListener('click',async()=>{try{
    const data=await post('/api/login/start',{email:$('login-email').value,password:$('login-password').value,preferOffline:true});
    challenge=data.challenge;$('login-password').value='';$('login-otp-help').textContent='Use your authenticator app or an unused one-time backup code. This option is only available to the administrator.';showAuth('otp');
  }catch(e){authError(e.message);}});
  $('login-otp-form').addEventListener('submit',e=>runForm(e.currentTarget,e,async()=>{await post('/api/login/verify',{challenge,code:$('login-code').value.trim()});challenge='';$('login-code').value='';await init();}));
  $('go-signup').addEventListener('click',()=>showAuth('signup'));
  $('back-signup').addEventListener('click',()=>showAuth('login'));
  $('signup-password').addEventListener('input',()=>{const pw=$('signup-password').value,score=scorePassword(pw,$('signup-email').value);$('signup-strength').textContent=`Password strength: ${['Very weak','Weak','Fair','Good','Strong'][score]}`;});
  $('signup-form').addEventListener('submit',e=>runForm(e.currentTarget,e,async()=>{
    const password=$('signup-password').value;
    if(password!==$('signup-confirm').value)throw new Error('Passwords do not match.');
    if(scorePassword(password,$('signup-email').value)<2)throw new Error('Choose a stronger password.');
    const d=await post('/api/signup/start',{name:$('signup-name').value,email:$('signup-email').value,password});
    signupToken=d.signupToken;showAuth('signup-verify');
  }));
  $('signup-verify-form').addEventListener('submit',e=>runForm(e.currentTarget,e,async()=>{
    await post('/api/signup/verify',{signupToken,code:$('signup-code').value.trim()});signupToken='';$('signup-code').value='';await init();
  }));
  $('back-signup-verify').addEventListener('click',()=>showAuth('signup'));
  $('go-email-recovery').addEventListener('click',()=>showAuth('email-recovery'));
  $('back-email-recovery').addEventListener('click',()=>showAuth('login'));
  $('back-email-recovery-verify').addEventListener('click',()=>showAuth('email-recovery'));
  $('email-recovery-start-form').addEventListener('submit',e=>runForm(e.currentTarget,e,async()=>{recoveryEmail=$('email-recovery-address').value;await post('/api/recovery/email/start',{email:recoveryEmail});showAuth('email-recovery-verify');}));
  $('email-recovery-verify-form').addEventListener('submit',e=>runForm(e.currentTarget,e,async()=>{await post('/api/recovery/email/verify',{email:recoveryEmail,code:$('email-recovery-code').value.trim(),newPassword:$('email-recovery-password').value});showAuth('login');toast('Password changed. Sign in with your new password.');}));
  $('go-recovery').addEventListener('click',()=>showAuth('recovery'));$('back-recovery').addEventListener('click',()=>showAuth('login'));$('back-login').addEventListener('click',()=>showAuth('login'));
  $('recovery-form').addEventListener('submit',e=>runForm(e.currentTarget,e,async()=>{await post('/api/recovery/reset',{email:$('recover-email').value,code1:$('recover-code1').value,code2:$('recover-code2').value,newPassword:$('recover-password').value});$('recover-code1').value='';$('recover-code2').value='';$('recover-password').value='';showAuth('login');toast('Password updated. Sign in with the new password and a new authenticator code.');}));
  document.querySelectorAll('[data-view],[data-open]').forEach(el=>el.addEventListener('click',()=>openView(el.dataset.view||el.dataset.open)));
  $('menu-toggle').addEventListener('click',()=>$('sidebar').classList.toggle('open'));
  $('theme-toggle').addEventListener('click',()=>{document.body.classList.toggle('light');localStorage.setItem('cscc-theme',document.body.classList.contains('light')?'light':'dark');});
  $('load-demo').addEventListener('click',async()=>{try{const d=await post('/api/demo/workspace',{});await globalThis.CSCCFull?.chooseProject(d.projectId);toast('Example Company loaded. All data is fictional and saved locally.');}catch(e){toast(e.message,true);}});
  $('insert-sample').addEventListener('click',()=>{$('scan-text').value=demoText;$('scan-name').value='My practice scan';toast('Example text inserted. Click Analyze locally.');});
  $('scan-form').addEventListener('submit',e=>runForm(e.currentTarget,e,async()=>{const data=await post('/api/scan',{label:$('scan-name').value,text:$('scan-text').value,projectId:document.getElementById('full-project-switch')?.value});$('scan-results').hidden=false;$('scan-results').textContent=data.message;$('scan-text').value='';toast(data.message);await refreshAll();}));
  $('findings-filter').addEventListener('change',renderFindings);$('findings-search').addEventListener('input',renderFindings);
  $('findings-list').addEventListener('change',async e=>{const el=e.target;if(!el.matches('[data-finding]'))return;try{await post(`/api/findings/${el.dataset.finding}/status`,{status:el.value});toast('Finding status saved locally.');await refreshAll();}catch(err){toast(err.message,true);await refreshAll();}});
  $('logout').addEventListener('click',async()=>{try{await post('/api/logout');}catch{}me=null;showAuth('login');});
  $('clear-demo').addEventListener('click',async()=>{if(!confirm('Remove fictional training data from this demo project? Your real projects will not be affected.'))return;try{await post('/api/demo/reset',{projectId:document.getElementById('full-project-switch')?.value});toast('Sample records cleared from this demo workspace.');await refreshAll();}catch(e){toast(e.message,true);}});
  $('revoke-sessions').addEventListener('click',async()=>{if(!confirm('End every session, including this one?'))return;try{await post('/api/account/revoke');me=null;showAuth('login');toast('All sessions ended.');}catch(e){toast(e.message,true);}});
  $('send-change-code').addEventListener('click',async()=>{try{await post('/api/account/password/code');toast('Password-change code sent to your email.');}catch(e){toast(e.message,true);}});
  $('refresh-admin-users').addEventListener('click',()=>void loadAdminUsers());
  $('test-admin-email').addEventListener('click',async()=>{
    const button=$('test-admin-email');button.disabled=true;
    try{const result=await post('/api/admin/mail/test');toast(result.message);await loadAdminUsers();}
    catch(e){toast(e.message,true);}finally{button.disabled=false;}
  });
  $('change-password-form').addEventListener('submit',e=>runForm(e.currentTarget,e,async()=>{await post('/api/account/password',{currentPassword:$('current-password').value,newPassword:$('new-password').value,code:$('change-code').value});$('current-password').value='';$('new-password').value='';$('change-code').value='';me=null;showAuth('login');toast('Password updated. Sign in again.');}));
}
function syncLoginMode(status){
  const requiresCode=Boolean(status.otpRequired);
  $('login-description').textContent=requiresCode?'Enter your email and password, then confirm a sign-in code.':'Enter your email and password. One-time email verification is required at registration, not at every login.';
  $('login-submit').textContent=requiresCode?'Continue to verification →':'Sign in securely →';
  $('login-offline').hidden=!requiresCode;
  $('smtp-status').hidden=status.emailEnabled;
  $('smtp-status').textContent=status.emailEnabled?'':'Email sending is not configured. Existing accounts can still sign in; new email-verified registrations and administrator alerts require SMTP setup.';
  $('setup-smtp-status').hidden=status.emailEnabled;
}
async function init(){
  try{me=await request('/api/me');showWorkspace();}
  catch{me=null;try{const status=await request('/api/status');syncLoginMode(status);showAuth(status.needsSetup?'setup':'login');}catch(e){showAuth('login');authError(e.message);}}
}
if(localStorage.getItem('cscc-theme')==='light')document.body.classList.add('light');
wire();void init();
