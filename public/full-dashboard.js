/* CSCC v4 — full local command center. All data in these views are scoped to
 * the logged-in user and selected project; no live cloud integrations are implied.
 */
(() => {
  'use strict';
  const byId = id => document.getElementById(id);
  const h = value => String(value??'').replace(/[&<>"']/g,c=>({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[c]));
  const when = ms => ms?new Date(Number(ms)).toLocaleString():'—';
  const names = {
    projects:['Projects','Create and organize isolated security workspaces'],
    assets:['Assets','Inventory and manage ownership of inspected resources'],
    vulnerabilities:['Vulnerabilities','Prioritize scanner-reported software weaknesses'],
    network:['Network','Review network exposure observations'],
    containers:['Containers','Review container-image findings and vulnerabilities'],
    infrastructure:['Infrastructure','Inspect infrastructure-as-code configuration results'],
    kubernetes:['Kubernetes','Review Kubernetes configuration risks'],
    events:['Events','Audit user and security activity'],
    monitoring:['Monitoring','Explore local scan and report trends'],
    compliance:['Compliance','Check inventory-tag policy coverage'],
    sources:['Data Sources','Import AWS inventory, Trivy and Checkov reports']
  };
  const navItems=[
    ['projects','▤','Projects'],['assets','▣','Assets'],['sources','⇪','Import Reports'],
    ['vulnerabilities','♢','Vulnerabilities'],['network','⌁','Network'],
    ['containers','▧','Containers'],['infrastructure','▥','Infrastructure'],
    ['kubernetes','⬡','Kubernetes'],['events','◷','Events'],
    ['monitoring','▤','Monitoring'],['compliance','✓','Compliance']
  ];
  let state=null, selected=null, active='overview', search='', authStatus=null;
  const metrics = (items)=>items.map(([label,value,note])=>`<article class="metric compact"><div class="metric-label">${h(label)}</div><strong>${h(value)}</strong><small>${h(note)}</small></article>`).join('');
  const note=(title,description)=>`<div class="context-note"><strong>${h(title)}</strong><p>${h(description)}</p></div>`;
  const empty=(message,action='')=>`<div class="empty-state"><div class="empty-symbol">◇</div><strong>No records yet</strong><p>${h(message)}</p>${action?`<button class="button secondary small" type="button" data-full-open="${h(action)}">${action==='sources'?'Import a report':action==='scan'?'Open Scan Lab':'Open '+action} →</button>`:''}</div>`;
  const heading=(eyebrow,title,description,right='')=>`<div class="page-head"><div><span class="eyebrow accent">${h(eyebrow)}</span><h1>${h(title)}</h1><p>${h(description)}</p></div>${right}</div>`;
  const sev=s=>`<span class="severity ${h(String(s).toUpperCase())}">${h(s)}</span>`;
  const strip=(raw,max=100)=>h(String(raw||'').slice(0,max));
  const options=(values,current)=>values.map(x=>`<option value="${h(x)}" ${x===current?'selected':''}>${h(x)}</option>`).join('');
  const findList=(entries,subtitle='Findings')=>entries.length?`<div class="full-finding-list">${entries.map(f=>`<article class="full-item"><div class="full-item-title">${sev(f.severity)} <strong>${h(f.title)}</strong><span class="muted tiny">${h(f.status)}</span></div><p>${h(f.description)}</p><div class="two-mini"><small>${h(f.category)} · ${f.source==='demo'?'TRAINING DATA':h(f.source)}</small><small>${when(f.created_at)}</small></div><details><summary>Why it matters and what to do</summary><p>${h(f.recommendation)}</p></details></article>`).join('')}</div>`:empty(`No ${subtitle.toLowerCase()} in this project. Run a local configuration scan or import a supported report.`, 'scan');
  const assetCount=()=>state?.assets?.length||0;
  async function get(path){const r=await fetch(path,{credentials:'same-origin'});const d=await r.json();if(!r.ok)throw Error(d.error||`Request failed (${r.status})`);return d;}
  async function post(path,b){const r=await fetch(path,{method:'POST',credentials:'same-origin',headers:{'Content-Type':'application/json'},body:JSON.stringify(b)});const d=await r.json();if(!r.ok)throw Error(d.error||`Request failed (${r.status})`);return d;}
  const notify=(message,bad=false)=>typeof window.toast==='function'?window.toast(message,bad):alert(message);
  function build(){
    const nav=document.querySelector('#sidebar nav.side-nav');
    const scan=nav?.querySelector('[data-view="scan"]');
    if(!nav||!scan||byId('view-projects'))return;
    const advanced=document.createElement('details');advanced.className='advanced-nav';
    advanced.innerHTML='<summary>Advanced security modules <span aria-hidden="true">⌄</span></summary>';
    for(const [key,symbol,label] of navItems){
      const b=document.createElement('button');b.type='button';b.className='nav-item full-nav';b.dataset.view=key;
      b.innerHTML=`<span class="nav-symbol">${symbol}</span> ${label}`;
      advanced.appendChild(b);
      b.addEventListener('click',()=>window.openView(key));
    }
    // Keep the five essential destinations visible. Advanced tools remain available
    // but don't overwhelm a new user on first launch.
    const sideSecondary=document.querySelector('#sidebar .side-nav-secondary');
    if(sideSecondary)sideSecondary.parentNode.insertBefore(advanced,sideSecondary);
    else nav.parentNode.insertBefore(advanced,nav.nextSibling);
    const content=document.querySelector('#workspace .content');
    const scanView=byId('view-scan');
    for(const key of Object.keys(names)){const node=document.createElement('section');node.className='view full-view';node.id='view-'+key;node.hidden=true;content.insertBefore(node,scanView);}
    const control=document.createElement('label');control.className='project-picker';control.innerHTML='<span>PROJECT</span><select id="full-project-switch" aria-label="Choose project"><option value="">Loading...</option></select>';
    const toolbar=document.querySelector('.topbar-actions');toolbar?.insertBefore(control,toolbar.firstChild);
    // The v6 overview placeholder is provided in the HTML. Reuse it so there
    // are no duplicate dashboards or colliding IDs. 
    const bar=document.querySelector('#workspace .data-banner');if(bar)bar.innerHTML='<strong>DATA SAVED ON THIS LAPTOP</strong><span>Projects, scans and review decisions are saved to SQLite. The Guided Demo is fictional. <b>No live cloud account is connected.</b></span>';
    const bottom=document.querySelector('.side-bottom-card span:last-child');if(bottom)bottom.textContent='CSCC v6 · Offline-first';
    document.body.classList.add('cscc-v4');
    byId('full-project-switch').addEventListener('change',async e=>{selected=e.target.value;await load();renderAll();window.refreshAll?.();});
    document.addEventListener('click',async e=>{
      const example=e.target.closest('[data-seed-workspace]');if(example){
        example.disabled=true;
        try{const result=await post('/api/demo/workspace',{});selected=String(result.projectId);await load();renderAll();window.refreshAll?.();window.openView('overview');notify('Example Company loaded. All records are fictional training data.');}
        catch(err){notify(err.message,true);}finally{example.disabled=false;}return;
      }
      const open=e.target.closest('[data-full-open]');if(open){window.openView(open.dataset.fullOpen);return;}
      const edit=e.target.closest('[data-full-edit]');if(edit){renderAssetEditor(Number(edit.dataset.fullEdit));return;}
      const toggle=e.target.closest('[data-policy]');if(toggle){try{await post('/api/policies',{projectId:selected,code:toggle.dataset.policy,enabled:toggle.checked});await load();renderAll();notify('Policy saved for this project.');}catch(err){notify(err.message,true);}return;}
    });
    document.addEventListener('submit',async e=>{
      const form=e.target;if(!form?.id?.startsWith('full-'))return;
      e.preventDefault();const button=form.querySelector('[type=submit]');if(button)button.disabled=true;
      try{
        const values=Object.fromEntries(new FormData(form));
        if(form.id==='full-create-project'){
          const result=await post('/api/projects',values);selected=String(result.id);notify('New project created.');
        }else if(form.id==='full-add-asset'){
          await post('/api/assets/manual',{...values,projectId:selected,tags:{'cost-center':values.costCenter||''}});notify('Manual asset recorded.');
        }else if(form.id==='full-edit-asset'){
          await post(`/api/assets/${form.dataset.id}/metadata`,{owner:values.owner,tags:{'cost-center':values.costCenter||'','team':values.team||''}});notify('Asset metadata saved to SQLite.');
        }else if(form.id==='full-import-report'){
          const file=form.querySelector('input[type=file]')?.files?.[0];if(!file)throw Error('Choose a JSON report file.');
          if(file.size>2_000_000)throw Error('Choose a JSON report under 2 MB.');
          let report;try{report=JSON.parse(await file.text());}catch{throw Error('This file is not valid JSON.');}
          const result=await post('/api/reports/import',{source:values.source,label:file.name,report,projectId:selected});
          notify(`Imported ${result.assets} assets, ${result.findings} findings, ${result.vulnerabilities} vulnerabilities.`);
        }else{return;}
        await load();renderAll();
      }catch(err){notify(err.message,true);}finally{if(button)button.disabled=false;}
    });
    document.addEventListener('change',async e=>{
      const el=e.target;
      if(!el.matches('[data-vulnerability]'))return;
      try{await post(`/api/vulnerabilities/${el.dataset.vulnerability}/status`,{status:el.value});await load();renderAll();notify('Vulnerability status saved.');}catch(err){notify(err.message,true);}
    });
  }
  function projectBar(){
    const picker=byId('full-project-switch');if(!picker||!state)return;
    picker.innerHTML=state.projects.map(p=>`<option value="${p.id}" ${String(p.id)===String(state.project.id)?'selected':''}>${h(p.name)}${p.is_demo?' · Guided Demo':''}</option>`).join('');
    const current=byId('v6-project-name');if(current)current.textContent=state.project.name;
    const demo=byId('v6-demo-flag');if(demo)demo.textContent=state.project.is_demo?'Guided demo':state.project.environment;
    const report=byId('v6-report-download');if(report)report.href='/api/report.csv?projectId='+encodeURIComponent(state.project.id);
  }
  async function load(){
    const query=selected?`?projectId=${encodeURIComponent(selected)}`:'';
    state=await get('/api/workspace/full'+query);
    selected=String(state.project.id);try{sessionStorage.setItem('cscc-project-selection',selected);}catch{}projectBar();
    const overview=byId('full-overview');if(overview)overview.innerHTML=overviewMarkup();const reportLink=document.querySelector('#view-findings a[href^="/api/report.csv"]');if(reportLink)reportLink.href='/api/report.csv?projectId='+encodeURIComponent(selected);
  }
  function overviewMarkup(){
    if(!state)return '';
    const demo=Boolean(state.project.is_demo);
    const counts={assets:state.assets.length,findings:state.findings.length,vulnerabilities:state.vulnerabilities.length,scans:state.scans.length};
    const severityNames=['CRITICAL','HIGH','MEDIUM','LOW'];
    const severities=severityNames.map(name=>({name,n:state.findings.filter(f=>f.severity===name).length}));
    const max=Math.max(1,...severities.map(x=>x.n));
    const open=state.findings.filter(f=>f.status!=='resolved').sort((a,b)=>{
      const rank=v=>['CRITICAL','HIGH','MEDIUM','LOW','INFO'].indexOf(v);
      return rank(a.severity)-rank(b.severity);
    });
    const priority=open[0];
    const events=(state.events||[]).slice(0,3);
    const emailConfigured=authStatus?.emailEnabled===true;
    const selectedName=h(state.project.name);
    return `
      <div class="v6-hero">
        <div><span class="v6-kicker">LOCAL-FIRST SECURITY · VERSION 6</span>
          <h1>Cloud Security Command Center <span class="v6-version">v6</span></h1>
          <p>See what's at risk, understand what to do, and track your progress.</p></div>
        <div class="v6-hero-actions"><button class="button primary" type="button" data-full-open="scan">▶ Run Security Scan</button>
          <button class="button secondary" type="button" data-full-open="projects">Projects</button></div>
      </div>
      <div class="v6-project-line"><div class="v6-project-identity"><span class="v6-project-symbol">▣</span><div><small>CURRENT PROJECT</small><strong id="v6-project-name">${selectedName}</strong></div><span class="v6-project-pill" id="v6-demo-flag">${demo?'Guided demo':h(state.project.environment)}</span></div><button type="button" class="v6-link" data-full-open="projects">Switch / create project →</button></div>
      <div class="v6-disclaimer" role="note"><span class="v6-info">ⓘ</span>
        <span>${demo?'You are viewing the Example Company guided demo. All counts and observations in this project are fictional training data.':'These counts are for your selected local project. They represent saved scans and imported records, not live cloud telemetry.'}</span></div>
      ${!demo?`<div class="v6-start-demo"><div><strong>Need a populated example?</strong><span>Open a fictional company with sample assets, risks, vulnerabilities and scan history. Your existing projects won't change.</span></div><button type="button" class="button secondary small" data-seed-workspace>Load guided demo →</button></div>`:''}
      <div class="v6-kpis" aria-label="Saved security counts">
        ${[['▤',counts.assets,'Assets','Tracked resources'],['⌕',counts.findings,'Findings','Security observations'],['⚠',counts.vulnerabilities,'Vulnerabilities','Recorded software issues'],['◷',counts.scans,'Scans','Saved scan records']].map(([symbol,num,title,note],i)=>`<article class="v6-kpi"><span class="v6-kpi-icon v6-kpi-${i}">${symbol}</span><div><strong>${num}</strong><span>${title}</span><small>${demo?'DEMO DATA':note}</small></div></article>`).join('')}
      </div>
      <div class="v6-overview-grid">
        <section class="panel v6-severity-card"><div class="v6-card-heading"><div><h2>Risk Distribution by Severity</h2><p>${counts.findings} total findings ${demo?'(demo data)':'in this project'}</p></div><span class="v6-icon-quiet">▥</span></div>
          <div class="v6-chart" role="img" aria-label="Findings by severity: ${severities.map(x=>`${x.name.toLowerCase()} ${x.n}`).join(', ')}">
          ${severities.map(x=>`<div class="v6-bar-col"><strong>${x.n}</strong><div class="v6-bar-track"><div class="v6-bar ${x.name.toLowerCase()}" data-bar-height="${x.n?Math.max(6,Math.round(x.n/max*100)):0}"></div></div><span>${x.name==='CRITICAL'?'Critical':x.name==='HIGH'?'High':x.name==='MEDIUM'?'Medium':'Low'}</span></div>`).join('')}</div>
          <p class="v6-card-footer">Severity reflects imported or locally matched findings, not a measured live-cloud threat level.</p></section>
        <section class="panel v6-priority-card"><div class="v6-card-heading"><h2>◇ Top Priority Risk</h2>${priority?sev(priority.severity):'<span class="v6-safe">No open findings</span>'}</div>
          ${priority?`<div class="v6-risk-content"><h3>${h(priority.title)}</h3><p>${h(priority.description)}</p><div class="v6-fix-title">Suggested remediation</div><p class="v6-fix-body">${h(priority.recommendation)}</p><div class="v6-risk-note">Review guidance only · No automatic changes to infrastructure</div></div><button class="button secondary small" type="button" data-full-open="findings">Review and track this finding →</button>`:`<div class="v6-risk-content"><h3>No outstanding findings</h3><p>Run the local configuration checker, import a report, or load the guided demo to see reviewable risks.</p></div><button class="button secondary small" type="button" data-full-open="scan">Open Scan Center →</button>`}</section>
      </div>
      <div class="v6-bottom-grid">
        <section class="panel v6-activity-card"><div class="v6-card-heading"><h2>◷ Recent Activity</h2><button type="button" class="v6-link" data-full-open="activity">View history →</button></div>
          ${events.length?events.map(e=>`<div class="v6-activity-row"><span class="v6-activity-dot">✓</span><div><strong>${h(e.action)}</strong><small>${h(e.detail||'Local audit event')}</small></div><time>${when(e.created_at)}</time></div>`).join(''):'<p class="v6-empty">No recorded activity yet. Try loading the guided demo or completing a scan.</p>'}</section>
        <section class="panel v6-storage-card"><div class="v6-card-heading"><h2>▤ Local Storage</h2><span class="v6-state-ok">✓ Connected</span></div><div class="v6-storage-body"><strong>SQLite · On this laptop</strong><p>Your saved project records remain in <code>data/command-center.sqlite</code> across restarts.</p><span class="v6-soft-note">No cloud database or Manus account required</span></div></section>
        <section class="panel v6-email-card"><div class="v6-card-heading"><h2>✉ Email & Account Alerts</h2><span class="${emailConfigured?'v6-state-ok':'v6-state-muted'}">${authStatus?(emailConfigured?'✓ Configured':'Offline mode'):'Status unavailable'}</span></div><div class="v6-storage-body"><strong>${emailConfigured?'SMTP settings loaded':'Email sending disabled'}</strong><p>${emailConfigured?'Registration verification and administrator alerts need successful SMTP delivery. Test it in Settings.':'Add .env SMTP credentials and restart to enable verification emails and owner alerts.'}</p><button class="v6-link" type="button" data-full-open="settings">Account settings →</button></div></section>
      </div>
      <div class="v6-steps-footer"><div class="v6-steps-intro"><span>↗</span><div><strong>Get Started · 3 easy steps</strong><small>A simple workflow for evaluating security data</small></div></div><button type="button" data-full-open="scan"><b>1</b><span><strong>Run scan</strong><small>Check a configuration</small></span>›</button><button type="button" data-full-open="findings"><b>2</b><span><strong>Review findings</strong><small>Understand the risks</small></span>›</button><button type="button" data-full-open="activity"><b>3</b><span><strong>Track & export</strong><small>Save evidence locally</small></span></button></div>
      <div class="v6-feature-links"><span>Explore more:</span>${[['assets','Asset inventory'],['sources','Import scanner reports'],['monitoring','Scan trends'],['compliance','Policy checks']].map(([key,title])=>`<button type="button" class="v6-link" data-full-open="${key}">${title} ↗</button>`).join('')}</div>
    `;
  }
  function projectMarkup(){return `${heading('WORKSPACE PROJECTS','Projects','Each project keeps its resources, findings and reports separate. The Guided Demo is fictional and safe to explore.')}
    <div class="guided-intro slim"><div><strong>First time here?</strong><p>Load a ready-made example with assets, alerts, vulnerabilities and recommended fixes. Your real projects will not be changed.</p></div><button class="button primary" data-seed-workspace type="button">Open guided demo</button></div>
    <div class="two-columns"><section class="panel"><h2>Create a project</h2><form id="full-create-project" class="form-stack">
    <label>Project name<input required name="name" minlength="2" maxlength="100" placeholder="e.g., Kubernetes Lab"/></label>
    <label>Description<input name="description" maxlength="500" placeholder="What does this project protect?"/></label>
    <label>Environment<select name="environment">${options(['LOCAL','AWS','AZURE','GCP','KUBERNETES'],'LOCAL')}</select></label>
    <button class="button primary" type="submit">Create local project</button></form></section>
    <section class="panel"><h2>Projects in your workspace</h2><div class="full-stack">${state.projects.map(p=>`<button class="project-card ${p.id===state.project.id?'chosen':''}" type="button" data-switch-project="${p.id}"><div><strong>${h(p.name)} ${p.is_demo?'<span class="source-pill demo">TRAINING ONLY</span>':''}</strong><p>${h(p.description||'No description')}</p><small>Created ${when(p.created_at)} · ${h(p.environment)}</small></div><span>${p.id===state.project.id?'Selected':'Open →'}</span></button>`).join('')}</div></section></div>`;}
  function assetsMarkup(){return `${heading('RESOURCE INVENTORY','Assets','Saved inventory from imported reports or explicitly manual entries.')}
    <div class="metrics">${metrics([['Assets',state.assets.length,'Project inventory'],['Owned',state.assets.filter(a=>a.owner).length,'Has an assigned owner'],['Missing owners',state.assets.filter(a=>!a.owner).length,'Action needed'],['External reports',state.assets.filter(a=>!['manual','demo'].includes(a.source)).length,'From uploaded files']])}</div>
    <div class="two-columns"><section class="panel"><h2>Add a manual asset</h2><p class="muted small-copy">Manual assets are labeled, not discovered from your cloud.</p><form id="full-add-asset" class="form-stack">
      <label>Asset name<input name="name" required minlength="2" maxlength="120" placeholder="e.g., Dev API Server" /></label>
      <label>Type<select name="type">${options(['Local resource','EC2 Instance','S3 Bucket','Container image','Kubernetes Pod','IaC resource'],'Local resource')}</select></label>
      <label>Owner<input name="owner" maxlength="80" placeholder="Team or person" /></label>
      <label>Cost-center tag<input name="costCenter" maxlength="100" placeholder="e.g., training" /></label>
      <button class="button primary" type="submit">Save asset</button></form></section>
    <section class="panel"><div class="section-heading between"><div><h2>Asset inventory</h2><p>Click Edit to update ownership and tags.</p></div></div>
      ${state.assets.length?`<div class="full-table-wrap"><table class="full-table"><thead><tr><th>Resource</th><th>Type</th><th>Owner</th><th>Source</th><th></th></tr></thead><tbody>${state.assets.map(a=>`<tr><td><strong>${h(a.name)}</strong><small>${h(a.external_id)}</small></td><td>${h(a.type)}</td><td>${h(a.owner||'Unassigned')}</td><td>${a.source==='demo'?'TRAINING EXAMPLE':h(a.source)}</td><td><button class="button secondary small" type="button" data-full-edit="${a.id}">Edit</button></td></tr>`).join('')}</tbody></table></div>`:empty('No inventory yet. Add a manual asset or import a scanner report.','sources')}
    </section></div><div id="full-asset-editor"></div>`;}
  function renderAssetEditor(id){
    const a=state?.assets?.find(x=>x.id===id);if(!a)return;
    const el=byId('full-asset-editor');if(!el)return;
    el.innerHTML=`<section class="panel"><h2>Asset metadata · ${h(a.name)}</h2><p class="muted">This changes your local inventory only — not the cloud asset.</p><form id="full-edit-asset" data-id="${a.id}" class="form-stack">
      <label>Assigned owner<input name="owner" value="${h(a.owner)}" maxlength="80" /></label>
      <label>Cost center<input name="costCenter" value="${h(a.tags['cost-center']||'')}" maxlength="100" /></label>
      <label>Team<input name="team" value="${h(a.tags.team||'')}" maxlength="100" /></label>
      <button class="button primary" type="submit">Save metadata</button></form></section>`;
    el.scrollIntoView({behavior:'smooth',block:'center'});
  }
  function vulnerabilitiesMarkup(){const vulns=state.vulnerabilities;return `${heading('CVE ANALYSIS','Vulnerabilities',state.project.is_demo?'Practice reviewing software vulnerabilities. DEMO-VULN identifiers are fictional.':'Import Trivy JSON to review observed package vulnerabilities in a container image.',`<a href="/api/vulnerabilities.csv" class="button secondary">Export CSV ↓</a>`)}
    <div class="metrics">${metrics([['Total',vulns.length,'Imported observations'],['Critical',vulns.filter(v=>v.severity==='CRITICAL'&&v.status!=='resolved').length,'Prioritize first'],['High',vulns.filter(v=>v.severity==='HIGH'&&v.status!=='resolved').length,'Needs review'],['Resolved',vulns.filter(v=>v.status==='resolved').length,'Manual tracking status']])}</div>
    <section class="panel">${vulns.length?`<div class="full-table-wrap"><table class="full-table"><thead><tr><th>Vulnerability</th><th>Severity</th><th>Package</th><th>Affected target</th><th>Review status</th></tr></thead><tbody>${vulns.map(v=>`<tr><td><strong>${h(v.external_id)}</strong><small>${strip(v.title,140)}</small></td><td>${sev(v.severity)}</td><td>${h(v.package_name)}<small>${h(v.installed)} ${v.fixed?'→ '+h(v.fixed):''}</small></td><td>${h(v.target)}</td><td><select data-vulnerability="${v.id}">${options(['open','investigating','resolved'],v.status)}</select></td></tr>`).join('')}</tbody></table></div>`:empty('No Trivy vulnerabilities have been imported. Export a local Trivy JSON report and open Data Sources.','sources')}</section>
    ${note('Verification matters', 'Marking a vulnerability resolved is a review note. To verify remediation, upgrade/rebuild the image, run Trivy again, and import the updated report.')}`;}
  function filteredPage(key,eyebrow,title,desc,predicate,extra=''){
    const items=state.findings.filter(predicate);
    return `${heading(eyebrow,title,desc)}<div class="metrics">${metrics([['Observed findings',items.length,'This project'],['Open',items.filter(f=>f.status!=='resolved').length,'Open or investigating'],['Critical',items.filter(f=>f.severity==='CRITICAL'&&f.status!=='resolved').length,'Prioritize for review'],['Imported reports',state.imports.filter(i=>i.source!=='').length,'Local report history']])}</div><section class="panel"><h2>Relevant observations</h2>${findList(items,title)}</section>${extra}`;
  }
  function sectionMarkup(key){
    switch(key){
      case 'projects': return projectMarkup();
      case 'assets':return assetsMarkup();
      case 'vulnerabilities':return vulnerabilitiesMarkup();
      case 'network':return filteredPage('network','NETWORK SECURITY','Network','Review observations related to internet exposure and ingress rules.',f=>/network|ssh|port|cidr|firewall/i.test([f.category,f.title,f.description].join(' ')),note('How to use this view','Import AWS inventory JSON or scan a Terraform security-group rule. No live traffic monitoring, packet capture, or firewall changes are performed.'));
      case 'containers':return filteredPage('containers','IMAGE SECURITY','Containers','Review container-image scan results and privileged-container configuration.',f=>/container|image|trivy|privileged|docker/i.test([f.category,f.title,f.source,f.description].join(' ')),`<section class="panel"><h2>Trivy scan history</h2>${importsTable('trivy')}</section>`);
      case 'infrastructure':return filteredPage('infrastructure','INFRASTRUCTURE AS CODE','Infrastructure','Inspect Terraform and other IaC observations.',f=>/iac|terraform|infrastructure|checkov|public bucket|storage/i.test([f.category,f.title,f.source,f.description].join(' ')),`<section class="panel"><h2>Checkov report history</h2>${importsTable('checkov')}</section>`);
      case 'kubernetes':return filteredPage('kubernetes','WORKLOAD SECURITY','Kubernetes','Review unsafe Kubernetes configuration patterns seen in local text scans.',f=>/kubernetes|pod|privileged|container|securitycontext/i.test([f.category,f.title,f.description].join(' ')),note('Local pattern checks only','Paste Kubernetes YAML into Scan Lab. This prototype does not connect to your Kubernetes cluster, so no deployment changes are made.'));
      case 'events':return `${heading('AUDIT TRAIL','Events','Your account and locally recorded security activity.')}
        <section class="panel"><h2>Recent audit events</h2>${state.events.length?state.events.map(e=>`<div class="activity-row"><span class="event-icon">◷</span><div><strong>${h(e.action)}</strong><small>${h(e.detail)}</small></div><time>${when(e.created_at)}</time></div>`).join(''):empty('No audit events recorded yet.')}</section>`;
      case 'monitoring':return monitoringMarkup();
      case 'compliance':return complianceMarkup();
      case 'sources':return sourcesMarkup();
    }
    return '';
  }
  function importsTable(source){const records=state.imports.filter(i=>i.source===source);return records.length?records.slice(0,10).map(x=>`<div class="status-line"><span>${h(x.label)} · ${when(x.created_at)}</span><strong>${x.asset_count} assets · ${x.finding_count} findings</strong></div>`).join(''):empty('No matching report imported yet.','sources');}
  function monitoringMarkup(){
    const last=state.scans.slice(0,10).reverse();const max=Math.max(1,...last.map(s=>s.detected));
    return `${heading('LOCAL OBSERVABILITY','Monitoring','View scan history and severity breakdown, without pretending to stream cloud telemetry.')}
      <div class="metrics">${metrics([['Configuration scans',state.scans.length,'Recent records'],['Report imports',state.imports.length,'Recently imported'],['Open findings',state.metrics.open,'Needs investigation'],['Severity: Critical',state.metrics.critical,'Current project']])}</div>
      <div class="two-columns"><section class="panel"><h2>Recent scan results</h2>${last.length?`<div class="mini-chart">${last.map(s=>`<div class="bar-group"><div class="bar" data-height="${Math.max(4,Math.round((s.detected/max)*165))}"><span>${s.detected}</span></div><small title="${h(s.label)}">${h(s.label.slice(0,10))}</small></div>`).join('')}</div>`:empty('Start by running a local scan.','scan')}</section>
      <section class="panel"><h2>Severity breakdown</h2>${['CRITICAL','HIGH','MEDIUM','LOW','INFO'].map(s=>{const n=state.findings.filter(f=>f.severity===s&&f.status!=='resolved').length;return `<div class="severity-track"><span>${sev(s)}</span><div class="progress-line"><i data-width="${Math.min(100,n/Math.max(state.metrics.open,1)*100)}"></i></div><strong>${n}</strong></div>`}).join('')}</section></div>
      ${note('About monitoring','These are records of local scans and uploaded JSON reports. There is no continuous AWS CloudWatch, container-runtime, or Kubernetes telemetry collector.')}`;
  }
  function complianceMarkup(){const v=state.violations;return `${heading('POLICY CHECKS','Compliance','Evaluate resource inventory metadata; not an official CIS, NIST, or SOC 2 certification.')}
    <div class="metrics">${metrics([['Tag coverage',state.metrics.complianceScore===null?'—':state.metrics.complianceScore+'%','Computed from inventory tags'],['Policy violations',v.length,'Required tags missing'],['Tracked assets',assetCount(),'Current project'],['Policies',Object.values(state.policies).filter(Boolean).length,'Enabled checks']])}</div>
    <div class="two-columns"><section class="panel"><h2>Operational tag policies</h2><p class="muted">Choose which fields your project expects every resource to have.</p>
      ${[['owner','Assigned owner'],['environment','Environment label'],['cost-center','Cost-center tag']].map(([code,title])=>`<label class="policy-line"><span><strong>${title}</strong><small>Checked against your saved resource inventory.</small></span><input type="checkbox" data-policy="${code}" ${state.policies[code]?'checked':''}/></label>`).join('')}</section>
      <section class="panel"><h2>Policy exceptions</h2>${v.length?v.slice(0,50).map(x=>`<div class="status-line"><span>${h(x.assetName)}</span><strong class="warn-text">${h(x.message)}</strong></div>`).join(''):state.assets.length?'<div class="notice success">All enabled metadata policies currently pass for saved assets.</div>':empty('Create or import an asset to evaluate required tags.','assets')}</section></div>
      ${note('Compliance scope','The percentage above represents inventory-tag completeness only. It is not an enterprise compliance posture score and cannot certify a live cloud account.')}`;}
  function sourcesMarkup(){return `${heading('READ-ONLY INGESTION','Data Sources','Import scanner-generated JSON reports from your own machine. No AWS keys or cloud login are requested.')}
    <div class="two-columns"><section class="panel"><h2>Import scanner report</h2><form id="full-import-report" class="form-stack">
      <label>Source<select name="source">${[['aws_inventory','AWS inventory (Boto3)'],['trivy','Trivy vulnerability report'],['checkov','Checkov IaC report']].map(([v,t])=>`<option value="${v}">${t}</option>`).join('')}</select></label>
      <label>JSON file (max 2 MB)<input type="file" name="file" accept=".json,application/json" required /></label>
      <button type="submit" class="button primary">Import into selected project</button></form>
      <p class="muted small-copy">An import replaces older items from the <em>same source and project</em>. Other sources are retained.</p></section>
      <section class="panel"><h2>Generate reports locally</h2><div class="command-tip"><strong>Trivy</strong><code>trivy image --format json --output trivy.json IMAGE_NAME</code><small>Requires an installed Trivy CLI and access to the image.</small></div>
      <div class="command-tip"><strong>Checkov</strong><code>checkov -d PATH_TO_IAC -o json &gt; checkov.json</code><small>Requires Checkov; the report is imported, not executed.</small></div>
      <div class="command-tip"><strong>AWS inventory</strong><code>python tools/collect_aws_inventory.py --region us-east-1 --output aws-inventory.json</code><small>Optional; requires boto3 and authorized AWS read-only credentials.</small></div></section></div>
    <section class="panel"><h2>Recent imports</h2>${state.imports.length?`<div class="full-table-wrap"><table class="full-table"><thead><tr><th>Source</th><th>File</th><th>Assets</th><th>Findings</th><th>Vulnerabilities</th><th>When</th></tr></thead><tbody>${state.imports.map(i=>`<tr><td>${h(i.source)}</td><td>${h(i.label)}</td><td>${i.asset_count}</td><td>${i.finding_count}</td><td>${i.vulnerability_count}</td><td>${when(i.created_at)}</td></tr>`).join('')}</tbody></table></div>`:empty('No JSON reports imported in this project.')}</section>`;}
  function renderView(name){active=name;if(!names[name]||!state)return;const el=byId('view-'+name);if(!el)return;el.innerHTML=sectionMarkup(name);
    el.querySelectorAll('[data-height]').forEach(node=>node.style.height=node.dataset.height+'px');
    if(state?.project?.is_demo)el.querySelectorAll('.panel').forEach(p=>p.classList.add('demo-panel'));
    el.querySelectorAll('[data-width]').forEach(node=>node.style.width=node.dataset.width+'%');
    if(name==='projects')el.querySelectorAll('[data-switch-project]').forEach(btn=>btn.addEventListener('click',async()=>{selected=btn.dataset.switchProject;await load();renderAll();}));
  }
  function renderAll(){projectBar();const summary=byId('full-overview');if(summary){summary.innerHTML=overviewMarkup();summary.querySelectorAll('[data-bar-height]').forEach(node=>node.style.height=node.dataset.barHeight+'%');}if(names[active])renderView(active);}
  async function init(){build();try{
    if(!selected){try{selected=sessionStorage.getItem('cscc-project-selection')||null;}catch{}}
    try{await load();}catch{selected=null;await load();}
    try{authStatus=await get('/api/status');}catch{authStatus=null;}
    renderAll();
  }catch(err){notify('Unable to load full dashboard: '+err.message,true);}}
  window.CSCCFull={init,renderView,chooseProject:async(id)=>{selected=String(id);await load();renderAll();window.refreshAll?.();},refresh:async()=>{if(state){await load();renderAll();}},names};
})();
