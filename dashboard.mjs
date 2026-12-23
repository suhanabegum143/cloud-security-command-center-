/** CSCC v4: project-scoped, read-only report ingestion and inventory features.
 * No cloud credentials, scanner execution, or remote communication is performed here.
 */
export function createFullDashboard({ db, now, audit, fail, bodyJson, send }) {
  db.exec(`
    CREATE TABLE IF NOT EXISTS projects (
      id INTEGER PRIMARY KEY AUTOINCREMENT, owner_id INTEGER NOT NULL,
      name TEXT NOT NULL, description TEXT NOT NULL DEFAULT '',
      environment TEXT NOT NULL DEFAULT 'LOCAL', is_demo INTEGER NOT NULL DEFAULT 0, created_at INTEGER NOT NULL
    );
    CREATE TABLE IF NOT EXISTS assets (
      id INTEGER PRIMARY KEY AUTOINCREMENT, owner_id INTEGER NOT NULL, project_id INTEGER NOT NULL,
      external_id TEXT NOT NULL, name TEXT NOT NULL, type TEXT NOT NULL,
      environment TEXT NOT NULL, region TEXT NOT NULL DEFAULT '',
      owner TEXT NOT NULL DEFAULT '', tags TEXT NOT NULL DEFAULT '{}',
      source TEXT NOT NULL, created_at INTEGER NOT NULL
    );
    CREATE TABLE IF NOT EXISTS vulnerabilities (
      id INTEGER PRIMARY KEY AUTOINCREMENT, owner_id INTEGER NOT NULL, project_id INTEGER NOT NULL,
      external_id TEXT NOT NULL, title TEXT NOT NULL, severity TEXT NOT NULL,
      package_name TEXT NOT NULL DEFAULT '', installed TEXT NOT NULL DEFAULT '', fixed TEXT NOT NULL DEFAULT '',
      target TEXT NOT NULL DEFAULT '', status TEXT NOT NULL DEFAULT 'open',
      source TEXT NOT NULL, created_at INTEGER NOT NULL
    );
    CREATE TABLE IF NOT EXISTS report_imports (
      id INTEGER PRIMARY KEY AUTOINCREMENT, owner_id INTEGER NOT NULL, project_id INTEGER NOT NULL,
      source TEXT NOT NULL, label TEXT NOT NULL, asset_count INTEGER NOT NULL,
      finding_count INTEGER NOT NULL, vulnerability_count INTEGER NOT NULL, created_at INTEGER NOT NULL
    );
    CREATE TABLE IF NOT EXISTS project_policies (
      id INTEGER PRIMARY KEY AUTOINCREMENT, owner_id INTEGER NOT NULL, project_id INTEGER NOT NULL,
      code TEXT NOT NULL, enabled INTEGER NOT NULL DEFAULT 1,
      UNIQUE(owner_id, project_id, code)
    );
    CREATE INDEX IF NOT EXISTS idx_projects_owner ON projects(owner_id);
    CREATE INDEX IF NOT EXISTS idx_assets_user_project ON assets(owner_id,project_id);
    CREATE INDEX IF NOT EXISTS idx_vulns_user_project ON vulnerabilities(owner_id,project_id);
    CREATE INDEX IF NOT EXISTS idx_reports_user_project ON report_imports(owner_id,project_id);
  `);
  // Preserve existing v3/v4 databases without touching account or scan data.
  if(!db.prepare('PRAGMA table_info(projects)').all().some(c=>c.name==='is_demo'))
    db.exec('ALTER TABLE projects ADD COLUMN is_demo INTEGER NOT NULL DEFAULT 0');
  for(const table of ['findings','scans']){
    if(!db.prepare(`PRAGMA table_info(${table})`).all().some(x=>x.name==='project_id'))
      db.exec(`ALTER TABLE ${table} ADD COLUMN project_id INTEGER`);
  }
  const clean=(v,max=120)=>String(v??'').replace(/[\x00-\x1f]/g,' ').trim().slice(0,max);
  const cleanSeverity=(v)=>['CRITICAL','HIGH','MEDIUM','LOW','INFO'].includes(String(v).toUpperCase())?String(v).toUpperCase():'MEDIUM';
  const safeStatus=(s)=>['open','investigating','resolved'].includes(s);
  function defaultProject(userId){
    let p=db.prepare('SELECT * FROM projects WHERE owner_id=? ORDER BY is_demo ASC, id ASC LIMIT 1').get(userId);
    if(!p){
      const id=db.prepare('INSERT INTO projects(owner_id,name,description,environment,created_at) VALUES(?,?,?,?,?)')
        .run(userId,'Local Security Lab','Your offline configuration and report workspace','LOCAL',now()).lastInsertRowid;
      p=db.prepare('SELECT * FROM projects WHERE id=?').get(Number(id));
    }
    // Migrate existing v3 findings without changing the owner or the prior records.
    db.prepare('UPDATE findings SET project_id=? WHERE owner_id=? AND project_id IS NULL').run(p.id,userId);
    db.prepare('UPDATE scans SET project_id=? WHERE owner_id=? AND project_id IS NULL').run(p.id,userId);
    return p;
  }
  function ownedProject(ownerId,id){
    const first=defaultProject(ownerId);
    const p=id===undefined||id===null||id===''?first:db.prepare('SELECT * FROM projects WHERE id=? AND owner_id=?').get(Number(id),ownerId);
    if(!p)throw fail(404,'Project not found in your workspace.');
    return p;
  }
  function listProjects(ownerId){defaultProject(ownerId);return db.prepare('SELECT * FROM projects WHERE owner_id=? ORDER BY id ASC').all(ownerId);}
  function workspace(ownerId,projectId){
    const project=ownedProject(ownerId,projectId);
    const projects=listProjects(ownerId);
    const findings=db.prepare('SELECT * FROM findings WHERE owner_id=? AND project_id=? ORDER BY created_at DESC,id DESC LIMIT 500').all(ownerId,project.id);
    const assets=db.prepare('SELECT * FROM assets WHERE owner_id=? AND project_id=? ORDER BY created_at DESC,id DESC LIMIT 500').all(ownerId,project.id).map(a=>({...a,tags:safeTags(a.tags)}));
    const vulnerabilities=db.prepare('SELECT * FROM vulnerabilities WHERE owner_id=? AND project_id=? ORDER BY id DESC LIMIT 500').all(ownerId,project.id);
    const imports=db.prepare('SELECT * FROM report_imports WHERE owner_id=? AND project_id=? ORDER BY id DESC LIMIT 20').all(ownerId,project.id);
    const scans=db.prepare('SELECT * FROM scans WHERE owner_id=? AND project_id=? ORDER BY id DESC LIMIT 20').all(ownerId,project.id);
    const events=db.prepare('SELECT id,action,detail,created_at FROM audit WHERE user_id=? ORDER BY id DESC LIMIT 100').all(ownerId);
    const policies=db.prepare('SELECT code, enabled FROM project_policies WHERE owner_id=? AND project_id=?').all(ownerId,project.id);
    const enabled=Object.fromEntries(policies.map(x=>[x.code,Boolean(x.enabled)]));
    for(const k of ['owner','environment','cost-center']) if(enabled[k]===undefined) enabled[k]=true;
    const violations=[];
    for(const asset of assets){
      if(enabled.owner&&!asset.owner)violations.push({assetId:asset.id,assetName:asset.name,code:'owner',message:'Missing assigned owner'});
      if(enabled.environment&&!asset.environment)violations.push({assetId:asset.id,assetName:asset.name,code:'environment',message:'Missing environment'});
      if(enabled['cost-center']&&!asset.tags['cost-center'])violations.push({assetId:asset.id,assetName:asset.name,code:'cost-center',message:'Missing cost-center tag'});
    }
    const open=findings.filter(f=>f.status!=='resolved');
    const posture=assets.length?Math.max(0,Math.round(100-(violations.length/(assets.length*3))*60)):null;
    return {project,projects,findings,assets,vulnerabilities,imports,scans,events,policies:enabled,violations,
      metrics:{assets:assets.length,findings:findings.length,open:open.length,critical:open.filter(f=>f.severity==='CRITICAL').length,
        vulnerabilities:vulnerabilities.filter(v=>v.status!=='resolved').length,importedReports:imports.length,complianceScore:posture},
      disclaimer:'Imported data are scanner observations, not independently verified cloud security posture. Manual actions do not remediate infrastructure.'};
  }
  function safeTags(v){try{const obj=typeof v==='string'?JSON.parse(v):v;return obj&&typeof obj==='object'&&!Array.isArray(obj)?obj:{}}catch{return {}}}
  function cleanTags(v){
    if(!v||typeof v!=='object'||Array.isArray(v))return {};
    const obj=Object.create(null);for(const [k,val] of Object.entries(v).slice(0,20)) if(clean(k,40)&&!['__proto__','constructor','prototype'].includes(clean(k,40)))obj[clean(k,40)]=clean(val,100);return obj;
  }
  function insertAsset(ownerId,projectId,a,source){
    db.prepare('INSERT INTO assets(owner_id,project_id,external_id,name,type,environment,region,owner,tags,source,created_at) VALUES(?,?,?,?,?,?,?,?,?,?,?)')
      .run(ownerId,projectId,clean(a.id||a.external_id||a.name,140)||'unknown',clean(a.name||a.id||'Unnamed Asset'),clean(a.type||'Resource',60),clean(a.environment||'',50),clean(a.region||'',60),clean(a.owner||'',80),JSON.stringify(cleanTags(a.tags)),source,now());
  }
  function insertFinding(ownerId,projectId,f,source,label){
    db.prepare('INSERT INTO findings(rule_id,title,category,severity,description,recommendation,status,source,label,created_at,owner_id,project_id) VALUES(?,?,?,?,?,?,?,?,?,?,?,?)')
      .run(clean(f.rule_id||f.id||'SCAN',120),clean(f.title||f.check_name||'Potential issue',180),clean(f.category||'Configuration',90),cleanSeverity(f.severity),clean(f.description||f.evidence||'Review this scanner observation.',2500),clean(f.recommendation||'Review and verify the affected configuration.',2500),'open',source,clean(label,100),now(),ownerId,projectId);
  }
  function parseImport(source,report,label){
    const assets=[], findings=[],vulnerabilities=[];
    if(source==='aws_inventory'){
      if(!Array.isArray(report.assets)||!Array.isArray(report.findings)) throw fail(400,'AWS report must have assets[] and findings[] from the included collector.');
      for(const a of report.assets.slice(0,500)) assets.push({...a});
      for(const f of report.findings.slice(0,500)) findings.push({...f,category:f.category||'AWS'});
    } else if(source==='trivy'){
      if(!Array.isArray(report.Results))throw fail(400,'Trivy report needs a Results[] array. Export with trivy image --format json.');
      for(const r of report.Results.slice(0,60)){
        const target=clean(r.Target||label,150);
        assets.push({id:target,name:target,type:'Container image',environment:'CONTAINER'});
        for(const v of (r.Vulnerabilities||[]).slice(0,500)){
          const severity=cleanSeverity(v.Severity);
          vulnerabilities.push({id:v.VulnerabilityID||'Unknown CVE',title:v.Title||v.VulnerabilityID||'Package vulnerability',severity,package:v.PkgName||'',installed:v.InstalledVersion||'',fixed:v.FixedVersion||'',target});
          if(['CRITICAL','HIGH'].includes(severity)) findings.push({id:v.VulnerabilityID||'TRIVY',title:v.Title||v.VulnerabilityID||'Package vulnerability',category:'Containers',severity,description:`${v.PkgName||'Package'} ${v.InstalledVersion||''} in ${target}: ${v.VulnerabilityID||''}`,recommendation:`Upgrade affected package${v.FixedVersion?` to ${v.FixedVersion}`:''}, rebuild and rescan the container image.`});
        }
      }
    } else if(source==='checkov'){
      const results=Array.isArray(report)?report.flatMap(x=>x.results?[x.results]:[]):[report.results||{}];
      if(!results.some(r=>Array.isArray(r.failed_checks)))throw fail(400,'Checkov report needs results.failed_checks[] from Checkov JSON output.');
      for(const r of results){
        for(const f of (r.failed_checks||[]).slice(0,500)){
          const target=clean(f.file_path||f.resource||label,150);
          findings.push({id:f.check_id,title:f.check_name||'Checkov failed check',category:'Infrastructure',severity:f.severity||'HIGH',description:`Failed IaC check ${f.check_id||''} in ${target}. ${f.guideline||''}`,recommendation:'Update the infrastructure-as-code definition and re-run Checkov before applying infrastructure changes.'});
          assets.push({id:target,name:target,type:'IaC resource',environment:'IaC'});
        }
      }
    } else throw fail(400,'Choose AWS inventory, Trivy, or Checkov as a report type.');
    return {assets:assets.slice(0,500),findings:findings.slice(0,500),vulnerabilities:vulnerabilities.slice(0,500)};
  }
  // An opt-in, isolated tutorial project. Never add training records to a real project.
  // "DEMO-*" identifiers are illustrative and are not verified CVEs or live cloud IDs.
  function guidedDemo(ownerId){
    let project=db.prepare('SELECT * FROM projects WHERE owner_id=? AND is_demo=1 ORDER BY id LIMIT 1').get(ownerId);
    if(project){
      const present=db.prepare('SELECT COUNT(*) AS n FROM assets WHERE owner_id=? AND project_id=? AND source=?').get(ownerId,project.id,'demo').n;
      if(present)return {projectId:project.id,created:false};
    }
    db.exec('BEGIN');
    try {
      if(!project){
        const id=db.prepare('INSERT INTO projects(owner_id,name,description,environment,is_demo,created_at) VALUES(?,?,?,?,?,?)')
          .run(ownerId,'Guided Demo · Example Company','Fictional cloud-security scenario. All records are training examples, not real infrastructure.','AWS',1,now()).lastInsertRowid;
        project=db.prepare('SELECT * FROM projects WHERE id=? AND owner_id=?').get(Number(id),ownerId);
      }
      const projectId=project.id;
      // Reset exclusively demo-generated records to make a partial interrupted seed recoverable.
      for(const table of ['assets','vulnerabilities','findings','scans'])
        db.prepare(`DELETE FROM ${table} WHERE owner_id=? AND project_id=? AND source=?`).run(ownerId,projectId,'demo');
      const demoAssets=[
        {id:'DEMO-EC2-WEB',name:'Web App Server',type:'EC2 Instance',environment:'AWS',region:'ap-south-1',owner:'Platform Team',tags:{'cost-center':'platform','team':'frontend'}},
        {id:'DEMO-S3-PUBLIC',name:'Public Media Bucket',type:'S3 Bucket',environment:'AWS',region:'ap-south-1',owner:'',tags:{team:'marketing'}},
        {id:'DEMO-RDS-01',name:'Customer Database',type:'RDS Database',environment:'AWS',region:'ap-south-1',owner:'Database Team',tags:{'cost-center':'services'}},
        {id:'DEMO-SG-01',name:'Internet Security Group',type:'Security Group',environment:'AWS',region:'ap-south-1',owner:'',tags:{team:'network'}},
        {id:'DEMO-IMG-01',name:'Backend API Image',type:'Container image',environment:'CONTAINER',owner:'App Team',tags:{'cost-center':'engineering'}},
        {id:'DEMO-K8S-01',name:'Admin API Pod',type:'Kubernetes Pod',environment:'KUBERNETES',owner:'Platform Team',tags:{'cost-center':'platform'}},
        {id:'DEMO-IAC-01',name:'Production Terraform',type:'IaC resource',environment:'IaC',owner:'',tags:{team:'platform'}},
        {id:'DEMO-LOGS-01',name:'Security Log Archive',type:'S3 Bucket',environment:'AWS',owner:'Security Team',tags:{'cost-center':'security'}}
      ];
      for(const a of demoAssets)insertAsset(ownerId,projectId,a,'demo');
      const demoFindings=[
        {id:'DEMO-NET-001',title:'SSH open to the entire internet',category:'Network',severity:'CRITICAL',description:'A sample security-group rule allows access to TCP port 22 from 0.0.0.0/0. An attacker could attempt SSH connections.',recommendation:'Restrict SSH to a trusted VPN or approved IP ranges. Validate the actual security group before making a change.'},
        {id:'DEMO-AWS-002',title:'Storage bucket has public-read access',category:'Infrastructure',severity:'HIGH',description:'The fictional media bucket is marked as publicly accessible in this training scenario.',recommendation:'Enable block-public-access where appropriate; review bucket and access-point policies. Public websites may need a separate safe delivery design.'},
        {id:'DEMO-IAM-003',title:'Overly broad IAM permissions',category:'Infrastructure',severity:'HIGH',description:'An example identity policy grants Action:* on Resource:*, exceeding least-privilege needs.',recommendation:'Replace wildcards with only required actions and resource ARNs. Test the revised policy before applying it.'},
        {id:'DEMO-CTR-004',title:'Container runs with privileged access',category:'Containers',severity:'HIGH',description:'A sample container configuration contains privileged: true, granting expanded access to host capabilities.',recommendation:'Remove privileged mode; grant only required Linux capabilities and run with read-only filesystem when possible.'},
        {id:'DEMO-K8S-005',title:'Kubernetes pod may run as root',category:'Kubernetes',severity:'MEDIUM',description:'The fictional admin API pod lacks an explicit non-root runAsUser or runAsNonRoot configuration.',recommendation:'Set runAsNonRoot: true and an appropriate UID; apply least-privilege securityContext and verify workloads still start.'},
        {id:'DEMO-NET-006',title:'Database network path is too broad',category:'Network',severity:'HIGH',description:'In this example, inbound database port 5432 is allowed from public networks.',recommendation:'Allow inbound database traffic only from the application security group or trusted private networks.'},
        {id:'DEMO-IAC-007',title:'Infrastructure encryption not specified',category:'Infrastructure',severity:'MEDIUM',description:'A mock Terraform storage resource omits an explicit encryption-at-rest configuration.',recommendation:'Confirm the provider default and configure an appropriate managed key policy if required.'},
        {id:'DEMO-CFG-008',title:'Missing owner for critical asset',category:'Compliance',severity:'LOW',description:'The example internet-facing security group is not assigned to a responsible team.',recommendation:'Assign an owner and cost-center tag so incidents can be routed and reviewed promptly.'},
        {id:'DEMO-CTR-009',title:'Container base image needs review',category:'Containers',severity:'MEDIUM',description:'A fictional image uses an old package version to illustrate vulnerability management.',recommendation:'Rebuild using maintained base images, update dependencies, and rescan using Trivy.'}
      ];
      for(const f of demoFindings)insertFinding(ownerId,projectId,f,'demo','TRAINING SCENARIO · Example Company');
      db.prepare("UPDATE findings SET status='investigating' WHERE owner_id=? AND project_id=? AND rule_id='DEMO-CTR-004'").run(ownerId,projectId);
      db.prepare("UPDATE findings SET status='resolved' WHERE owner_id=? AND project_id=? AND rule_id='DEMO-CFG-008'").run(ownerId,projectId);
      const demoVulns=[
        ['DEMO-VULN-001','Outdated OpenSSL package (illustrative)','CRITICAL','openssl','1.0-demo','2.0-demo','backend-api:training','open'],
        ['DEMO-VULN-002','HTTP client library needs update (illustrative)','HIGH','http-client','1.1-demo','1.3-demo','backend-api:training','investigating'],
        ['DEMO-VULN-003','Outdated logging dependency (illustrative)','MEDIUM','logger','0.5-demo','0.6-demo','worker:training','open'],
        ['DEMO-VULN-004','Unused package removed (illustrative)','LOW','example-pkg','0.1-demo','0.2-demo','worker:training','resolved']
      ];
      const addVuln=db.prepare('INSERT INTO vulnerabilities(owner_id,project_id,external_id,title,severity,package_name,installed,fixed,target,status,source,created_at) VALUES(?,?,?,?,?,?,?,?,?,?,?,?)');
      for(const v of demoVulns)addVuln.run(ownerId,projectId,...v.slice(0,8),'demo',now());
      const scan=db.prepare('INSERT INTO scans(label,detected,source,created_at,owner_id,project_id) VALUES(?,?,?,?,?,?)');
      const clock=now();
      for(const [days,title,count] of [[3,'TRAINING · Initial configuration review',4],[2,'TRAINING · Container audit',3],[1,'TRAINING · Follow-up review',2]])scan.run(title,count,'demo',clock-days*86400000,ownerId,projectId);
      audit('demo.workspace.created','Training-only security scenario opened; no cloud connections',ownerId);
      db.exec('COMMIT');
      return {projectId,created:true};
    }catch(e){db.exec('ROLLBACK');throw e;}
  }

  async function handle(req,res,pathname,current){
    const ownerId=current.id;
    if(req.method==='POST'&&pathname==='/api/demo/workspace'){
      const result=guidedDemo(ownerId);send(res,200,{ok:true,...result,label:'TRAINING DATA ONLY'});return true;
    }
    if(req.method==='POST'&&pathname==='/api/demo/reset'){
      const b=await bodyJson(req),p=ownedProject(ownerId,b.projectId);
      // Legacy v2/v3 sample scans can also be cleared safely from a real project,
      // but ONLY records with source='demo' are deleted.
      db.exec('BEGIN');
      try{
        for(const table of ['assets','vulnerabilities','findings','scans'])
          db.prepare(`DELETE FROM ${table} WHERE owner_id=? AND project_id=? AND source=?`).run(ownerId,p.id,'demo');
        audit('demo.cleared','Training-only records removed; other records retained',ownerId);
        db.exec('COMMIT');
      }catch(e){db.exec('ROLLBACK');throw e;}
      send(res,200,{ok:true});return true;
    }
    if(req.method==='GET'&&pathname==='/api/workspace/full'){
      const url=new URL(req.url,'http://localhost');return send(res,200,workspace(ownerId,url.searchParams.get('projectId'))),true;
    }
    if(req.method==='POST'&&pathname==='/api/projects'){
      const b=await bodyJson(req),name=clean(b.name,100),description=clean(b.description,500),environment=clean(b.environment||'LOCAL',20).toUpperCase();
      if(name.length<2)throw fail(400,'Project name needs at least two characters.');
      if(!['LOCAL','AWS','AZURE','GCP','KUBERNETES'].includes(environment))throw fail(400,'Choose a supported environment.');
      if(db.prepare('SELECT COUNT(*) n FROM projects WHERE owner_id=?').get(ownerId).n>=30)throw fail(400,'Maximum 30 projects per user.');
      const id=db.prepare('INSERT INTO projects(owner_id,name,description,environment,created_at) VALUES(?,?,?,?,?)').run(ownerId,name,description,environment,now()).lastInsertRowid;
      audit('project.created',`${name} (${environment})`,ownerId);send(res,200,{ok:true,id:Number(id)});return true;
    }
    if(req.method==='POST'&&pathname==='/api/assets/manual'){
      const b=await bodyJson(req),p=ownedProject(ownerId,b.projectId),name=clean(b.name),type=clean(b.type||'Local resource',60);
      if(name.length<2)throw fail(400,'Enter an asset name.');
      insertAsset(ownerId,p.id,{id:`manual-${Date.now()}`,name,type,environment:p.environment,owner:clean(b.owner||'',80),tags:cleanTags(b.tags)},'manual');
      audit('asset.created',`${name} (manual inventory entry)`,ownerId);send(res,200,{ok:true});return true;
    }
    let m=/^\/api\/assets\/(\d+)\/metadata$/.exec(pathname);
    if(req.method==='POST'&&m){
      const b=await bodyJson(req),asset=db.prepare('SELECT id FROM assets WHERE id=? AND owner_id=?').get(Number(m[1]),ownerId);
      if(!asset)throw fail(404,'Asset not found.');
      db.prepare('UPDATE assets SET owner=?,tags=? WHERE id=? AND owner_id=?').run(clean(b.owner,80),JSON.stringify(cleanTags(b.tags)),asset.id,ownerId);
      audit('asset.metadata.updated',`Asset #${asset.id} owner/tags updated`,ownerId);send(res,200,{ok:true});return true;
    }
    m=/^\/api\/vulnerabilities\/(\d+)\/status$/.exec(pathname);
    if(req.method==='POST'&&m){
      const b=await bodyJson(req),v=db.prepare('SELECT id FROM vulnerabilities WHERE id=? AND owner_id=?').get(Number(m[1]),ownerId);
      if(!v)throw fail(404,'Vulnerability not found.');
      if(!safeStatus(b.status))throw fail(400,'Invalid status.');
      db.prepare('UPDATE vulnerabilities SET status=? WHERE id=?').run(b.status,v.id);
      audit('vulnerability.updated',`Vulnerability #${v.id} → ${b.status}`,ownerId);send(res,200,{ok:true});return true;
    }
    if(req.method==='POST'&&pathname==='/api/policies'){
      const b=await bodyJson(req),p=ownedProject(ownerId,b.projectId);
      if(!['owner','environment','cost-center'].includes(b.code)||typeof b.enabled!=='boolean')throw fail(400,'Invalid policy.');
      db.prepare('INSERT INTO project_policies(owner_id,project_id,code,enabled) VALUES(?,?,?,?) ON CONFLICT(owner_id,project_id,code) DO UPDATE SET enabled=excluded.enabled').run(ownerId,p.id,b.code,b.enabled?1:0);
      audit('policy.updated',`${b.code}: ${b.enabled?'enabled':'disabled'}`,ownerId);send(res,200,{ok:true});return true;
    }
    if(req.method==='POST'&&pathname==='/api/reports/import'){
      const b=await bodyJson(req,2_100_000),p=ownedProject(ownerId,b.projectId);
      if(!['aws_inventory','trivy','checkov'].includes(b.source)||!b.report||typeof b.report!=='object')throw fail(400,'Select a valid scanner JSON report.');
      const rawSize=Buffer.byteLength(JSON.stringify(b.report));
      if(rawSize>2_000_000)throw fail(413,'Report cannot exceed 2 MB.');
      const parsed=parseImport(b.source,b.report,clean(b.label||b.source,90));
      db.exec('BEGIN');
      try{
        db.prepare('DELETE FROM assets WHERE owner_id=? AND project_id=? AND source=?').run(ownerId,p.id,b.source);
        db.prepare('DELETE FROM findings WHERE owner_id=? AND project_id=? AND source=?').run(ownerId,p.id,b.source);
        db.prepare('DELETE FROM vulnerabilities WHERE owner_id=? AND project_id=? AND source=?').run(ownerId,p.id,b.source);
        for(const a of parsed.assets)insertAsset(ownerId,p.id,a,b.source);
        for(const f of parsed.findings)insertFinding(ownerId,p.id,f,b.source,b.label||b.source);
        for(const v of parsed.vulnerabilities)db.prepare('INSERT INTO vulnerabilities(owner_id,project_id,external_id,title,severity,package_name,installed,fixed,target,status,source,created_at) VALUES(?,?,?,?,?,?,?,?,?,?,?,?)').run(ownerId,p.id,clean(v.id,100),clean(v.title,180),v.severity,clean(v.package,110),clean(v.installed,90),clean(v.fixed,90),clean(v.target,150),'open',b.source,now());
        db.prepare('INSERT INTO report_imports(owner_id,project_id,source,label,asset_count,finding_count,vulnerability_count,created_at) VALUES(?,?,?,?,?,?,?,?)').run(ownerId,p.id,b.source,clean(b.label||b.source,90),parsed.assets.length,parsed.findings.length,parsed.vulnerabilities.length,now());
        audit('report.imported',`${b.source} → ${p.name}; ${parsed.assets.length} assets, ${parsed.findings.length} findings, ${parsed.vulnerabilities.length} vulnerabilities`,ownerId);
        db.exec('COMMIT');
      }catch(e){db.exec('ROLLBACK');throw e;}
      send(res,200,{ok:true,source:b.source,assets:parsed.assets.length,findings:parsed.findings.length,vulnerabilities:parsed.vulnerabilities.length});return true;
    }
    if(req.method==='GET'&&pathname==='/api/vulnerabilities.csv'){
      const rows=db.prepare('SELECT external_id,title,severity,package_name,installed,fixed,target,status,source,created_at FROM vulnerabilities WHERE owner_id=? ORDER BY id DESC LIMIT 3000').all(ownerId);
      const columns=['external_id','title','severity','package_name','installed','fixed','target','status','source','created_at'];
      const csv=v=>{const s=String(v??'');const escaped=/^\s*[=+\-@\t\r]/.test(s)?"'"+s:s;return '"'+escaped.replaceAll('"','""')+'"'};
      res.writeHead(200,{'Content-Type':'text/csv; charset=utf-8','Content-Disposition':'attachment; filename="cscc-vulnerabilities.csv"','Cache-Control':'no-store'});
      res.end([columns.join(','),...rows.map(r=>columns.map(c=>csv(r[c])).join(','))].join('\r\n'));return true;
    }
    return false;
  }
  return {handle,defaultProject,ownedProject,workspace};
}
