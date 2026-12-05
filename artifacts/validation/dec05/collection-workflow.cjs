const path=require('node:path');
const fs=require('node:fs/promises');
const os=require('node:os');
const ops=require(path.resolve('scripts/qualify_operational_ui.cjs'));
ops.qualify=async ({page,address,output})=>{
  const report={};
  const session=await (await page.request.get(address+'/api/auth/session')).json();
  const headers={'X-CSRF-Token':session.csrf_token};
  async function request(method,endpoint,data){
    const response=await page.request.fetch(address+'/api'+endpoint,{method,headers,data});
    if(!response.ok()) throw Error(method+' '+endpoint+': '+response.status()+' '+await response.text());
    return response.json();
  }
  async function wait(fetch,condition){
    for(let attempt=0;attempt<160;attempt++){
      const value=await fetch();
      if(condition(value))return value;
      await new Promise(resolve=>setTimeout(resolve,500));
    }
    throw Error('Worker did not publish the expected evidence');
  }
  const owned=await fs.mkdtemp(path.join(output,'owned-source-'));
  try {
    const target=path.join(owned,'requirements.txt');
    await fs.writeFile(target,'requests==2.28.0\n');
    const root=await request('POST','/collection-roots',{path:owned});
    const source=await request('POST','/data-sources',{kind:'local_directory',name:'Disposable scan qualification',path:owned});
    report.root=root.id;
    report.source=source.id;
    let job=await request('POST','/data-sources/'+source.id+'/sync');
    job=await wait(()=>request('GET','/jobs/'+job.id),j=>j.status==='succeeded'||j.status==='failed');
    if(job.status!=='succeeded')throw Error(JSON.stringify(job));
    const rows=await request('GET','/data-sources/'+source.id+'/runs');
    const run=rows.items[0];
    report.inventory=run.inventory_id;
    await page.goto(address+'/#/twin');
    await page.getByRole('heading',{name:'Digital Twin',exact:true}).waitFor();
    await page.screenshot({path:path.join(output,'observed-twin.png')});
    let scan=await request('POST','/sbom-scans',{source_id:source.id,target:owned,offline:false});
    scan=await wait(()=>request('GET','/sbom-scans/'+scan.id),s=>['completed','unknown','failed'].includes(s.status));
    report.scan={id:scan.id,status:scan.status,tool:scan.tool,count:scan.finding_count};
    if(scan.status!=='completed'||!scan.finding_count)throw Error('No observed findings: '+JSON.stringify(report.scan));
    const finds=await request('GET','/vulnerabilities');
    const finding=finds.items.find(item=>item.scan_id===scan.id);
    if(!finding)throw Error('No published finding for scan');
    const incident=await request('POST','/vulnerabilities/'+finding.id+'/incidents',{severity:'medium'});
    report.finding={id:finding.id,advisory:finding.advisory_id};
    report.incident=incident.id;
    await page.goto(address+'/#/incidents');
    await page.getByRole('heading',{name:'Incidents',exact:true}).waitFor();
    await page.getByText(incident.title,{exact:true}).first().waitFor();
    await page.getByLabel('Change status for '+incident.title).selectOption('investigating');
    await page.reload();
    await page.getByLabel('Change status for '+incident.title).waitFor();
    report.incident_status=await page.getByLabel('Change status for '+incident.title).inputValue();
    if(report.incident_status!=='investigating')throw Error('Incident transition did not persist');
    await page.screenshot({path:path.join(output,'investigation.png')});
    await fs.writeFile(target,'requests==2.32.5\n');
    job=await request('POST','/data-sources/'+source.id+'/sync');
    job=await wait(()=>request('GET','/jobs/'+job.id),j=>j.status==='succeeded'||j.status==='failed');
    const drift=(await request('GET','/data-sources/'+source.id+'/runs')).items[0];
    if(job.status!=='succeeded'||!drift.changed_count)throw Error('Drift not recorded');
    report.drift={id:drift.id,changed:drift.changed_count};
  }finally{
    await fs.writeFile(path.join(output,'collection-workflow.json'),JSON.stringify(report,null,2));
    await fs.rm(owned,{recursive:true,force:true});
  }
};
