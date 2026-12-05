const fs=require('node:fs/promises');
const path=require('node:path');
const ops=require(path.resolve('scripts/qualify_operational_ui.cjs'));
ops.qualify=async ({page,address,output})=>{
  const report={routes:[],demos:[],errors:[],accessibility:[]};
  const axeUrl=address+'/assets/qualification-axe.min.js';
  if(process.env.ERI_AXE_SCRIPT) await page.route(axeUrl,route=>route.fulfill({
    path:process.env.ERI_AXE_SCRIPT,contentType:'application/javascript'}));
  page.on('pageerror',e=>report.errors.push(e.message));
  const write=()=>fs.writeFile(path.join(output,'acceptance.json'),JSON.stringify(report,null,2));
  try {
    await page.goto(address+'/#/overview');
    await page.locator('main h1').waitFor();
    await page.keyboard.press('Tab');
    const skip=page.getByRole('link',{name:'Skip to workspace'});
    if(!await skip.evaluate(e=>document.activeElement===e)) throw Error('Keyboard skip link missing');
    await page.keyboard.press('Enter');
    if(!await page.locator('main').evaluate(e=>document.activeElement===e)) throw Error('Skip destination did not receive focus');
    await page.setViewportSize({width:1440,height:950});
    for(const [file,expected] of [['demo-inventory-complete.json','violation_found'],['demo-inventory-safe-complete.json','holds_within_bounds'],['demo-inventory-shared-role-complete.json','violation_found']]){
      const sample=JSON.parse(await fs.readFile(file));
      const name='Demo control · '+file;
      await page.goto(address+'/#/inventories');
      await page.getByRole('button',{name:'Import inventory',exact:true}).first().click();
      const form=page.getByRole('dialog');
      await form.getByLabel('Snapshot name').fill(name);
      await form.getByPlaceholder('Paste your inventory JSON or choose a file above.').fill(JSON.stringify(sample.payload));
      await form.getByRole('button',{name:'Validate inventory'}).click();
      await form.getByRole('button',{name:'Import inventory',exact:true}).click();
      await page.getByRole('heading',{name,exact:true}).waitFor();
      await page.getByRole('button',{name:'Define recovery contract'}).click();
      await form.getByLabel('Contract name').fill(name);
      await form.getByLabel(/^Workload/).selectOption({index:1});
      await form.getByLabel('Compromised principal').selectOption({label:'DevOpsRole'});
      await form.getByLabel(/^Recovery principal/).selectOption({label:'RecoveryRole'});
      for(const b of ['BackupA','BackupB','BackupC']) await form.getByRole('checkbox',{name:new RegExp(b)}).check();
      const keys=file.includes('-safe-') ? ['KeyY','KeyC'] : ['KeyX','KeyC'];
      for(const k of keys) await form.getByRole('checkbox',{name:new RegExp(k)}).check();
      await form.getByLabel(/^AWS restore role/).selectOption({label:'RecoveryRole'});
      for (const field of ['Network availability','Provisioning availability','Restore compatibility'])
        await form.getByLabel(field).selectOption('true');
      await form.getByLabel(/^Restore metadata/).fill(JSON.stringify({availabilityZone:'ap-south-1a'}));
      await form.getByText('Validation operations and measured repair durations',{exact:true}).click();
      const arn=sample.payload.principals.find(p=>p.name==='RecoveryRole').arn;
      const actions=sample.payload.resources.filter(r=>keys.includes(r.name)).map(r=>({
        principal_arn:arn,action:'kms:Decrypt',resource_arn:r.properties.arn || 'arn:aws:kms:ap-south-1:'+sample.payload.account_id+':key/'+r.id,
      }));
      actions.push({principal_arn:arn,action:'backup:StartRestoreJob',resource_arn:'arn:aws:backup:ap-south-1:'+sample.payload.account_id+':recovery-point:rp-c'});
      await form.getByLabel(/^Required validation actions/).fill(JSON.stringify(actions));
      await form.getByLabel(/RPO \(minutes\)/).fill('1440');
      await form.getByLabel(/Incident time/).fill(sample.payload.collected_at.slice(0,16));
      await form.getByLabel('Validation procedure').fill('Compare restored payments with the recorded demonstration ledger.');
      await form.getByRole('button',{name:'Save recovery contract'}).click();
      await page.waitForURL(/#\/contracts\/[^/]+$/);
      await page.goto(address+'/#/assessments');
      await page.getByRole('button',{name:'2.0 recoverability'}).click();
      await form.getByLabel('Recovery contract').selectOption({label:name});
      await form.getByLabel(/Attack depth/).fill('1');
      await form.getByRole('checkbox',{name:/Also search for hardening/}).check();
      const response=page.waitForResponse(r=>r.url().endsWith('/api/jobs/recoverability')&&r.request().method()==='POST');
      await form.getByRole('button',{name:'Start check'}).click();
      const job=await (await response).json();
      let saved;
      for(let n=0;n<150;n++){
        saved=await (await page.request.get(address+'/api/jobs/'+job.id)).json();
        if(!['queued','running'].includes(saved.status))break;
        await new Promise(r=>setTimeout(r,400));
      }
      if(!saved.result_id) throw Error(JSON.stringify(saved));
      const evidence=await (await page.request.get(address+'/api/analyses/'+saved.result_id)).json();
      await fs.writeFile(path.join(output,file),JSON.stringify(evidence,null,2));
      report.demos.push({file,expected,verdict:evidence.result.verdict,id:saved.result_id});
      await write();
      await page.goto(address+'/#/assessments/'+saved.result_id);
      await page.locator('main h1').waitFor();
      await page.screenshot({path:path.join(output,file+'.png')});
    }
    report.recovery=[];
    for(const adapter of ['sqlite','postgres']){
      await page.goto(address+'/#/lab');
      await page.getByLabel('Database engine').selectOption(adapter);
      await page.getByRole('checkbox',{name:/I authorize failure/}).check();
      await page.getByRole('checkbox',{name:/Also apply read-only/}).check();
      const queued=page.waitForResponse(r=>r.url().endsWith('/api/jobs/local-lab')&&r.request().method()==='POST');
      await page.getByRole('button',{name:'Launch exercise',exact:true}).click();
      const job=await (await queued).json();
      let saved;
      for(let n=0;n<240;n++){
        saved=await (await page.request.get(address+'/api/jobs/'+job.id)).json();
        if(!['queued','running'].includes(saved.status))break;
        await new Promise(r=>setTimeout(r,400));
      }
      if(!saved.result_id) throw Error(JSON.stringify(saved));
      await page.goto(address+'/#/lab/'+saved.result_id);
      const link=page.getByRole('link',{name:'Export',exact:true});
      await link.waitFor();
      const bundle=await (await page.request.get(address+await link.getAttribute('href'))).json();
      await fs.writeFile(path.join(output,adapter+'-recovery.json'),JSON.stringify(bundle,null,2));
      const result=bundle.report.runs.at(-1);
      report.recovery.push({adapter,id:saved.result_id,outcome:result.outcome,time:result.measured_recovery_seconds,
         lost:result.lost_order_ids,replay:bundle.independent_check.status});
      if(result.outcome!=='recovered'||bundle.independent_check.status!=='verified') throw Error('Recovery failed for '+adapter);
    }
    const routes=await page.locator('.sidebar nav a').evaluateAll(a=>a.map(n=>n.getAttribute('href')));
    for(const [device,width,height] of [['desktop',1440,950],['tablet',820,1000],['mobile',390,844]]){
      await page.setViewportSize({width,height});
      for(const theme of ['light','dark']){
        if(await page.locator('html').getAttribute('data-theme')!==theme)
          await page.getByRole('button',{name:'Switch to '+theme+' theme'}).click();
        for(const href of routes){
          await page.goto(address+'/'+href);
          await page.locator('.sidebar nav a[aria-current=page][href="'+href+'"]').waitFor({state:'attached'});
          const title=await page.locator('main h1').innerText();
          report.routes.push({device,theme,href,title,overflow:await page.evaluate(()=>document.documentElement.scrollWidth-innerWidth)});
          if(process.env.ERI_AXE_SCRIPT){
            if(!await page.evaluate(()=>Boolean(window.axe))) await page.addScriptTag({url:axeUrl});
            const results=await page.evaluate(async()=>window.axe.run(document,{
              runOnly:{type:'tag',values:['wcag2a','wcag2aa','wcag21a','wcag21aa']},
            }));
            report.accessibility.push({device,theme,href,violations:results.violations.map(v=>({
              id:v.id,impact:v.impact,targets:v.nodes.map(n=>n.target)})),
              manual:results.incomplete.map(v=>v.id)});
            if(device==='desktop'||href==='#/twin')
              await page.screenshot({path:path.join(output,device+'-'+theme+'-'+href.slice(2)+'.png')});
          }
        }
      }
    }
  } finally {await write();}
  if(report.routes.length!==108 || report.routes.some(r=>r.overflow>1)||report.errors.length||report.demos.some(r=>r.verdict!==r.expected)) throw Error('Acceptance discrepancy');
};
