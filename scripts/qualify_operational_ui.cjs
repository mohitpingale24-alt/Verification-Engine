// Uses only the authenticated disposable workspace created by the qualification runner.
const fs = require('node:fs/promises');
const path = require('node:path');

async function qualify({page, address, output, store}) {
  const errors = [];
  page.on('pageerror', e => errors.push(e.message));
  const observations = [];
  const visit = async route => {
    await page.goto(address+'/#/'+route);
    await page.locator('main h1').waitFor();
  };
  await visit('data-sources');
  const file = (await fs.readdir(store)).find(name => name.endsWith('.cdx.json'));
  const source = path.resolve(store, file);
  await page.getByRole('button',{name:'Add data source',exact:true}).click();
  const dialog = page.getByRole('dialog');
  await dialog.getByLabel('Kind').selectOption('sbom_import');
  await dialog.getByPlaceholder('A name for this source').fill('Payments runtime inventory');
  await dialog.getByPlaceholder('/path/to/source').fill(source);
  await dialog.getByRole('button',{name:'Add data source'}).click();
  await page.getByRole('heading',{name:'Payments runtime inventory'}).waitFor();
  await page.getByRole('button',{name:'Sync',exact:true}).click();
  const inventory = page.getByRole('link',{name:'View inventory'}).first();
  await inventory.waitFor({timeout:45000});
  observations.push({source:page.url().split('#')[1],inventory:await inventory.getAttribute('href')});
  await page.getByRole('tab',{name:/SBOM/}).click();
  await page.getByPlaceholder('/path/to/app or sbom.json').fill(source);
  await page.getByRole('button',{name:'Start scan',exact:true}).click();
  await page.getByText(/^CVE-/).first().waitFor({timeout:90000});
  observations.push({observed_advisory:await page.getByText(/^CVE-/).first().innerText()});
  await page.screenshot({path:path.join(output,'source-findings.png')});
  await visit('vulnerabilities');
  const scans = page.locator('section').filter({has:page.getByRole('heading',{name:'Collected vulnerability scans'})}).last();
  await scans.getByRole('cell',{name:/^CVE-/}).first().waitFor();
  await scans.getByRole('button',{name:'Rescan target'}).click();
  await scans.getByRole('cell',{name:'Still observed',exact:true}).first().waitFor({timeout:90000});
  await scans.getByLabel('Filter scan findings').fill('sqlite');
  await scans.getByRole('cell',{name:'sqlite',exact:true}).first().waitFor();
  observations.push({comparison:'same target rescanned',component:'sqlite',status:'Still observed'});
  await visit('activity');
  await page.getByRole('button',{name:'Investigate',exact:true}).first().click();
  await page.getByRole('button',{name:'Resolve',exact:true}).first().click();
  await page.getByRole('button',{name:'Reopen',exact:true}).first().waitFor();
  await page.reload();
  await page.getByRole('button',{name:'Reopen',exact:true}).first().waitFor();
  observations.push({incident:'resolved',retained_after_reload:true});
  await visit('inventories');
  await page.getByRole('button',{name:'Import inventory',exact:true}).first().click();
  const cloud = JSON.parse(await fs.readFile(path.join(__dirname,'../demo-inventory-safe-complete.json')));
  const form = page.getByRole('dialog');
  await form.getByLabel('Snapshot name').fill('Qualification model control');
  await form.getByPlaceholder('Paste your inventory JSON or choose a file above.').fill(JSON.stringify(cloud.payload));
  await form.getByRole('button',{name:'Validate inventory'}).click();
  await form.getByRole('button',{name:'Import inventory',exact:true}).click();
  await form.waitFor({state:'hidden'});
  await page.getByRole('heading',{name:'Qualification model control',exact:true}).waitFor();
  await visit('contracts');
  await page.getByRole('button',{name:'Create contract',exact:true}).first().click();
  await form.getByLabel('Contract name').fill('Payments recovery model control');
  await form.getByLabel('Inventory snapshot').selectOption({label:'Qualification model control · '+cloud.payload.account_id});
  await form.getByLabel(/^Workload/).selectOption({index:1});
  await form.getByLabel('Compromised principal').selectOption({label:'DevOpsRole'});
  await form.getByLabel(/^Recovery principal/).selectOption({label:'RecoveryRole'});
  await form.getByRole('checkbox',{name:/BackupA/}).check();
  await form.getByLabel(/RPO \(minutes\)/).fill('1440');
  await form.getByLabel(/Incident time/).fill(cloud.payload.collected_at.slice(0,16));
  await form.getByLabel('Validation procedure').fill('Read the restored payments and compare their total against the recorded payments ledger.');
  await form.getByRole('button',{name:'Save recovery contract'}).click();
  await form.waitFor({state:'hidden'});
  await page.waitForURL(/#\/contracts\/[^/]+$/);
  await visit('assessments');
  await page.getByRole('button',{name:'2.0 recoverability'}).click();
  await form.getByLabel(/Attack depth/).fill('1');
  const queued=page.waitForResponse(r=>r.url().endsWith('/api/jobs/recoverability') && r.request().method()==='POST');
  await form.getByRole('button',{name:'Start check'}).click();
  const job=await (await queued).json();
  let saved;
  for(let attempt=0;attempt<100;attempt++){
    saved=await (await page.request.get(address+'/api/jobs/'+job.id)).json();
    if(!['running','queued'].includes(saved.status))break;
    await new Promise(resolve=>setTimeout(resolve,300));
  }
  if(saved.status!=='succeeded')throw Error('Model check failed: '+saved.status);
  await visit('assessments/'+saved.result_id);
  await page.screenshot({path:path.join(output,'model-control.png')});
  observations.push({classification:'imported model control',assessment_id:saved.result_id});
  await visit('lab');
  await page.getByLabel('Database engine').selectOption('postgres');
  await page.getByRole('checkbox',{name:/I authorize failure/}).check();
  await page.getByRole('checkbox',{name:/Also apply read-only/}).check();
  await page.getByRole('button',{name:'Launch exercise',exact:true}).click();
  await page.getByRole('button',{name:'View result'}).first().click({timeout:90000});
  const download=page.getByRole('link',{name:'Export',exact:true});
  await download.waitFor();
  const response=await page.request.get(new URL(await download.getAttribute('href'),address).href);
  const bundle=await response.json();
  if(bundle.report.adapter!=='postgres' || bundle.report.runs.at(-1).outcome!=='recovered' ||
      bundle.independent_check.status!=='verified') throw Error('PostgreSQL recovery acceptance failed');
  await fs.writeFile(path.join(output,'postgres-browser.json'),JSON.stringify(bundle,null,2));
  const links=await page.locator('.sidebar nav a').evaluateAll(items=>items.map(item=>item.getAttribute('href')));
  for(const [device,width,height] of [['desktop',1440,1000],['tablet',820,1180],['mobile',390,844]]){
    await page.setViewportSize({width,height});
    await page.reload();
    await page.locator('main h1').waitFor();
    await page.keyboard.press('Tab');
    if(!(await page.getByRole('link',{name:'Skip to workspace'}).evaluate(e=>e===document.activeElement)))
      throw Error('Keyboard skip link unavailable on '+device);
    await page.keyboard.press('Enter');
    if(!(await page.locator('main').evaluate(e=>e===document.activeElement)))throw Error('Skip link focus failed');
    for(const theme of ['light','dark']){
      if(await page.locator('html').getAttribute('data-theme')!==theme)
        await page.getByRole('button',{name:'Switch to '+theme+' theme'}).click();
      for(const href of links){
        await visit(href.slice(2));
        await page.locator('[aria-current="page"][href="'+href+'"]').waitFor({state:'attached'});
        if(href==='#/releases') await page.getByRole('heading',{name:'Payments releases'}).waitFor();
        if(href==='#/vulnerabilities') await page.getByRole('cell',{name:/^CVE-/}).first().waitFor();
        if(href==='#/activity') await page.getByRole('button',{name:'Reopen',exact:true}).first().waitFor();
        const heading=await page.locator('main h1').innerText();
        const overflow=await page.evaluate(()=>document.documentElement.scrollWidth-window.innerWidth);
        observations.push({device,theme,href,heading,overflow});
        await page.screenshot({path:path.join(output,[device,theme,href.slice(2)].join('-')+'.png')});
      }
    }
  }
  await fs.writeFile(path.join(output,'operations.json'),JSON.stringify({observations,errors},null,2));
  if(errors.length || observations.some(o=>o.overflow>1)) throw Error('Surface qualification failed; inspect operations.json');
}
module.exports = {qualify};
