// Run with Playwright available on NODE_PATH and a local Chromium executable.
const { chromium } = require('playwright');
const fs = require('node:fs/promises');
const { spawn } = require('node:child_process');
const { once } = require('node:events');
const path = require('node:path');
const os = require('node:os');
const crypto = require('node:crypto');
const { setTimeout: delay } = require('node:timers/promises');

async function run(profile) {
  const root = path.resolve(__dirname, '..');
  const owned = await fs.mkdtemp(path.join(os.tmpdir(), 'payments-browser-'));
  const inputs = path.join(root,'artifacts/validation');
  const output = process.env.CSX_BROWSER_RESULTS || inputs;
  await fs.mkdir(output, {recursive:true});
  let backend, browser;
  try {
    let store = process.env.CSX_APPROVED_ADVISORY_DIR || path.join(inputs,'payments-grype-20261129');
    if (!['real','image','operations'].includes(profile)) {
      store = path.join(owned,'fixture-advisories');
      await fs.mkdir(store);
      const pins = JSON.parse(await fs.readFile(path.join(root,'backend/app/lab/trust/payments-v1.json')));
      const bytes = Buffer.from(JSON.stringify({descriptor:{name:'grype'},matches:[]}));
      const id = pins['2.0'].sha256;
      await fs.writeFile(path.join(store,id+'.grype.json'), bytes);
      await fs.writeFile(path.join(store,'index.json'), JSON.stringify({[id]:{
        qualification_control:true,report_sha256:crypto.createHash('sha256').update(bytes).digest('hex'),
        covered_components:['cpython','sqlite'],db_version:'qualification-fixture',
        db_built_at: new Date(Date.now() - (profile === 'stale' ? 172800000 : 0)).toISOString()}}));
    }
    const probe=require('node:net').createServer();
    probe.listen(0,'127.0.0.1'); await once(probe,'listening');
    const port=probe.address().port;
    await new Promise(resolve=>probe.close(resolve));
    backend = spawn(path.join(root,'.venv/bin/python'), ['-m','uvicorn','backend.app.main:app','--host','127.0.0.1','--port',String(port)], {
      cwd:root,env:{...process.env,CSX_COLLECTION_ROOTS:path.resolve(store),CSX_LOCAL_POSTGRES_LAB:'true',CSX_DATABASE_URL:'sqlite:///'+path.join(owned,'workspace.db'),CSX_DATA_DIR:owned,
        CSX_PAYMENTS_IMAGE_EVIDENCE:profile==='image'?(process.env.CSX_PAYMENTS_IMAGE_EVIDENCE || inputs):'',CSX_LAB_QUALIFICATION_CONTROLS:['real','image'].includes(profile)?'0':'1',CSX_ALLOWED_ORIGINS:'http://127.0.0.1:'+port,CSX_APPROVED_ADVISORY_DIR:store,CSX_CLOUD_ACCESS_ENABLED:'false',CSX_FRONTEND_DIST:path.join(root,'frontend/dist')},
      stdio:['ignore','ignore','pipe']});
    let address;
    let startup='';
    backend.stderr.on('data',chunk=>{startup+=chunk;address=startup.match(/Uvicorn running on (http:\/\/127\.0\.0\.1:\d+)/)?.[1]});
    for(let i=0;!address && i<150 && backend.exitCode===null;i++) await delay(100);
    if(!address) throw Error('Test server startup failed');
    browser=await chromium.launch({executablePath:process.env.CHROMIUM_EXECUTABLE,headless:true});
    const page=await browser.newPage({viewport:{width:1440,height:1000}});
    const password=crypto.randomBytes(24).toString('hex');
    const setup=await page.request.post(address+'/api/auth/setup',{data:{name:'Qualification',email:'qa@example.test',password}});
    if(setup.status() !== 201) throw Error('Disposable workspace setup failed');
    if(profile==='operations') {
      try {
        await require('./qualify_operational_ui.cjs').qualify({page,address,output,store});
      } catch(error) {
        await page.screenshot({path:path.join(output,'workflow-error.png')});
        console.error(await page.getByRole('alert').allTextContents());
        throw error;
      }
      return;
    }
    await page.goto(address+'/#/lab');
    if(profile!=='unapproved'){
      await page.getByRole('button',{name:'Approve manifest revision'}).click();
      await page.getByText('Manifest approval recorded').waitFor();
    }
    if(profile==='corrupt' || profile==='wrong-data')
      await page.getByLabel('Failure scenario').selectOption(profile==='corrupt'?'backup_integrity_failure':'wrong_business_data');
    await page.getByRole('checkbox',{name:/I authorize failure/}).check();
    await page.getByRole('checkbox',{name:/Also apply read-only/}).check();
    await page.getByRole('button',{name:'Launch exercise',exact:true}).click();
    await page.getByRole('button',{name:'View result'}).click({timeout:30000});
    const heading=page.getByRole('heading',{name:'Software recovery selection'}).last();
    await heading.waitFor();
    const exportLink=page.getByRole('link',{name:'Export',exact:true});
    const evidence=await (await page.request.get(await exportLink.getAttribute('href').then(p=>new URL(p,address).href))).json();
    const selection=evidence.report.runs.at(-1).software_selection;
    const expected={image:'selected',real:'no_eligible_path',stale:'inconclusive',positive:'selected',unapproved:'inconclusive',corrupt:'selected','wrong-data':'selected'}[profile];
    if(selection.status!==expected || selection.pairs.length!==6 || evidence.independent_check.status!=='verified')
      throw Error('Unexpected decision or replay: '+JSON.stringify([selection.status,evidence.independent_check]));
    if(profile==='corrupt' && (selection.selected.point!=='archive' || !selection.service_validation?.passed)) throw Error('Corrupt backup fallback failed');
    if(profile==='wrong-data' && selection.service_validation?.passed!==false) throw Error('Business validation failed to detect tampering');
    if(['image','positive'].includes(profile) && !selection.service_validation?.transaction?.created) throw Error('Missing HTTP transaction');
    if(profile==='image' && (!selection.service_validation?.passed || !selection.service_validation.image_id)) throw Error('Image recovery failed: '+JSON.stringify(selection.service_validation));
    await heading.scrollIntoViewIfNeeded();
    await page.screenshot({path:path.join(output,'payments-browser-'+profile+'.png')});
    await fs.writeFile(path.join(output,'payments-browser-'+profile+'.json'),JSON.stringify(evidence,null,2));
    console.log(profile,selection.status,selection.service_validation?.passed);
    if(profile==='image'){
      await page.goto(address+'/#/recovery');
      await page.getByRole('heading',{name:'Recovery Selection',exact:true}).waitFor();
      await page.getByLabel('Lab exercise').locator('option[value]:not([value=""])').first().waitFor({state:'attached'});
      await page.getByLabel('Lab exercise').selectOption({index:1});
      await page.getByRole('button',{name:'Select',exact:true}).first().waitFor();
      await page.screenshot({path:path.join(output,'recorded-selection.png')});
      const failures=[];
      page.on('pageerror',error=>failures.push(error.message));
      const links=await page.locator('.sidebar nav a').evaluateAll(items=>items.map(item=>item.getAttribute('href')));
      const pages=[];
      for(const href of links){
        await page.locator('.sidebar nav a').and(page.locator('[href="'+href+'"]')).click();
        await page.locator('[aria-current="page"][href="'+href+'"]').waitFor();
        const title=await page.locator('main h1').innerText();
        pages.push({href,title});
      }
      if(!pages.length || failures.length) throw Error(JSON.stringify(failures));
      await fs.writeFile(path.join(output,'navigation.json'),JSON.stringify(pages,null,2));
    }
  } finally {
    if(browser) await browser.close();
    if(backend && backend.exitCode===null){const ended=once(backend,'exit');backend.kill('SIGTERM');await ended;}
    await fs.rm(owned,{recursive:true,force:true});
  }
}
(async()=>{for(const profile of (process.argv[2]==='operations'?['operations']:['image','unapproved','corrupt','wrong-data','real','stale','positive']))await run(profile)})().catch(e=>{console.error(e);process.exitCode=1});
