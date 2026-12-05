const fs=require('node:fs/promises');
const path=require('node:path');
const ops=require(path.resolve('scripts/qualify_operational_ui.cjs'));

ops.qualify=async ({page,address,output})=>{
  async function click(responsePath, button, allowed) {
    const pending=page.waitForResponse(r=>r.url().includes(responsePath)&&r.request().method()==='POST');
    await button.click();
    const response=await pending;
    const data=await response.json();
    if(!allowed.includes(response.status())) throw Error(response.status()+' '+JSON.stringify(data));
    return data;
  }
  async function visit(route,title){
    await page.goto(address+'/#/'+route);
    await page.getByRole('heading',{name:title,exact:true}).waitFor();
  }
  const button=(name,root=page)=>root.getByRole('button',{name,exact:true});
  await visit('lab','Resilience Lab');
  const manifest=await click('/api/lab/manifest/approve',button('Approve manifest revision'),[200]);
  await page.getByRole('checkbox',{name:/I authorize failure/}).check();
  await page.getByRole('checkbox',{name:/Also apply read-only/}).check();
  const job=await click('/api/jobs/local-lab',button('Launch exercise'),[202]);
  let done;
  for(let i=0;i<180;i++){
    done=await (await page.request.get(address+'/api/jobs/'+job.id)).json();
    if(!['queued','running'].includes(done.status))break;
    await new Promise(resolve=>setTimeout(resolve,300));
  }
  if(done?.status!=='succeeded'||!done.result_id)throw Error('Exercise did not finish '+JSON.stringify(done));
  const source=await (await page.request.get(address+'/api/lab/runs/'+done.result_id+'/export')).json();
  const selection=source.report.runs.at(-1).software_selection;
  if(selection?.status!=='selected'||!selection.service_validation?.image_id||!selection.service_validation?.passed)
    throw Error('No genuine policy-qualified recovery pair');
  await fs.writeFile(path.join(output,'source-lab.json'),JSON.stringify(source,null,2));
  await visit('recovery','Recovery Selection');
  await page.getByLabel('Lab exercise').selectOption(done.result_id);
  const pair=page.locator('.coverage-item').filter({hasText:selection.selected.release+' @ '+selection.selected.point}).filter({hasText:/Eligible/i}).first();
  await button('Select',pair).click();
  const chosen=await click('/api/recovery-selections',button('Select alternative',page.getByRole('dialog')),[201]);
  const selections=page.locator('section').filter({has:page.getByRole('heading',{name:'Recorded selections',exact:true})});
  const selectionRow=selections.getByRole('row').filter({hasText:chosen.alternative_id});
  const approved=await click('/api/recovery-selections/'+chosen.id+'/approve',button('Approve',selectionRow),[200]);
  if(approved.status!=='approved')throw Error('Selection approval failed');
  await button('Executions',selectionRow).click();
  const base='/api/recovery-selections/'+chosen.id+'/executions';
  const evaluated=await click(base+'/evaluate',button('Evaluate'),[201]);
  const executions=page.locator('section').filter({has:page.getByRole('heading',{name:'Recovery executions',exact:true})});
  const execution=executions.getByRole('row').filter({hasText:/sqlite/i}).first();
  const executionPath=base+'/'+evaluated.id;
  await click(executionPath+'/approve',button('Approve',execution),[200]);
  const restored=await click(executionPath+'/restore',button('Restore',execution),[200]);
  if(restored.status!=='succeeded')throw Error('Restore failed '+restored.status);
  const validated=await click(executionPath+'/validate',button('Validate',execution),[200]);
  if(validated.validation?.passed!==true||validated.validation.bundle_check.status!=='verified')
    throw Error('Validate failed '+JSON.stringify(validated.validation));
  const exported=await (await page.request.get(address+executionPath+'/export')).json();
  const run=exported.detail.lab_report.runs.at(-1);
  if(!run.software_selection.service_validation?.transaction?.created)throw Error('No persisted HTTP transaction');
  await fs.writeFile(path.join(output,'validated-execution.json'),JSON.stringify(exported,null,2));
  await fs.writeFile(path.join(output,'validated-lab-bundle.json'),JSON.stringify({
    report:exported.detail.lab_report,sha256:exported.detail.lab_bundle_sha256
  },null,2));
  await fs.writeFile(path.join(output,'workflow.json'),JSON.stringify({
    manifest,source:done.result_id,selection:chosen.id,execution:evaluated.id,alternative:chosen.alternative_id,
    result:restored.status,validation:validated.validation,status:{evaluate:201,approve:200,restore:200,validate:200},
    measured_recovery_seconds:run.measured_recovery_seconds,lost_order_ids:run.lost_order_ids,
    transaction:run.software_selection.service_validation.transaction
  },null,2));
  await page.screenshot({path:path.join(output,'validate-success.png')});
};
