import assert from 'node:assert/strict';
import {execFileSync} from 'node:child_process';
import test from 'node:test';
import {build} from 'esbuild';
const compiled = await build({entryPoints:['src/capabilities.ts'],bundle:true,format:'esm',write:false});
const {readTimingFormConstraints,checkTimingSize,readEnumChoices,readTimingChoices,readContractLimits,checkContractCount,readOperationChoices,emptyOperationDelays,readTimingLimits,timingNumber,timingInput} = await import(`data:text/javascript;base64,${Buffer.from(compiled.outputFiles[0].text).toString('base64')}`);
function schemas() {
  const integer = {type:'integer',minimum:0,maximum:7};
  return {ContainmentTiming:{properties:{tick_seconds:{type:'number',exclusiveMinimum:0,maximum:2.5},horizon_ticks:integer,observation_lag_ticks:integer,max_belief_states:integer}},RecoveryTiming:{properties:{deadline_ticks:integer,sessions_valid_through_tick:integer}},DelayInterval:{properties:{min_ticks:integer,max_ticks:integer}}};
}
test('changed server limits drive attributes and submission validation',()=>{
  const limits=readTimingLimits(schemas()), key='ContainmentTiming.horizon_ticks';
  assert.deepEqual(timingInput(limits,key),{min:0,max:7,step:1,disabled:false});
  assert.equal(timingNumber(limits,key,'Horizon','7'),7);
  for(const raw of ['8','-1','1.5','',' ','Infinity','NaN']) assert.throws(()=>timingNumber(limits,key,'Horizon',raw));
});
test('exclusive lower bound allows fractions but rejects zero',()=>{
  const limits=readTimingLimits(schemas()),key='ContainmentTiming.tick_seconds';
  for(const raw of ['0.01','2.5']) assert.equal(timingNumber(limits,key,'Tick',raw),Number(raw));
  for(const raw of ['0','-0.01','2.51']) assert.throws(()=>timingNumber(limits,key,'Tick',raw));
});
test('missing or malformed timing metadata fails closed',()=>{
  for(const data of [undefined,{}, {ContainmentTiming:{properties:{}}}]) assert.throws(()=>readTimingLimits(data));
  for(const patch of [{maximum:NaN},{minimum:8},{type:'string'},{maximum:1.5},{exclusiveMinimum:0}]) {
    const data=schemas(); data.DelayInterval.properties.min_ticks={...data.DelayInterval.properties.min_ticks,...patch};
    assert.throws(()=>readTimingLimits(data));
  }
  assert.equal(timingInput(undefined,'DelayInterval.min_ticks').disabled,true);
  assert.throws(()=>timingNumber(undefined,'DelayInterval.min_ticks','Delay','1'));
});

function operationSchemas(containment, recovery) {
  return Object.fromEntries([['ContainmentTiming', containment], ['RecoveryTiming', recovery]].map(([name, values]) =>
    [name, {properties: {operation_delays: {propertyNames: {enum: values}}}}]));
}
test('operation choices follow server additions, removal and order with blank delay declarations', () => {
  const data = operationSchemas(['kms:EnableKey', 'example:NewOperation'], ['application:Validate']);
  const choices = readOperationChoices(data);
  assert.deepEqual(choices, {containment: ['kms:EnableKey', 'example:NewOperation'], recovery: ['application:Validate']});
  const delays = emptyOperationDelays(choices.containment);
  assert.deepEqual(delays, {'kms:EnableKey': {min: '', max: ''}, 'example:NewOperation': {min: '', max: ''}});
  delays['kms:EnableKey'].min = '2';
  assert.equal(delays['example:NewOperation'].min, '');
  data.ContainmentTiming.properties.operation_delays.propertyNames.enum.push('example:Later');
  assert.equal(choices.containment.length, 2);
});
test('operation metadata cannot fall back to embedded lists', () => {
  for (const values of [undefined, [], 'kms:EnableKey', [null], [''], ['invalid'], ['kms:EnableKey','kms:EnableKey']]) {
    assert.throws(() => readOperationChoices(operationSchemas(values, ['application:Validate'])));
    assert.throws(() => readOperationChoices(operationSchemas(['kms:EnableKey'], values)));
  }
  assert.throws(() => readOperationChoices(undefined));
});

const realSchemas = JSON.parse(execFileSync('.venv/bin/python', ['-c', 'import json; from backend.app.capabilities import catalog; print(json.dumps(catalog()["input_schemas"]))'], {cwd: '..', encoding: 'utf8'}));
test('actual API schemas supply complete contract and timing capabilities', () => {
  assert.ok(readTimingLimits(realSchemas));
  assert.ok(readOperationChoices(realSchemas));
  const choices = readTimingChoices(realSchemas);
  assert.ok(choices.recoveryObservations.includes('restore_jobs'));
  assert.ok(choices.recoveryObservations.includes('keys'));
  assert.deepEqual(choices.restoreOutcomes, ['COMPLETED','FAILED','ABORTED']);
  const limits = readContractLimits(realSchemas);
  assert.equal(limits.lists.backup_ids.maxItems, realSchemas.ContractBody.properties.backup_ids.maxItems);
  checkContractCount(limits, 'backup_ids', limits.lists.backup_ids.maxItems);
  assert.throws(() => checkContractCount(limits, 'backup_ids', limits.lists.backup_ids.maxItems + 1));
  assert.throws(() => checkContractCount(limits, 'backup_ids', 0));
  for (const key of ['rto', 'measured', 'repair']) assert.throws(() => timingNumber(limits.numeric, key, key, '0'));
  assert.equal(timingNumber(limits.numeric, 'rpo', 'RPO', '0'), 0);
  assert.throws(() => timingNumber(limits.numeric, 'rpo', 'RPO', '1.5'));
  assert.equal(timingNumber(limits.numeric, 'measured', 'Measured', '0.0000001'), 0.0000001);
});
test('malformed contract and enum metadata cannot invent defaults', () => {
  assert.throws(() => readContractLimits({}));
  const changed = structuredClone(realSchemas);
  delete changed.ContractBody.properties.backup_ids.maxItems;
  assert.throws(() => readContractLimits(changed));
  for (const value of [undefined, {enum: []}, {enum: ['a','a']}, {enum: [42]}]) assert.throws(() => readEnumChoices(value));
});

test('timing form list sizes, text bounds and safety choices follow server changes', () => {
  const changed = structuredClone(realSchemas);
  changed.ContainmentTiming.properties.initial_attacker_role_arns.maxItems = 2;
  changed.RecoveryTiming.properties.assumptions_reference.maxLength = 5;
  changed.ContainmentTiming.properties.recovery_containment.default = 'strategy_specific';
  const limits = readTimingFormConstraints(changed);
  assert.equal(limits.safety.default, 'strategy_specific');
  checkTimingSize(limits, 'lists', 'ContainmentTiming.initial_attacker_role_arns', 2);
  assert.throws(() => checkTimingSize(limits, 'lists', 'ContainmentTiming.initial_attacker_role_arns', 3));
  assert.throws(() => checkTimingSize(limits, 'text', 'RecoveryTiming', 6));
  assert.throws(() => readTimingFormConstraints({}));
  changed.RecoveryTiming.properties.assumptions_reference.maxLength = -1;
  assert.throws(() => readTimingFormConstraints(changed));
});
