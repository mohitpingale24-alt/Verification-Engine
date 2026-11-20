import assert from 'node:assert/strict';
import { test, after } from 'node:test';
import { build } from 'esbuild';
import { mkdtemp, writeFile, rm } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { createRequire } from 'node:module';
const compiled=await build({stdin:{contents:`import React from 'react'; import {renderToStaticMarkup} from 'react-dom/server'; import View from './src/PolicyRecheck'; export {parseRecheckInputs} from './src/PolicyRecheck'; export {modelChanges} from './src/ModelChanges'; export {editModelField} from './src/ModelEditor'; export const render=()=>renderToStaticMarkup(React.createElement(View,{analysisId:'test'}));`,resolveDir:process.cwd(),loader:'tsx'},bundle:true,platform:'node',format:'cjs',write:false});
const dir=await mkdtemp(join(tmpdir(),'recheck-'));after(()=>rm(dir,{recursive:true,force:true}));
await writeFile(join(dir,'compiled.cjs'),compiled.outputFiles[0].text);
const {parseRecheckInputs,render,modelChanges,editModelField}=createRequire(import.meta.url)(join(dir,'compiled.cjs'));
test('only three object-shaped inputs are submitted',()=>{
 assert.deepEqual(parseRecheckInputs('{"snapshot":{},"contract":{},"bounds":{}}'),{snapshot:{},contract:{},bounds:{}});
 for(const input of ['null','[]','{}','{"snapshot":[],"contract":{},"bounds":{}}','{"snapshot":{},"contract":{},"bounds":{},"verified":true}']) assert.throws(()=>parseRecheckInputs(input));
});
test('initial view distinguishes hypothetical review',()=>{
 const html=render();assert.match(html,/hypothetical review/);assert.match(html,/does not refresh evidence/);assert.match(html,/has not demonstrated a speed advantage/);assert.doesNotMatch(html,/Download recheck result/);
});

test('change preview keeps additions, removals and escaped field paths',()=>{
 const changes=modelChanges({'a/b':{old:1},same:[1,2]},{'a/b':{next:2},same:[1,3]});
 assert.deepEqual(changes.map(c=>[c.path,c.kind]),[['/a~1b/old','Removed'],['/a~1b/next','Added'],['/same/1','Changed']]);
 assert.deepEqual(modelChanges({a:1},{a:1}),[]);
 assert.equal(modelChanges({value:null},{value:false})[0].after,false);
});

test('guided edits preserve unrelated facts and reject missing fields',()=>{
 const input=JSON.stringify({snapshot:{resources:[{properties:{state:'Enabled',other:42}}]},contract:{name:'Original'}});
 const changed=JSON.parse(editModelField(input,['snapshot','resources','0','properties','state'],'Disabled'));
 assert.equal(changed.snapshot.resources[0].properties.state,'Disabled');
 assert.equal(changed.snapshot.resources[0].properties.other,42);
 assert.equal(changed.contract.name,'Original');
 assert.throws(()=>editModelField(input,['snapshot','missing','state'],'Deleted'));
});
