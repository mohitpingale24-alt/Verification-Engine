import assert from 'node:assert/strict';
import test from 'node:test';
import {build} from 'esbuild';
const compiled = await build({entryPoints:['src/pagination.tsx'],bundle:true,format:'esm',write:false,platform:'node'});
const {pagePath,checkedPage} = await import(`data:text/javascript;base64,${Buffer.from(compiled.outputFiles[0].text).toString('base64')}`);
test('paging keeps filters and escapes query and cursor values',()=>{
 const result = new URL(pagePath('/jobs?status=queued',' a&b%_ ', 'cursor+/='),'http://test');
 assert.equal(result.searchParams.get('status'),'queued');
 assert.equal(result.searchParams.get('q'),'a&b%_');
 assert.equal(result.searchParams.get('cursor'),'cursor+/=');
 assert.equal(result.searchParams.get('limit'),'50');
 assert.equal(new URL(pagePath('/jobs?cursor=old&q=old','',''), 'http://test').searchParams.has('cursor'),false);
});
test('missing pagination metadata is a failure rather than an empty complete result',()=>{
 for(const page of [null,{}, {items:[],has_more:false},{items:[],has_more:true,next_cursor:null},{items:[],has_more:false,next_cursor:'next'}]) assert.throws(()=>checkedPage(page));
 assert.deepEqual(checkedPage({items:[],has_more:false,next_cursor:null}),{items:[],has_more:false,next_cursor:null});
});
