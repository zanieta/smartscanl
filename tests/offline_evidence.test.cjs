// Run with node --test tests/offline_evidence.test.cjs. No application or network needed.
const test=require('node:test'), assert=require('node:assert/strict');
global.window={};
for(const file of ['exposure','contract','integrity']) require('../static/'+file+'-review.js');
const file=obj=>({size:100,text:async()=>JSON.stringify(obj)});
const url='https://example.invalid/';
test('release baseline separates a reviewed vendor update, unexpected file and indicator',async()=>{
    const trusted={path:'vendor.php',sha256:'a'.repeat(64)}, indicator='b'.repeat(64);
    const items=[];
    const counts=await window.Security360Integrity(file({release:'deploy-2',expected:[trusted],
        current:[trusted,{path:'unknown.php',sha256:'c'.repeat(64)},{path:'sample.txt',sha256:indicator}],
        known_malicious_sha256:[indicator]}),(path,reason)=>items.push({path,reason}));
    assert.equal(counts.known_digest_matches,1);
    assert.equal(counts.script_differences,1);
    assert.deepEqual(items,[{path:'unknown.php',reason:'added since release'},
                            {path:'sample.txt',reason:'indicator match: verify source'}]);
    assert.ok(!JSON.stringify(counts).includes('unknown.php'));
});
function response(name,mimeType,text,extras={}) {
    return {request:{url:url+name,method:'GET',headers:[],cookies:[]},
        response:{status:200,content:{mimeType,text,...extras}}};
}
test('markers require matching response evidence; binary captures are not decoded',()=>{
    const entries=[response('export.sql','text/plain','-- PostgreSQL database dump'),
        response('files/','text/html','<title>Index of /files</title><h1>Index of /files</h1>'),
        response('.env','text/plain','KEY_ONE=example\nKEY_TWO=example',{encoding:'base64'}),
        response('about','text/plain','No archive here')];
    assert.deepEqual(window.Security360Exposure.review({log:{entries}},url),{
        skipped:0,blocked:0,name_only:1,config_body:0,database_body:1,listing_body:1,other:1});
});
test('authorization, query strings and missing eligibility metadata are not eligible',()=>{
    const entries=Array.from({length:4},()=>response('.env','text/plain','KEY_ONE=example\nKEY_TWO=example'));
    entries[0].request.headers=[{name:'Authorization',value:'example'}];
    entries[1].request.queryString=[{name:'key',value:'example'}];
    delete entries[2].request.cookies;
    entries[3].response.status=403;
    const counts=window.Security360Exposure.review({log:{entries}},url);
    assert.equal(counts.skipped,3); assert.equal(counts.blocked,1); assert.equal(counts.config_body,0);
});
test('key-shaped capture evidence requires matching delimiters and never returns captured bytes',()=>{
    const marker='-----BEGIN PRIVATE KEY-----\n'+'A'.repeat(48)+'\n-----END PRIVATE KEY-----';
    const entries=[response('download','text/plain',marker),response('help','text/plain',marker.replace('END PRIVATE','END PUBLIC'))];
    const counts=window.Security360Exposure.review({log:{entries}},url);
    assert.equal(counts.private_key_marker,1); assert.equal(counts.other,1);
    assert.ok(!JSON.stringify(counts).includes('AAAA'));
});
test('API declarations distinguish missing, inherited, explicit anonymous and invalid security',async()=>{
    const paths={'/a':{get:{},post:{security:[]},patch:{security:'bad'}}};
    const review=await window.Security360Contract(file({openapi:'3.0.3',paths}));
    assert.equal(review.unspecified,1); assert.equal(review.anonymous_allowed,1); assert.equal(review.unknown,1);
    const inherited=await window.Security360Contract(file({openapi:'3.0.3',security:[{key:[]}],paths,
        components:{securitySchemes:{key:{type:'apiKey',in:'header',name:'X-Example'}}}}));
    assert.equal(inherited.auth_declared,1);
    await assert.rejects(window.Security360Contract(file({openapi:'2',paths})));
});
test('undefined or unsupported security schemes are not counted as recognized authentication',async()=>{
    const spec={openapi:'3.1.0',paths:{'/one':{get:{security:[{missing:[]}]},post:{security:[{}, {bad:[]}]},
        put:{security:[{alias:[]}]},patch:{security:[{bad:[]}]},delete:{$ref:'external.invalid'}}},
        components:{securitySchemes:{bad:{type:'http'},alias:{$ref:'#/components/securitySchemes/auth'},auth:{type:'http',scheme:'bearer'}}}};
    const r=await window.Security360Contract(file(spec));
    assert.deepEqual([r.auth_declared,r.anonymous_allowed,r.unknown,r.unspecified],[1,1,3,0]);
    await assert.rejects(window.Security360Contract(file({...spec,openapi:['3.1.0']})));
});
test('bad manifests rejected, missing files not classified as changed scripts',async()=>{
    const expected=[{path:'sample.php',sha256:'a'.repeat(64)}];
    const compare=current=>window.Security360Integrity(file({expected,current}));
    assert.equal((await compare([])).missing,1);
    assert.equal((await compare(expected)).script_differences,0);
    await assert.rejects(compare([...expected,...expected]));
    await assert.rejects(compare([{path:'../sample.php',sha256:'a'.repeat(64)}]));
    await assert.rejects(compare([{path:'sample.php',sha256:'invalid'}]));
});

test('API component review follows bounded local definitions and counts each operation',async()=>{
    const ref=(g,k)=>({$ref:'#/components/'+g+'/'+k});
    const endpoint={post:{requestBody:ref('requestBodies','First')}};
    const spec={openapi:'3.1.1',components:{pathItems:{Upload:endpoint},requestBodies:{
        First:ref('requestBodies','Final'),Final:{content:{'multipart/form-data':{}}}}},
        paths:{'/one':ref('pathItems','Upload'),'/two':ref('pathItems','Upload')}};
    const run=()=>window.Security360Contract(file(spec));
    let r=await run();
    assert.deepEqual([r.multipart,r.unresolved_bodies,r.unspecified],[2,0,2]);
    spec.components.requestBodies.Final=ref('requestBodies','First');
    r=await run();
    assert.deepEqual([r.multipart,r.unresolved_bodies],[0,2]);
    spec.openapi='3.0.3';
    assert.equal((await run()).unresolved_paths,2);
    spec.paths={'/inline':endpoint};
    spec.components.requestBodies.Final={content:{'application/json':{}}};
    r=await run();
    assert.deepEqual([r.multipart,r.unresolved_bodies],[0,0]);
});

test('invalid references, siblings, inherited keys and overlong chains cannot assert upload coverage',async()=>{
    const ref=k=>({$ref:'#/components/requestBodies/'+k});
    const bodies={last:{content:{'multipart/form-data':{}}}};
    for(let i=8;i>=0;i--) bodies['r'+i]=ref(i===8?'last':'r'+(i+1));
    const inputs=[ref('r0'),ref('constructor'),ref('missing'),{$ref:'https://outside.invalid/body'},
        {...ref('last'),content:{}},{$ref:'#/components/pathItems/last'},{content:{'multipart/form-data':null}}];
    const paths=Object.fromEntries(inputs.map((requestBody,i)=>['/'+i,{post:{requestBody}}]));
    const result=await window.Security360Contract(file({openapi:'3.1.0',paths,components:{requestBodies:bodies}}));
    assert.equal(result.unresolved_bodies,inputs.length);
    assert.equal(result.multipart,0);
});
test('indicator checks count current files including unchanged ones, without transmitting digests',async()=>{
    const hash='a'.repeat(64), expected=[{path:'sample.php',sha256:hash}];
    const review=hashes=>window.Security360Integrity(file({expected,current:expected,known_malicious_sha256:hashes}));
    const result=await review([hash.toUpperCase(),hash]);
    assert.equal(result.known_digest_matches,1);
    assert.ok(!JSON.stringify(result).includes(hash));
    assert.equal((await review(['b'.repeat(64)])).known_digest_matches,0);
    await assert.rejects(review([]));
});
