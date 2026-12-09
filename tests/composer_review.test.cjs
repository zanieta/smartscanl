const test = require("node:test");
const assert = require("node:assert/strict");
const read = require("../static/composer-review.js");
const file = value => new Blob([JSON.stringify(value)]);
const {createHash, webcrypto} = require("node:crypto");
test("scheduled snapshot carries only trusted fields, distinguishes CLI and web PHP", async () => {
    const lock=file({packages:[]}), now=Math.floor(Date.now()/1000);
    const sha256=createHash("sha256").update(Buffer.from(await lock.arrayBuffer())).digest("hex");
    const payload=runtime=>file({format:"security360-composer-1",sha256,audit:{advisories:[]},
        refresh:{success:now,attempted:now,failed:true,inventory:{matched:0,missing:0,different:0,secret:"local"},
        runtime:{version:"8.3.0",at:now,sapi:runtime},private_name:"internal/app"}});
    const out=await read(lock,payload("fpm-fcgi"));
    assert.equal(out.refresh.failed,true);
    assert.ok(!JSON.stringify(out).includes("internal/app") && !JSON.stringify(out).includes("secret"));
    await assert.rejects(read(lock,payload("cli")),/Invalid web runtime/);
});
if (!globalThis.crypto) globalThis.crypto = webcrypto;

test("native audit matches exact lock bytes and exports only advisory identifiers and counts", async () => {
    const lock = file({packages:[{name:"private/sample",version:"1.0.0"}]});
    const sha256 = createHash("sha256").update(Buffer.from(await lock.arrayBuffer())).digest("hex");
    const group = {"private/sample":[{packageName:"private/sample",advisoryId:"PKSA-abcd-1234-5678",title:"private note"}]};
    const evidence = audit => file({format:"security360-composer-1",sha256,audit});
    const result = await read(lock,evidence({advisories:group}));
    assert.deepEqual(result.native,{production:1,affected:1,advisory_ids:["PKSA-abcd-1234-5678"],ignored_present:false});
    assert.ok(!JSON.stringify(result).includes("private"));
    await assert.rejects(read(file({packages:[]}),evidence({advisories:group})),/match/);
    await assert.rejects(read(lock,evidence({abandoned:[]})),/Incomplete/);
    await assert.rejects(read(lock,evidence({advisories:[], "unreachable-repositories":["repo"]})),/Incomplete/);
    await assert.rejects(read(null,evidence({advisories:[]})),/matching/);
    assert.equal((await read(lock,evidence({advisories:[]}))).native.affected,0);
});

test("only stable production releases are sent, with coverage for skipped entries", async () => {
    assert.deepEqual(await read(file({packages:[
        {name:"twig/twig", version:"v3.14.0", source:{url:"private"}},
        {name:"phpmailer/phpmailer", version:"dev-main"},
        {name:"symfony/symfony", version:"6.4.0-RC1"},
        {name:"internal/package", version:"1.2.3"}
    ], "packages-dev":[{name:"phpmailer/phpmailer",version:"6.0.0"}]})),
    {packages:{"twig/twig":"3.14.0"}, skipped:3});
    assert.deepEqual(await read(file({packages:[]})), {packages:{}, skipped:0});
    assert.equal(await read(null), null);
});

test("malformed, oversized or ambiguous inventories are rejected", async () => {
    await assert.rejects(read(new Blob(["{"])), /Invalid/);
    await assert.rejects(read(file({require:{}})), /production package/);
    await assert.rejects(read({size:2097153}), /2 MiB/);
    await assert.rejects(read(file({packages:[
        {name:"twig/twig",version:"1.0.0"}, {name:"twig/twig",version:"2.0.0"}
    ]})), /Duplicate/);
});
