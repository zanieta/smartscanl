// Owner-side review list. Only aggregate counts belong in the web console.
const fs=require('node:fs/promises');
const review=require('../static/integrity-review.js');
async function main() {
    if(process.argv.length!==3) throw Error('Usage: node scripts/file-review.cjs manifest-pair.json');
    const handle=await fs.open(process.argv[2],'r');
    try {
        const stat=await handle.stat();
        if(!stat.isFile() || stat.size>2097152) throw Error('Expected a regular manifest file under 2 MiB.');
        const items=[];
        const counts=await review({size:stat.size,text:()=>handle.readFile('utf8')},
            (path,reason)=>items.push({path,reason}));
        if(!counts.release) throw Error('Include the trusted baseline release ID.');
        process.stdout.write(JSON.stringify({release:counts.release,counts,items})+'\n');
    } finally {await handle.close();}
}
main().catch(e=>{console.error(e.message);process.exitCode=1;});
