/* Compare supplied file lists only. No filesystem traversal or script execution. */
async function integrityReview(file, onReview) {
    if (!file) return null;
    if (file.size>2*1024*1024) throw new Error('Choose a manifest pair no larger than 2 MiB.');
    let data;
    try { data=JSON.parse(await file.text()); } catch { throw new Error('Invalid manifest JSON.'); }
    function files(rows) {
        if (!Array.isArray(rows) || rows.length>5000) throw new Error('Each manifest must list at most 5,000 files.');
        const map=new Map();
        for (const r of rows) {
            if (typeof r?.path!=='string' || !r.path || r.path.length>512 || /[\\:\x00-\x1f]/.test(r.path) ||
                r.path.split('/').some(p=>!p || p==='.' || p==='..') || map.has(r.path) ||
                typeof r.sha256!=='string' || !/^[a-f0-9]{64}$/i.test(r.sha256))
                throw new Error('Use unique relative file paths with full SHA-256 digests.');
            map.set(r.path,r.sha256.toLowerCase());
        }
        return map;
    }
    const before=files(data?.expected), after=files(data?.current);
    if (!before.size) throw new Error('A non-empty trusted baseline is required.');
    const out={added:0,changed:0,missing:0,unchanged:0,script_differences:0};
    if (Object.hasOwn(data,'release')) {
        if(typeof data.release!=='string' || !/^[A-Za-z0-9._-]{1,64}$/.test(data.release))
            throw new Error('Invalid file-manifest release ID.');
        out.release=data.release;
    }
    let known=new Set();
    if (Object.hasOwn(data,'known_malicious_sha256')) {
        const hashes=data.known_malicious_sha256;
        if (!Array.isArray(hashes) || !hashes.length || hashes.length>5000 ||
            !hashes.every(h=>typeof h==='string' && /^[a-f0-9]{64}$/i.test(h)))
            throw new Error('Provide 1 to 5,000 full SHA-256 indicators from a trusted source.');
        known=new Set(hashes.map(h=>h.toLowerCase()));
        out.known_digest_matches=Array.from(after.values()).filter(h=>known.has(h)).length;
    }
    for (const [name,digest] of after) {
        const state=!before.has(name)?'added':before.get(name)!==digest?'changed':'unchanged';
        out[state]++;
        if (onReview && (known.has(digest) || state!=='unchanged'))
            onReview(name, known.has(digest) ? 'indicator match: verify source' : state+' since release');
        if (state!=='unchanged' && /\.(?:php[0-9]?|phtml|aspx?|jsp|cgi)$/i.test(name)) out.script_differences++;
    }
    for (const name of before.keys()) if (!after.has(name)) {
        out.missing++;
        if (onReview) onReview(name,'missing since release');
    }
    return out;
};
if(typeof window!=='undefined') window.Security360Integrity=integrityReview;
if(typeof module!=='undefined') module.exports=integrityReview;
