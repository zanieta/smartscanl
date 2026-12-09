/* Read selected same-document components only. Never fetch a reference or upload paths. */
window.Security360Contract = async function(file) {
    if (!file) return null;
    if (file.size>2*1024*1024) throw new Error('Choose an OpenAPI JSON file no larger than 2 MiB.');
    let spec;
    try { spec=JSON.parse(await file.text()); } catch { throw new Error('Invalid API contract JSON.'); }
    const obj=v=>v!==null && typeof v==='object' && !Array.isArray(v);
    if (typeof spec?.openapi!=='string' || !/^3\.(0|1)\.\d+$/.test(spec.openapi) || !obj(spec.paths))
        throw new Error('Use an OpenAPI 3.0 or 3.1 JSON contract with a paths section.');
    function component(value, group) {
        const seen=new Set();
        while (obj(value) && Object.hasOwn(value,'$ref')) {
            const ref=value.$ref, prefix='#/components/'+group+'/';
            if (seen.size===8 || typeof ref!=='string' || ref.length>256 ||
                !ref.startsWith(prefix) || Object.keys(value).length!==1 || seen.has(ref)) return null;
            if (group==='pathItems' && !spec.openapi.startsWith('3.1.')) return null;
            const key=ref.slice(prefix.length), entries=spec.components?.[group];
            if (!/^[A-Za-z0-9._-]+$/.test(key) || !obj(entries) || !Object.hasOwn(entries,key)) return null;
            seen.add(ref);
            value=entries[key];
        }
        return obj(value) ? value : null;
    }
    const securityCounts=new Map();
    const schemes=new Map();
    function recognized(name) {
        if (schemes.has(name)) return schemes.get(name);
        const definitions=spec.components?.securitySchemes;
        const scheme=obj(definitions) && Object.hasOwn(definitions,name)
            ? component(definitions[name],'securitySchemes') : null;
        // Inventory the supported declaration, not the behavior of its provider.
        const supported=!!scheme && (
            (scheme.type==='apiKey' && ['header','cookie','query'].includes(scheme.in) && typeof scheme.name==='string' && !!scheme.name.trim()) ||
            (scheme.type==='http' && typeof scheme.scheme==='string' && !!scheme.scheme.trim()) ||
            (scheme.type==='openIdConnect' && typeof scheme.openIdConnectUrl==='string' && !!scheme.openIdConnectUrl.trim()) ||
            (scheme.type==='oauth2' && obj(scheme.flows) && ['implicit','password','clientCredentials','authorizationCode'].some(k=>obj(scheme.flows[k]))) ||
            (scheme.type==='mutualTLS' && spec.openapi.startsWith('3.1.')));
        schemes.set(name,supported);
        return supported;
    }
    function securityCategory(sec) {
        if (securityCounts.has(sec)) return securityCounts.get(sec);
        let category;
        if (sec===undefined) category='unspecified';
        else if (!Array.isArray(sec) || !sec.every(s=>obj(s) && Object.values(s).every(a=>Array.isArray(a) && a.every(x=>typeof x==='string')))) category='unknown';
        else if (!sec.length || sec.some(s=>!Object.keys(s).length)) category='anonymous_allowed';
        else category=sec.every(s=>Object.keys(s).every(recognized)) ? 'auth_declared' : 'unknown';
        securityCounts.set(sec,category);
        return category;
    }
    const out={auth_declared:0,anonymous_allowed:0,unspecified:0,unknown:0,multipart:0,unresolved_paths:0,unresolved_bodies:0};
    const paths=Object.entries(spec.paths);
    if (paths.length>500) throw new Error('Contract exceeds 500 path entries.');
    for (const [path,definition] of paths) {
        if (!path.startsWith('/')) continue;
        const item=component(definition,'pathItems');
        if (!item) { out.unresolved_paths++; continue; }
        for (const verb of ['get','head','post','put','patch','delete','options','trace']) {
            if (!Object.hasOwn(item,verb)) continue;
            const op=item[verb];
            if (!obj(op) || Object.hasOwn(op,'$ref')) { out.unknown++; continue; }
            const sec=Object.hasOwn(op,'security') ? op.security : spec.security;
            out[securityCategory(sec)]++;
            if (!Object.hasOwn(op,'requestBody')) continue;
            const body=component(op.requestBody,'requestBodies');
            if (!obj(body?.content) || !Object.keys(body.content).length) out.unresolved_bodies++;
            else if (Object.hasOwn(body.content,'multipart/form-data')) {
                if (obj(body.content['multipart/form-data'])) out.multipart++;
                else out.unresolved_bodies++;
            }
        }
    }
    return out;
};
