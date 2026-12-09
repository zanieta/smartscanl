/* Offline review of operator-supplied evidence. No requests or raw values leave this module. */
window.Security360Exposure = (() => {
    const limit = 200;
    function review(data, submitted) {
        const origin = new URL(submitted.includes('://') ? submitted : 'https://' + submitted).origin;
        const entries = data?.log?.entries;
        if (!Array.isArray(entries) || entries.length > limit)
            throw new Error('Choose a HAR with up to 200 entries.');
        const counts = {skipped:0, blocked:0, name_only:0, config_body:0, database_body:0, listing_body:0, other:0};
        for (const entry of entries) {
            const q=entry?.request, r=entry?.response;
            let url;
            try { url=new URL(q.url); } catch { counts.skipped++; continue; }
            if (url.origin!==origin || !['http:','https:'].includes(url.protocol) || url.username || url.password || url.search ||
                q.queryString?.length || q.postData || q.method!=='GET' ||
                !Array.isArray(q.headers) || !Array.isArray(q.cookies) || q.cookies.length ||
                q.headers.some(h=>!h || typeof h.name!=='string' || /authorization|cookie|token|api[-_]key/i.test(h.name))) {
                counts.skipped++; continue;
            }
            if (!Number.isInteger(r?.status) || r.status<200 || r.status>=300) { counts.blocked++; continue; }
            const path=url.pathname.toLowerCase();
            const config=/(?:^|\/)\.env(?:\.[a-z]+)?$/.test(path);
            const dump=/\.sql$/.test(path);
            const named=config || dump || /\.(?:bak|backup|old|zip|tgz|tar\.gz)$/.test(path);
            const c=r.content, mime=String(c?.mimeType || '').toLowerCase().split(';')[0].trim();
            const body=!c?.encoding && typeof c?.text==='string' ? c.text.slice(0,65536) : '';
            if (['text/plain','application/octet-stream','application/x-pem-file'].includes(mime) &&
                /^-----BEGIN ((?:(?:RSA|EC|OPENSSH|ENCRYPTED) )?PRIVATE KEY)-----\r?\n(?:[A-Za-z0-9+/=]{16,100}\r?\n){1,128}-----END \1-----\r?$/m.test(body))
                counts.private_key_marker=(counts.private_key_marker || 0)+1;
            else if (config && ['text/plain','application/octet-stream'].includes(mime) &&
                body.split(/\r?\n/).filter(l=>/^(?:export )?[A-Z][A-Z0-9_]{1,63}=\S/.test(l)).length>=2) counts.config_body++;
            else if (dump && ['text/plain','application/sql','application/octet-stream'].includes(mime) &&
                /^(?:-- PostgreSQL database dump|-- MySQL dump)/m.test(body)) counts.database_body++;
            else if (mime==='text/html' && /<title>\s*Index of [/]/i.test(body) &&
                /<h1>\s*Index of [/]/i.test(body)) counts.listing_body++;
            else if (named) counts.name_only++;
            else counts.other++;
        }
        return counts;
    }
    async function fromFile(file, url) {
        if (!file) return null;
        if (file.size>2*1024*1024) throw new Error('Choose a HAR no larger than 2 MiB.');
        let data;
        try { data=JSON.parse(await file.text()); } catch { throw new Error('Invalid HAR JSON.'); }
        return review(data,url.trim());
    }
    return {fromFile, review};
})();
