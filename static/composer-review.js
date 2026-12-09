"use strict";
async function readComposerEvidence(file, auditFile) {
    if (auditFile && !file) throw new Error("Choose the matching composer.lock too.");
    if (!file) return null;
    if (file.size > 2 * 1024 * 1024) throw new Error("Choose a composer.lock no larger than 2 MiB.");
    let lock;
    try { lock = JSON.parse(await file.text()); }
    catch { throw new Error("Invalid composer.lock JSON."); }
    if (!Array.isArray(lock?.packages) || lock.packages.length > 10000)
        throw new Error("Expected a composer.lock with up to 10,000 production package entries.");
    const supported = new Set(["twig/twig", "phpmailer/phpmailer", "symfony/symfony"]);
    const packages = {}, seen = new Set();
    let skipped = 0;
    for (const entry of lock.packages) {
        if (!supported.has(entry?.name)) { skipped++; continue; }
        if (seen.has(entry.name)) throw new Error("Duplicate supported package in composer.lock.");
        seen.add(entry.name);
        const version = typeof entry.version === "string" ? entry.version.replace(/^v/, "") : "";
        if (!/^(0|[1-9][0-9]{0,5})(\.(0|[1-9][0-9]{0,5})){2}$/.test(version) || version.trim() !== version) { skipped++; continue; }
        packages[entry.name] = version;
    }
    const result = {packages, skipped};
    if (!auditFile) return result;
    if (auditFile.size > 2 * 1024 * 1024) throw new Error("Audit evidence exceeds 2 MiB.");
    if (!globalThis.crypto?.subtle) throw new Error("Open the console over HTTPS or localhost to verify the lockfile.");
    let envelope;
    try { envelope = JSON.parse(await auditFile.text()); }
    catch { throw new Error("Invalid Composer audit evidence JSON."); }
    if (!envelope?.audit && envelope?.refresh?.failed === true && envelope.refresh.success === null)
        throw new Error("The deployment refresh failed before its first successful audit. Retry it on the project host.");
    const digest = Array.from(new Uint8Array(await crypto.subtle.digest("SHA-256", await file.arrayBuffer())),
        b => b.toString(16).padStart(2,"0")).join("");
    if (envelope?.format !== "security360-composer-1" || envelope.sha256 !== digest)
        throw new Error("Evidence does not match this lockfile. Regenerate it with composer_evidence.py.");
    const audit = envelope.audit, ids = new Set(), names = new Set(lock.packages.map(p => p?.name));
    const groups = audit?.advisories;
    if (!groups || typeof groups !== "object" || (Array.isArray(groups) && groups.length) ||
        Object.keys(audit["unreachable-repositories"] || {}).length) throw new Error("Incomplete advisory results.");
    for (const [name, rows] of Object.entries(groups)) {
        if (!names.has(name) || !rows || typeof rows !== "object" || !Object.keys(rows).length)
            throw new Error("Audit package not found in production inventory or missing advisories.");
        for (const row of Object.values(rows)) {
            const id = [row?.cve,row?.advisoryId].find(v => typeof v === "string" &&
                /^(CVE-[0-9]{4}-[0-9]{4,10}|(?:PKSA|GHSA)(?:-[a-zA-Z0-9]{4}){3})$/.test(v) && v.trim() === v);
            if (!id || row.packageName !== name) throw new Error("Unrecognized Composer advisory; review the original audit.");
            ids.add(id);
        }
    }
    if (ids.size > 500) throw new Error("Audit exceeds 500 distinct advisories.");
    result.native = {production:lock.packages.length, affected:Object.keys(groups).length,
        advisory_ids:[...ids].sort(), ignored_present:!!Object.keys(audit["ignored-advisories"] || {}).length};
    if (envelope.refresh) {
        const {success,attempted,failed,inventory,runtime} = envelope.refresh;
        const stamp = n => Number.isSafeInteger(n) && n > 0 && n <= Math.floor(Date.now()/1000)+300;
        if (!stamp(success) || !stamp(attempted) || attempted < success || typeof failed !== "boolean")
            throw new Error("Invalid refresh timestamps or state.");
        const meta = {success,attempted,failed};
        if (inventory != null) {
            const {matched,missing,different} = inventory;
            if (![matched,missing,different].every(n=>Number.isSafeInteger(n) && n>=0) ||
                matched+missing+different !== lock.packages.length) throw new Error("Invalid installed inventory counts.");
            meta.inventory = {matched,missing,different};
        }
        if (runtime != null) {
            const {sapi,version,at} = runtime;
            if (!["fpm-fcgi","apache2handler","cgi-fcgi","litespeed"].includes(sapi) ||
                typeof version !== "string" || !/^\d{1,3}\.\d{1,3}\.\d{1,3}$/.test(version) || !stamp(at) ||
                at > success || success-at > 86400) throw new Error("Invalid web runtime sample.");
            meta.runtime = {sapi,version,at};
        }
        result.refresh = meta;
    }
    return result;
}
if (typeof module !== "undefined") module.exports = readComposerEvidence;
