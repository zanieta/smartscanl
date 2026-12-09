/* Only accept the explicit pytest JUnit profile, never upload test logs. */
window.Security360Access = async function (file, target) {
    if (!file) return null;
    if (file.size > 512 * 1024) throw new Error('Choose a JUnit report under 512 KiB.');
    const xml = await file.text();
    if (/<!DOCTYPE|<!ENTITY/i.test(xml)) throw new Error('JUnit reports cannot contain document types or entities.');
    const doc = new DOMParser().parseFromString(xml, 'application/xml');
    const root = doc.documentElement;
    const name = 'security360.access@' + new URL(target).origin;
    const suites = root.tagName === 'testsuite' ? [root] :
        root.tagName === 'testsuites' ? Array.from(root.children) : [];
    const matches = suites.filter(s => s.tagName === 'testsuite' && s.getAttribute('name') === name);
    if (doc.querySelector('parsererror') || matches.length !== 1) throw new Error('Expected one access test suite for this website origin.');
    const results = {test_anonymous_denied:'not assessed', test_other_user_denied:'not assessed', test_signed_out_denied:'not assessed'};
    const seen = new Set();
    const tags = matches[0].querySelectorAll(':scope > properties > property[name="security360.release"]');
    if (tags.length) {
        const release=tags[0].getAttribute('value');
        if(tags.length!==1 || !release || !/^[A-Za-z0-9._-]{1,64}$/.test(release)) throw new Error('Invalid deployment release in access tests.');
        results.release=release;
    }
    const optional = new Set(["test_allowed_upload_accepted","test_disallowed_upload_rejected","test_oversize_upload_rejected","test_sql_parameters_bound","test_output_encoded","test_csrf_enforced","test_outbound_destination_restricted","test_session_revoked","test_rest_object_policy","test_graphql_field_policy"]);
    for (const item of matches[0].children) {
        const key = item.getAttribute('name');
        if (item.tagName !== 'testcase' || key==='release' || !(Object.hasOwn(results, key) || optional.has(key))) continue;
        if (seen.has(key)) throw new Error('Duplicate access test result. Export one test run.');
        seen.add(key);
        const states = Array.from(item.children, c => c.tagName).filter(tag => !['properties','system-out','system-err'].includes(tag));
        let outcome = 'error';
        if (item.hasAttribute('status') || item.hasAttribute('result')) outcome = 'error'; // Non-pytest dialect.
        else if (!states.length) outcome = 'passed';
        else if (states.length === 1 && states[0] === 'failure') outcome = 'failed';
        else if (states.length === 1 && states[0] === 'skipped') outcome = 'not assessed';
        results[key] = outcome;
    }
    if (!seen.size) throw new Error('No supported access test cases found.');
    return results;
};
