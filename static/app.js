/* SmartScan shared client helpers — normalizes host + web scans into one shape.
   The `window.VulnSense` global is kept as-is: it's an internal identifier used by
   ~30 call sites across the templates, not a name any user sees. */
window.VulnSense = (function () {
    function esc(s) {
        return String(s == null ? '' : s)
            .replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;')
            .replace(/"/g, '&quot;');
    }
    function cap(s) {
        s = String(s || '');
        return s ? s.charAt(0).toUpperCase() + s.slice(1) : s;
    }

    async function loadAllScans(strict = false) {
        const read = async path => {
            const response = await fetch(path);
            if (!response.ok) throw new Error('Report data unavailable');
            const body = await response.json();
            if (!Array.isArray(body.scans)) throw new Error('Invalid report data');
            return body;
        };
        const out = [];
        try {
            const host = await read('/api/scans');
            (host.scans || []).forEach(s => out.push({
                ...s,
                type: 'PC',
                label: s.host || 'Unknown host',
                subLabel: 'OS: ' + (s.os || 'Unknown'),
                reportUrl: `/report/${encodeURIComponent(s.scan_id)}/html`,
                pdfUrl: `/report/${encodeURIComponent(s.scan_id)}/pdf`,
            }));
        } catch (e) { if (strict) throw e; }
        try {
            const web = await read('/api/web-scans');
            (web.scans || []).forEach(s => out.push({
                ...s,
                type: 'WEB',
                label: s.url || s.host || 'Unknown site',
                subLabel: s.server || 'Web target',
                reportUrl: `/web-report/${encodeURIComponent(s.scan_id)}/html`,
                pdfUrl: `/web-report/${encodeURIComponent(s.scan_id)}/pdf`,
            }));
        } catch (e) { if (strict) throw e; }
        return out;
    }

    function isAccepted(f) { return String(f && f.status || '').toLowerCase() === 'accepted'; }

    // The bucket a finding counts toward: accepted findings leave their severity.
    function bucketOf(f) { return isAccepted(f) ? 'accepted' : String(f.severity || '').toLowerCase(); }

    // Tally findings across scans into the 5 severity buckets.
    function tally(scans) {
        const c = { critical: 0, high: 0, medium: 0, low: 0, accepted: 0 };
        scans.forEach(s => (s.findings || []).forEach(f => { const b = bucketOf(f); if (b in c) c[b]++; }));
        return c;
    }

    // Persist an accept/undo decision to the server.
    async function setRiskStatus(scanType, scanId, cveId, accepted) {
        const res = await fetch('/api/risk-status', {
            method: 'POST', headers: { 'Content-Type': 'application/json', ...csrfHeaders() },
            body: JSON.stringify({ scan_type: scanType === 'PC' ? 'pc' : 'web', scan_id: scanId, cve_id: cveId, accepted })
        });
        return res.ok;
    }

    // Map a severity to a 0-3 threat level for the signal-bar meter.
    function threatBars(sev) {
        const k = String(sev || '').toLowerCase();
        const lv = (k === 'critical' || k === 'high' || k === 'medium' || k === 'low') ? k : 'low';
        return `<span class="threat lv-${lv}" title="${cap(lv)}"><i></i><i></i><i></i><i></i></span>`;
    }

    function csrfHeaders() {
        return {'X-CSRF-Token': document.querySelector('meta[name="csrf-token"]')?.content || ''};
    }

    function bindScanDeletion(container, reload) {
        container.addEventListener('click', async event => {
            const button = event.target.closest('[data-delete-scan]');
            if (!button) return;
            event.stopPropagation();
            if (!confirm('Permanently delete this scan and its report? Token usage and existing backups are retained. This cannot be undone.')) return;
            button.disabled = true;
            try {
                const response = await fetch('/api/scans/' + encodeURIComponent(button.dataset.deleteScan),
                    {method: 'DELETE', headers: csrfHeaders()});
                if (!response.ok) throw new Error('Delete failed (' + response.status + '). Refresh and try again.');
                await reload();
            } catch (error) {
                alert(error.message || 'Delete failed. Check your connection.');
                button.disabled = false;
            }
        });
    }

    return { esc, cap, loadAllScans, threatBars, isAccepted, bucketOf, tally, setRiskStatus,
             csrfHeaders, bindScanDeletion };
})();
