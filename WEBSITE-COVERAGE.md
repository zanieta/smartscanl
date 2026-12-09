# Close a website review on Ubuntu

Use a staging site you administer, a read-only account, a matching release ID and a trusted release manifest. The console does not need a browser password or a session token.

1. **Rendered routes.** In the application's own Playwright Python tests, obtain a short-lived read-only staging session using the application's normal test fixture. Hand an unused, dedicated Chromium context to the helper (Playwright with `route_web_socket` support). Block service workers; run in staging with network egress restricted to the application. Use stable, page-specific visible test IDs, never a shared header or footer. Use only routes and resources the owner has verified are read-only even on GET.

       import json
       from pathlib import Path
       from scripts.browser_coverage import measure

       context = browser.new_context(storage_state=read_only_test_state, service_workers="block")
       summary = measure(context, staging_origin, release_id, {"/billing": "billing-ready"})
       Path("browser-coverage.json").write_text(json.dumps(summary))

   The helper closes its context. It does not follow redirects, discover additional protected routes, click controls or submit forms. It permits same-origin GET subresources needed for rendering. Up to 20 explicitly listed paths; a 401 counts as login required. Redirects, 403, timeouts and missing markers are unverified, never passes. Select the JSON in **Web Scan → Optional deployment evidence → Signed-in browser coverage**. For a clean scope report, inspect skipped or unverified routes separately.

2. **Application controls.** Use the [starter test contract](WEBSITE-ACCESS-TESTS.md) and the runnable fixture in `tests/test_section21_site.py`. Replace its application adapter with your staging tests. Record the real build ID in the JUnit suite properties using pytest's `record_testsuite_property("security360.release", release_id)`. Run the controls against both allowed and denied test cases; include a known-broken fixture when validating a new test. A passed example fixture is not evidence for a customer deployment. Select the origin-bound JUnit file alongside the browser summary.

3. **Administrator file review.** Supply a manifest pair from the deployment pipeline, keyed by `release`: `expected` must come from a verified build artifact, not the installed server; `current` comes from the deployed files. Each entry has a relative `path` and `sha256`. An optional `known_malicious_sha256` array should come from a verified indicator source. On the administrator's workstation, run `node scripts/file-review.cjs manifest-pair.json` to list private paths and reasons. Keep this local. Upload the manifest pair in the console for aggregate counts only. Investigate unexpected changes; do not call them confirmed malware. Rebuild the trusted baseline only after reviewing and approving a new release.

Reports identify each evidence source. Conflicting supplied release IDs are rejected; older imports without release IDs remain explicitly unattributed. Release labels are owner attestations, not signatures.
