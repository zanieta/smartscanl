# Include application access tests in a website report

Use this for an application you maintain. Run the tests against the application build
being reported, with a disposable database and test accounts. SmartScan reads
the resulting pytest JUnit XML; it does not log in to the target or run these tests for you.

Use these case names in your own application's test suite:

| Case name | What the test must demonstrate |
| --- | --- |
| test_anonymous_denied | An owner can read a known protected record, but a fresh signed-out client cannot. |
| test_other_user_denied | Each user can read their own record, but neither can read the other's. |
| test_signed_out_denied | After a successful login, protected read, and logout, the same browser can no longer read that record. |
| test_allowed_upload_accepted | An allowed benign fixture within the configured limit is accepted and stored. |
| test_disallowed_upload_rejected | A benign fixture of a disallowed type, within the size limit, is rejected for type and not stored. |
| test_oversize_upload_rejected | An allowed fixture just over a small test-only size limit is rejected for size and not stored. |
| test_sql_parameters_bound | The app passes untrusted values separately from SQL text to its actual database driver. |
| test_output_encoded | The rendered output preserves untrusted input as text for the tested output context. |
| test_csrf_enforced | A valid state change succeeds; the same operation without the required CSRF proof cannot change state. |
| test_outbound_destination_restricted | A disallowed destination never reaches the application’s mocked outbound transport; an allowed control does. |
| test_session_revoked | Revoked session state is rejected by the session validator, not merely cleared in the browser. |
| test_rest_object_policy | The REST API enforces the application's ownership rules on a known record. |
| test_graphql_field_policy | The resolver enforces the field's permission rule while still allowing an authorized caller. |

For uploads, call your own handler with isolated storage. Use
`scanner.upload_acceptance.check_upload(observed, expected)` to assert both the
actual policy decision and storage readback. A 403, crash, or missing endpoint
is not proof that file validation works. Use harmless test files only.

Check the actual record and denial response; a broken route or a login page returning HTTP 200 is not evidence of isolation. The logout case covers the current browser, not invalidation of a previously copied session token.

Example for this repository (use the isolated Ubuntu test setup and its designated
`vulnsense_test` database):

```sh
python -m pytest tests/test_application_access.py \
  -o 'junit_suite_name=security360.access@https://fixture.example' \
  --junitxml=access-results.xml
```

For another application, replace the test file and use the site's exact origin
(scheme, host and non-default port, no path or trailing slash). Do not relabel
fixture results as production results. In **Website Scan → Optional deployment
evidence → Application access tests**, select the XML and submit the scan.

The HTML and JSON reports retain only recognized control outcomes. Missing/skipped cases
are **not assessed**; test errors are separate from failed assertions. Logs,
account names and XML contents are not uploaded. The suite label guards
against accidental origin mismatch, not forgery or stale evidence. Results
are owner-reported, not CVEs or independently verified vulnerabilities.

## Reproduce the 13-control acceptance workflow on Ubuntu

The scan form also accepts an OpenAPI JSON file as **Deployment API contract**.
For example, if a POST references a shared multipart request body and a PATCH
references a missing body, the report should show **one multipart operation**
and **one body not evaluated**. It should not say that both accept uploads,
or that neither does. Only counts are stored, not route names or schemas.
An operation with an undefined security scheme is reported as unsupported,
not as authenticated. Use the owner-run tests above to verify actual access
control and upload behavior.

The disposable fixture is in `tests/section21_site.py`; it is not a production
service. Use the existing console QA Python with pytest, Playwright/Chromium,
and the test-only dependency `graphql-core==3.2.6`. Do not add GraphQL to
the production scanner to run these tests.

With `TEST_DATABASE_URL` set to the dedicated PostgreSQL database named
`vulnsense_test`, choose a fresh directory:

```sh
SECTION21_ARTIFACTS="$PWD/section21-results-$(date +%s)" bash tests/run_section21_acceptance.sh
```

This runs the controls, imports their actual JUnit XML, follows two approved
links on a loopback TLS site, runs two website scans in the same console process,
reads back both reports, and exports a PDF and a screenshot. The console identity
is supplied by the harness, DNS is restricted to the fixture, and external AI
is disabled. This tests neither a customer's application nor a systemd installation.

## Run the installed cookie-report gate

On the Ubuntu KVM rehearsal host, use an unpublished candidate commit or release
commit containing the gate. The harness archives **that commit**, not uncommitted
files in the checkout. Use the signed Ubuntu image directory prepared for the
installer rehearsal, and run as an unprivileged user with KVM access:

```sh
bash tests/rehearse_clean_vm.sh /path/to/verified-noble-image HEAD both
```

Use `fresh` or `upgrade` instead of `both` to run just one path. The upgrade
baseline defaults to RC10. For the direct RC9 path, run
`bash tests/rehearse_clean_vm.sh /path/to/verified-noble-image HEAD upgrade rc9`.
The rehearsal verifies the pinned baseline version, compares settings and TLS
configuration before and after update, and checks the seeded historical scan
in both the upgraded database and a separate restoration of the pre-update backup.
Each guest authenticates to the installed Nginx endpoint,
scans its own HTTP fixture twice and reads back both saved reports without
restarting the service between scans. Each report must contain exactly two
cookie findings: SameSite=None without Secure, and an invalid SameSite value.
A valid control cookie must not be flagged, and a random marker used as a
cookie value and invalid policy must not appear in the returned JSON or HTML.
The private fixture setting applies only to the disposable test service.

### Installed OpenAPI browser gate

To exercise the actual Nginx-served scan form in the same guest, set
`QA_BROWSER_BUNDLE` to the absolute path of a **trusted QA-only tar.gz** when
running the rehearsal. It must contain a Linux Python Playwright installation
under `libs/` (and its non-runtime dependencies) and its matching Chromium
headless shell and FFmpeg directories under `browsers/`. Do not use an
untrusted archive. The harness copies the bundle onto the VM seed, installs
browser system dependencies inside the disposable guest and checks for a
separate browser PASS marker. Neither the browser nor the bundle is installed
on a customer device by the scanner installer.

The test imports a contract through the file input. It checks both the actual
POST and saved JSON for exact totals and absence of a unique private route;
the HTML report must display one multipart operation and one unresolved body.
A second scan, without a contract, must have no contract section. Neither scan
may contact the external reference in the contract.
