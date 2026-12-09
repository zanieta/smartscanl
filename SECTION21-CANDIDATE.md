# Website scanner: Ubuntu integration candidate

This is the **local** Section 2.1 candidate, not a claim about the installed remote device. The preceding published Composer build is `25bb9adc4f325ede524b788f1d79cef0c62e4642`.

| Requirement | What the candidate actually does | Limit |
|---|---|---|
| SQLi, XSS, CSRF, SSRF and access boundaries | Offline PHP token review flags selected direct request-input patterns in query, output and resource expressions. Imports deployment-specific control-test results and distinguishes failed, passed and unmeasured controls. | The token checks do not track indirect data flows or prove exploitability. CSRF and access enforcement require application-specific evidence. |
| TLS, certificates and headers | Records the negotiated protocol/cipher, certificate and selected header/cookie weaknesses. | One handshake is not all supported configurations. |
| Pages, forms, parameters and APIs | Reads the submitted page and up to three explicitly approved, linked same-origin paths; inventories markup and references. | Does not inventory every client-rendered or authenticated route. |
| Exposed files and sensitive information | Classifies selected markers in owner-supplied public response captures and distinguishes filenames from body evidence. | A historical capture is not proof of current public exposure. |
| Components and outdated versions | Reviews selected client-library fingerprints, lockfiles and native Composer advisories. An enrolled application can refresh and upload sanitized summaries; private PHP web-process and installed-manifest evidence are optional. | Coverage depends on release inputs, registry results and an enrolled host. |
| Authentication, sessions, uploads and REST/GraphQL | Checks selected cookie settings, declared API contracts and imported owner tests of actual enforcement. | A declared policy is not an enforced policy. Requires application-specific test coverage. |
| Suspicious files and potential webshells | Compares baseline/current hashes, counts known-malicious hash matches and flags direct request input in PHP dynamic evaluation for manual review, even without a known hash. | Not a general-purpose malware detector; other implementations and obfuscated code can be missed. |

For explicitly approved signed-in or JavaScript-rendered routes, release-bound control evidence and the administrator's private file-review list, see [Website coverage](WEBSITE-COVERAGE.md). This owner-run route check supplements the public URL scan; it does not automatically enumerate protected routes.

### Offline PHP source review

On a trusted project host with PHP 8 CLI and the tokenizer extension, run:

    php /path/to/smartscanl/scripts/php_source_review.php src/View.php src/Repository.php > source-review.json

Supply explicit regular files from the matching release. No network, project autoloading, project execution, or recursive traversal is used. Keep the output only after a successful exit. To review a signal locally, use its 1-based input number and line. In **Web Scan → Optional deployment evidence**, select the JSON. Only counts enter the HTML/JSON report; the source, file paths and line numbers stay local. Signals are not included in confirmed vulnerability totals. Limits: 128 inputs, 1 MiB each, 16 MiB total.

## Try the candidate

1. In **Web Scan**, open **Optional deployment evidence**. Use artifacts belonging to the same release and origin. Start a scan with an authorized token. In the saved report, distinguish website findings from declarations, native advisories and owner-run test outcomes.
2. In **Web Scan → Composer deployments**, enroll a dedicated application/environment and follow [delivery setup](COMPOSER.md). Receiving a successful upload does not create a website scan or overwrite an older scan report.
3. Verify organization isolation with two test organizations. Send a failed refresh after a known successful one, confirm the previous result remains, and confirm a revoked credential can no longer upload.
4. Before a customer rollout, rehearse the exact candidate through the Ubuntu updater from the actually installed version, verify the backup is restorable, and run two scans without a service restart. Prior rehearsals on other archives are not acceptance for this candidate.
