# Website scanner: Ubuntu integration candidate

This is the **local** Section 2.1 candidate, not a claim about the installed remote device. The preceding published Composer build is `25bb9adc4f325ede524b788f1d79cef0c62e4642`.

| Requirement | What the candidate actually does | Limit |
|---|---|---|
| SQLi, XSS, CSRF, SSRF and access boundaries | Imports deployment-specific control-test results and distinguishes failed, passed and unmeasured controls. | No independent verification of arbitrary application logic from a URL. |
| TLS, certificates and headers | Records the negotiated protocol/cipher, certificate and selected header/cookie weaknesses. | One handshake is not all supported configurations. |
| Pages, forms, parameters and APIs | Reads the submitted page and up to three explicitly approved, linked same-origin paths; inventories markup and references. | Does not inventory every client-rendered or authenticated route. |
| Exposed files and sensitive information | Classifies selected markers in owner-supplied public response captures and distinguishes filenames from body evidence. | A historical capture is not proof of current public exposure. |
| Components and outdated versions | Reviews selected client-library fingerprints, lockfiles and native Composer advisories. An enrolled application can refresh and upload sanitized summaries; private PHP web-process and installed-manifest evidence are optional. | Coverage depends on release inputs, registry results and an enrolled host. |
| Authentication, sessions, uploads and REST/GraphQL | Checks selected cookie settings, declared API contracts and imported owner tests of actual enforcement. | A declared policy is not an enforced policy. Requires application-specific test coverage. |
| Suspicious files and potential webshells | Compares owner-supplied baseline/current hashes and counts exact matches against trusted known-malicious hashes. | Does not identify unknown or modified malware. |

## Try the candidate

1. In **Web Scan**, open **Optional deployment evidence**. Use artifacts belonging to the same release and origin. Start a scan with an authorized token. In the saved report, distinguish website findings from declarations, native advisories and owner-run test outcomes.
2. In **Web Scan → Composer deployments**, enroll a dedicated application/environment and follow [delivery setup](COMPOSER.md). Receiving a successful upload does not create a website scan or overwrite an older scan report.
3. Verify organization isolation with two test organizations. Send a failed refresh after a known successful one, confirm the previous result remains, and confirm a revoked credential can no longer upload.
4. Before a customer rollout, rehearse the exact candidate through the Ubuntu updater from the actually installed version, verify the backup is restorable, and run two scans without a service restart. Prior rehearsals on other archives are not acceptance for this candidate.
