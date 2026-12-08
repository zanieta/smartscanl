# PHP dependency review

On the trusted build host, use the exact production release's project directory, Python 3 and a supported Composer 2 CLI with the audit command. No PHP, Composer, registry credentials or dependency installation is required on the scanner.

1. Run `python3 /path/to/smartscanl/scripts/composer_evidence.py > audit.json`. Do not use the file if the helper fails. Native Composer runs without plugins or scripts, audits the locked production packages (including transitive dependencies), and may contact the project's configured advisory repositories. Use only approved registry settings. Keep the generated file private.
2. In **Web Scan → PHP dependency evidence**, choose that deployment's `composer.lock` and `audit.json`. Select a token and submit. Use HTTPS or localhost for browser hash verification. Both files are limited to 2 MiB.
3. Open the saved HTML report. Native advisory IDs and affected package counts are separate from website findings and the narrower local CVE cross-check. Use the source audit locally for affected package names and upgrade decisions. Supplying just the lockfile enables only the three-package local cross-check.

The digest catches accidental lockfile mismatches, not tampering by the evidence author. No attestation ties a lockfile to a hostname. A zero count means the supplied audit returned no advisories under its repository coverage and policies, not that the website is safe. Abandoned packages and other Composer policy categories are not vulnerability findings. Rerun after changes or to refresh advisories; native evidence is not refreshed by the NVD timer.
