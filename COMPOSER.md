# PHP dependency review

On the trusted build host, use the exact production release's project directory, Python 3 and a supported Composer 2 CLI with the audit command. No PHP, Composer, registry credentials or dependency installation is required on the scanner.

1. Run `python3 /path/to/smartscanl/scripts/composer_evidence.py > audit.json`. Do not use the file if the helper fails. Native Composer runs without plugins or scripts, audits the locked production packages (including transitive dependencies), and may contact the project's configured advisory repositories. Use only approved registry settings. Keep the generated file private.
2. In **Web Scan → PHP dependency evidence**, choose that deployment's `composer.lock` and `audit.json`. Select a token and submit. Use HTTPS or localhost for browser hash verification. Both files are limited to 2 MiB.
3. Open the saved HTML report. Native advisory IDs and affected package counts are separate from website findings and the narrower local CVE cross-check. Use the source audit locally for affected package names and upgrade decisions. Supplying just the lockfile enables only the three-package local cross-check.

The digest catches accidental lockfile mismatches, not tampering by the evidence author. No attestation ties a lockfile to a hostname. A zero count means the supplied audit returned no advisories under its repository coverage and policies, not that the website is safe. Abandoned packages and other Composer policy categories are not vulnerability findings. Rerun after changes or to refresh advisories; native evidence is not refreshed by the NVD timer.

## Weekly and post-deployment refresh on Ubuntu

Install the two `deploy/security360-composer@.*` files in the deployment user's `~/.config/systemd/user/`. Use a separate instance and private state directory per application/environment. Create `~/.config/security360/shop.env` with absolute paths, e.g.:

    PROJECT_DIR=/srv/shop/current
    REFRESH_SCRIPT=/opt/smartscanl/scripts/composer_refresh.py

Run as the deployment user:

    systemctl --user daemon-reload
    systemctl --user enable --now security360-composer@shop.timer
    systemctl --user start security360-composer@shop.service
    systemctl --user list-timers security360-composer@shop.timer

Add the same service start to the successful deployment hook. The user manager must be running when nobody is logged in; ask the host admin to enable lingering for this service account if needed. Composer remains on the project host. Run outside a public web directory; never serve the raw state file. The default output is `~/.local/state/security360-composer-shop/audit.json` (systemd user state directory). A failed refresh retains the prior result and exits nonzero. A first failure does not create a clean result. Import the snapshot with its matching lockfile via the existing scan form. Saved reports are historical snapshots, not a live connection to the host.

The collector compares production locks against the default `vendor/composer/installed.json` manifest. This measures installed **metadata**, not the integrity of every file. Custom vendor paths aren't assessed. For optional runtime evidence, use `scripts/php_web_sample.php` inside an existing trusted web-process deployment smoke check. Store its returned array as JSON in the instance state's `runtime.json` using your private deployment channel (atomic write, restricted permissions). Do not add a public endpoint or expose the state directory to the web worker. Only a supported web SAPI sample from the same lockfile and preceding 24 hours is accepted. Missing runtime evidence is not replaced by CLI PHP.

## Automatic delivery to the scanner

In **Web Scan → Composer deployments**, an administrator enrolls one application/environment under its organization. On the application host, store the one-time credential in a regular file owned by the deployment user, mode 0600. In the instance environment file set `SECURITY360_SERVER` to the trusted scanner HTTPS origin and `SECURITY360_CREDENTIAL` to the absolute credential file path. Start the service and check the deployment page. It accepts only that enrollment's sanitized audit summary, never the raw files. Failures preserve the last received success, retries of the same message are idempotent and older uploads are rejected. If delivery itself fails, the host job exits nonzero and the scanner marks old evidence stale after eight days. Revocation stops new uploads without deleting historical scan reports. Receiving summaries requires this application build on the scanner (its normal startup creates the additive PostgreSQL table).
