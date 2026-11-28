# DE-Webnet Security360 — Ubuntu console scope

The installed FastAPI console uses the existing PostgreSQL database and Nginx service. The separate Next.js demonstration is not required for the following workflow.

1. Sign in, open **Assets**, and select a host or website. Lists, detail, history and downloads use current organization membership. Unassigned records remain internal.
2. For Ubuntu, record an observation using the trusted local collector described in [Ubuntu evidence](UBUNTU-EVIDENCE.md). Inspect package versions, index publication time, baseline checks and prior observations. A missing index is not a zero-update result. Package updates are not automatically CVE findings.
3. For host and website observations, open the full report or inspect current imported KEV, EPSS and NVD context. Missing reference data does not establish low risk.
4. Admins and assigned analysts can edit asset labels and track a measured Ubuntu deviation or recorded CVE. Creating the same item again opens it without replacing its owner. Operators can take ownership, set a UTC due date, mark work awaiting retest or document an exception. Customers have read-only access, including to notes: never enter passwords or secrets.
5. **Remediation** lists tracked work, not every historical finding. Filter overdue items or export the displayed page to CSV. A due exception is not counted as overdue work. A comparable newer Ubuntu measurement can verify resolution or reopen a previously resolved case; unavailable measurements do neither. Manual edits cannot assert verified resolution. CVE tasks have no automatic verification in this version.
6. **Dashboard** shows scoped asset, Ubuntu, work, awaiting-retest and overdue counts. Existing host/website severity totals are observation totals, not a deduplicated risk score. Evidence downloads remain limited to their documented scope.

## Deployment

The existing schema initializer creates two additive tables, `remediation_tasks` and `remediation_events`. No new runtime dependency, timer, external service or environment variable is required. No historical item is automatically assigned, accepted or closed. Historical host/web scans without an asset observation can be indexed with the existing `scripts.backfill_assets` command. If a source report is deleted, the task and activity remain but the report link is removed.

## Release boundary

This is not the complete commercial feature summary. Windows and AD agents, full Linux or firmware-policy auditing, fleet enrollment and alerts, managed subscriptions/billing, white-label/compliance report suites, database row-level policies and a production-deployed Next.js customer portal are not included. No device login testing, exploitation, automatic fixes or changes to discovery scheduling were added.
