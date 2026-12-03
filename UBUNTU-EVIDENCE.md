# Local Ubuntu evidence

From the installed application's directory, a trusted Ubuntu operator can run:

    .venv/bin/python -m scripts.ubuntu_evidence

This prints JSON only. To record it, add `--record-for-client ID` with an existing organization's numeric ID; use the installed service account and its database configuration. The command prints the new report ID after commit. Authorized members can read it at `GET /api/ubuntu-evidence/{scan_id}`; the asset and scan ID appear in the scoped inventory/history APIs. No scheduled job or remote agent is installed. Stored evidence is retained like other saved scans; treat it as sensitive inventory.

Scope: current kernel hardlink/symlink protections (expected value 1), four account-file permission checks (v2), and installed versions for five named Debian packages. Unavailable package records, permission failures and timeouts do not prove absence or compliance. Versions alone do not prove a CVE. Containers and WSL may reflect host kernel policy. Inventory uses the local hostname; an application-specific machine identifier helps distinguish reinstalls during retests. Neither is proof of physical device identity.

Use `GET /api/ubuntu-evidence/{scan_id}/review` for normalized control observations and counts. An observed 0 opens a configuration finding, not a CVE. Missing, contradictory or duplicate records are not assessed. Each identifiable case is scoped to one organization, hostname, installation, policy version and control; a rename or reinstall deliberately breaks continuity. Records are observations, not independent validation or a claim that the rest of the machine is secure.

### Manual remediation and retest

New observations also capture the default journal namespace's on-disk Storage setting using systemd's ordered configuration listing, plus three global SSH settings from sshd test mode. No logs or SSH connections are needed. The collector does not elevate privileges. Read errors, missing commands or ambiguous output can leave a measurement not assessed. Older reports display “Not recorded.” Neither observation creates a finding or verifies runtime behavior; SSH Match rules and daemon command-line overrides are not assessed.

New observations include a service snapshot for SSH, journald, rsyslog and auditd. The collector only reads unit state: it does not read journal entries, inspect process command lines, start services, or change configuration. Older observations display “Not recorded.” A system without systemd is unsupported for this measurement, not insecure. Package installation and unit-file availability are different: “not installed” here refers to the named systemd unit. These records are informational and do not enter finding counts.

The raw evidence also records the Ubuntu version, codename, running kernel and architecture. Its
`security_updates` section compares installed packages with newer versions in trusted standard
Ubuntu security indexes already on disk, using Debian version ordering. It does not contact a
repository, install updates, evaluate Ubuntu Pro/ESM, or infer a CVE. Package holds and pinning
can affect whether an update is installable. Results older than seven days are labeled stale.
A missing index, missing python3-apt, or timeout means **not assessed**, not zero updates. Up to
200 package records are returned along with the full count. These observations are separate from
the configuration baseline and are not included in its verified remediation or finding-only exports.

### Account-file mode checks (Ubuntu baseline v2)

New observations retain both kernel checks and measure the Unix mode bits of four fixed files using metadata only. The collector does not open these files, follow symlinks, enumerate accounts, change permissions or require sudo. On an asset's details page, look for `file.mode.passwd`, `file.mode.group`, `file.mode.shadow` and `file.mode.gshadow`.

* All four flag group or other write permission; shadow and gshadow additionally flag other read permission. For example, 0644 on passwd passes this specific check, while 0644 on shadow is a deviation. This is not a full ownership, ACL, mount or CIS compliance assessment.
* Missing, inaccessible and non-regular files are not assessed. Older agent records retain their two original checks. Comparing an older record cannot close a new permission finding.
* For a measured deviation, confirm the owning service and approved local policy; capture the current mode, ownership and ACLs securely before changing anything. Test the minimal permitted change in a maintenance window; account-management tools may need group access. If the change breaks authentication or account management, restore the recorded settings through your approved configuration process. Record a fresh observation to verify the finding.

For a deviation, the Ubuntu administrator should confirm the running setting on the system that owns the kernel, note the current value and where persistent policy is managed, and back up that configuration. Test the expected value of 1 in staging: applications relying on legacy link handling in shared writable directories may behave differently. Apply the change using your approved configuration system in a change window. If a workload breaks, restore the saved policy and previous running value via the same system and document the exception. The collector never changes kernel settings.

Record a fresh observation, then request `GET /api/ubuntu-retest?scan_id=BASELINE&scan_id=RETEST` in your authenticated session. Supply 2–16 IDs in chronological order. An observed deviation followed by a measured pass verifies resolution of **that control at that time**. A later deviation after resolution is marked reopened if that evidence is included. A partial observation cannot verify resolution. The result includes the supporting scan IDs; it does not change tickets, establish independent verification or describe observations omitted from the comparison.

### Finding-only downloads

Baseline v3 also reads the kernel AppArmor enabled flag. Y is a pass for this narrow setting, N is a configuration deviation, and missing/unrecognized data is not assessed. It does not verify individual profiles, their enforcement, or a container's host ownership. Existing v1/v2 findings retain their case identity. See [Ubuntu AppArmor documentation](https://documentation.ubuntu.com/security/security-features/privilege-restriction/apparmor/).

Use `GET /api/ubuntu-evidence/{scan_id}/export/{format}` with `pdf`, `xlsx`, `csv` or `json`. Only measured deviations are exported. The raw report and scoped review retain coverage information; zero exported rows does not mean the entire host passed. Downloads omit host and installation identifiers and raw inventory. XLSX uses the pinned XlsxWriter dependency in requirements.txt.
