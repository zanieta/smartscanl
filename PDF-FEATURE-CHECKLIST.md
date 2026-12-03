# DE-Webnet Security360: PDF acceptance checklist

Reviewed 1 December 2026 against Feature Summary v1.0 (six pages). Scope: installed Ubuntu application, including the local development candidate. This is a delivery checklist, not a security attestation. A local pass does **not** mean a feature is on GitHub main or deployed to a customer.

**Done** = supported for the scope explicitly stated. **Partial** = working subset with a named gap. **Open** = no accepted implementation established. **Deferred** = outside the Ubuntu-only milestone. **Excluded** = not a delivery target for this implementation.

## 1. Product and operating models

| PDF item | Status | Acceptance boundary |
|---|---|---|
| Internal DE-Webnet operations | Done for Ubuntu workflow | Operator sign-in, scoped asset/evidence review, assignment, manual remediation, retest and export. No claim of a production customer rollout. |
| Commercial self-service SaaS | Partial | Assigned customers can request reassessment of recorded assets, see review status, and cannot launch scans or approve requests. Permitted operators acknowledge requests. Scan-token usage and report storage commit together. Subscription plans, billing, commercial quotas and production SaaS acceptance remain open. |
| Discover → detect → validate → analyze → remediate → verify | Partial | Measured Ubuntu controls can go from observation to verified resolution and reopening. This does not cover every asset type, CVE or business-risk decision. |

## 2. Assessment engines

| PDF requirement | Status | Available; gap |
|---|---|---|
| 2.1 Website: TLS, certificates, headers, fingerprinting and outdated components | Partial | Passive checks, cookie flags, server/component observations and CVE matching; not comprehensive coverage. |
| 2.1 Crawling, forms, parameters, APIs, exposed files and sensitive content | Partial locally | Bounded HTML inspection counts forms, declared methods, hidden inputs and recognized CAPTCHA markers without collecting values or submitting forms. Multi-page coverage, API inventory and exposure classification remain open. |
| 2.1 OWASP classes, access control, authentication/session/upload assessment, REST/GraphQL and suspicious files | Open for full requirement | Header or cookie findings do not demonstrate application-logic coverage, webshell detection, or confirmed exploitability. |
| 2.2 Linux: OS, kernel, package inventory, security updates, vulnerable packages and unsupported releases | Partial | Ubuntu identity/kernel, five selected package versions, security-index update evidence. Missing full inventory, release support and distribution-aware CVE determination. |
| 2.2 SSH, firewall, users/groups, sudo, services | Partial locally | Read-only Ubuntu unit status for SSH, journald, rsyslog and auditd, including missing units and unavailable measurements. This does not measure SSH policy, firewall rules, accounts or sudo. |
| 2.2 Sensitive file permissions, SUID/SGID, security configuration | Partial | Four fixed account-file mode checks; not a system-wide permissions or privileged-file review. |
| 2.2 AppArmor/SELinux, kernel settings, logging/auditing | Partial | AppArmor kernel flag and two link-protection settings; not profile enforcement, SELinux, logging or audit-policy coverage. |
| 2.2 Suspicious processes, scheduled tasks and critical-file changes | Open | No accepted historical change-detection workflow. |
| 2.3 Windows | Deferred | Edition/build/software/patch inventory; Defender, firewall, RDP, SMB; account policy/admin groups; PowerShell logging, services/tasks/startup, event logs, BitLocker, Secure Boot and NTLM/Kerberos. |
| 2.4 Network discovery, ports/services, vendor/model/firmware | Partial | Manual subnet discovery and recorded identity evidence; exact identification is not guaranteed. |
| 2.4 Management interfaces, firmware risk, VLAN/ACL/segmentation/VPN/logging, topology and config history | Partial | Limited observations about exposed services; no accepted comprehensive configuration, firmware or topology assessment. |
| 2.5 Active Directory | Deferred | Domains/forests/controllers; directory inventory/privileges; password/stale-account policies; Kerberos account exposures; LDAP signing, delegation, GPO, SYSVOL, AD CS, LAPS and directory permissions. |

## 3. Core platform features

| Feature | Status | Implemented; gap |
|---|---|---|
| Asset discovery | Partial | Organization-scoped hosts/sites, ownership, tags, observations and history; not complete across all device types. |
| Vulnerability intelligence | Partial | NVD CVE sync, imported KEV/EPSS context, CWE and advisory links when available. Not a verified continuously refreshed end-to-end pipeline for all sources. |
| Vulnerability management | Partial | Findings, supporting observations, assignment, due dates, exceptions and case history. No unified confidence/lifecycle model across all five engines. |
| Risk assessment | Partial | Severity, exposure metadata and intelligence are available; no accepted combined exploitability, asset-criticality and business-impact score. |
| Penetration testing | Partial / excluded | See section 4. |
| Remediation guidance | Partial | Manual Ubuntu steps include prerequisites, impact, backup, rollback and retest; not available for every platform/finding. |
| AI assistant | Partial | Optional local topic selection from reviewed guidance; offline fallback. Not a general evidence-grounded remediation author and real model inference not acceptance-tested. |
| Evidence management | Partial | Stored observations, scoped access and exports. No accepted general-purpose log/screenshot attachment store and retention lifecycle. |
| Scanner management | Partial | Ubuntu heartbeat enrollment, credential revocation and last contact. Not hybrid dispatch or multi-platform agent management. |
| Continuous monitoring | Partial | CVE sync timer, overdue indicators and manual website measurement history. New website reports compare security-header flags against the previous comparable success for the same client; transport failures are not evidence of a fix. Legacy reports lack comparison inputs. Website scheduling, outbound alerts and new-CVE notifications remain open. Network discovery remains manual. |
| Reporting | Partial | See section 6. |
| Audit management | Partial | Selected case, membership and scanner events; not a complete approval/configuration audit trail. |

## 4–5. Validation and AI-assisted remediation

| Requirement | Status | Acceptance boundary |
|---|---|---|
| Passive detection | Done for documented checks | Non-invasive web observations and local read-only Ubuntu evidence. Active subnet discovery is separate. |
| Safe validation | Partial | Comparable, scoped Ubuntu measurements support verification; not a generic validation engine for every finding. |
| Controlled exploitation | Excluded | Not part of this Ubuntu implementation. |
| Cross-engine allowlists, exclusions, time/resource/rate limits, audit, emergency cancellation and evidence labels | Partial | Some operations are scoped and bounded. No verified universal control plane or detected/validated/actively-tested classification. |
| AI explanations, likely cause/business impact and evidence/references | Partial | Narrow curated Ubuntu guidance; broad grounded reasoning and reference verification remain open. |
| Platform commands, command explanations, interruption, backup/rollback and post-retest interpretation | Partial | Manual Ubuntu guidance and measured retest outcomes; no full cross-platform AI-generated playbooks. |
| Manual execution only | Done | The remediation assistant does not execute commands or apply fixes. |

## 6. Dashboard and reporting

| Requirement | Status | Acceptance boundary |
|---|---|---|
| Installed console UI | Done locally; user-approved | Shared signed-in UI, responsive pages and branded sign-in. Visual approval is not approval of missing dashboard metrics. |
| Security score and asset total | Partial | Real scoped asset total; no overall posture score. |
| Severity distribution, trend and latest activity | Done for indexed observations | Counts are observations within the stated window, not distinct open cases. |
| Confirmed exploitable findings / internet-exposed assets | Open as dashboard metrics | No verified counters; stored exposure labels are not a measured internet-exposure inventory. |
| Pending/resolved work and scanner health | Partial | Queue, verified states, progress page, and separate fleet heartbeat view; no consolidated health widget. |
| Executive security assessment | Open | Dashboard is not an executive assessment report. |
| Technical vulnerability report | Partial | Host, web and measured Ubuntu findings supported; not complete across platforms. |
| Platform-specific reports | Partial | Host, web, Ubuntu and limited network evidence; no complete five-platform report suite. |
| Penetration testing report | Open | No accepted scope/methodology/impact/retest report. |
| Compliance assessment | Open | No control-framework mapping and evidence/exception report. |
| Remediation progress | Done for tracked Ubuntu work, locally | Assigned, overdue, verified resolved and recurrent findings. Historical recurrence counts a distinct work item once after a recorded reopening, even if fixed again. It does not infer recurrence from repeated CVE sightings. |
| PDF / Excel / CSV / JSON | Done for Ubuntu findings; partial across reports | All four exist for baseline findings. Progress summary offers HTML/PDF/JSON; queue CSV is a different export. |

## 7. Deployment and commercial capabilities

| Requirement | Status | Acceptance boundary |
|---|---|---|
| Multi-tenant SaaS | Partial | Application-level organization and role scoping, not a complete managed SaaS. |
| Internal operation | Done for Ubuntu workflow | Local operations, customer-scoped review and manual work tracking. |
| Cloud scanner | Open as a managed service | Website assessment capability alone is not a deployed cloud scanner fleet. |
| On-premises scanner | Partial | Ubuntu installation and local scanner; not the entire endpoint/network/AD scope. |
| Linux and Windows agents | Partial / deferred | Ubuntu local collector and opt-in heartbeat; Windows deferred. |
| Customer portal | Partial | Scoped viewing and reassessment requests for existing assets. Review is not scan dispatch, completion or remediation verification. No customer onboarding, billing or self-enrollment of assets. |
| Commercial management | Open | Plans, subscription billing, quotas and white-label reports. |

## 8–10. Roadmap, stack and positioning

| Roadmap phase | Status | Principal gap |
|---|---|---|
| 0 — Architecture and contracts | Partial | Working design/docs; complete product-wide API and security design not signed off. |
| 1 — Foundation | Partial | Authentication, roles, tenancy and PostgreSQL exist; full audit coverage outstanding. |
| 2 — Assets and intelligence | Partial | Wider inventory coverage and feed freshness verification. |
| 3 — Five engines and evidence | Partial | Only subsets of Ubuntu, web and network; Windows/AD deferred. |
| 4 — Risk and validation | Partial | No integrated business-risk model or universal safe-validation controls; exploitation excluded. |
| 5 — AI, verification and reports | Partial | Ubuntu retests and scoped reporting; broader guidance, models and reports remain. |
| 6 — SaaS release | Open as a release gate | Hybrid operations, commercial controls and production acceptance incomplete. |

Section 9 is a **recommended stack**, not eleven separate acceptance tests. The installed Ubuntu console uses FastAPI, PostgreSQL, Nginx and server-rendered pages. The Next.js/React/TypeScript preview is separate. Do not mark PostgreSQL row-level security, Celery/Redis, S3 evidence storage, SNMPv3/vendor adapters, a Windows .NET agent, or Prometheus/Grafana complete without deployment evidence. Section 10 is positioning, not an additional feature.

**Next Ubuntu acceptance item:** measure logging configuration separately from service state (for example, whether journal storage policy is explicitly configured). Do not claim retention or successful forwarding from unit status alone.
