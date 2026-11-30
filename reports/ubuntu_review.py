"""Interpret only allowlisted observations; do not infer CVEs from a package version."""
from hashlib import sha256
from datetime import datetime
import json
import re

from db.inventory import identity
from scanner.ubuntu_evidence import ACCOUNT_FILES, APPARMOR_CONTROL, APPARMOR_PROFILE, CONTROLS, FILE_PROFILE, PROFILE, file_policy


def review(report, client_id):
    profile = report.get("profile")
    if profile not in (PROFILE, FILE_PROFILE, APPARMOR_PROFILE):
        raise ValueError("Unsupported assessment profile.")
    host = identity("ubuntu", report.get("host"))
    installation = report.get("installation")
    identifiable = (isinstance(installation, str) and re.fullmatch("[a-f0-9]{64}", installation)
                    and host and client_id is not None)
    raw = report.get("controls")
    checks = []
    keys = ["fs." + name for name in CONTROLS]
    if profile in (FILE_PROFILE, APPARMOR_PROFILE):
        keys.extend("file.mode." + name for name in ACCOUNT_FILES)
    if profile == APPARMOR_PROFILE:
        keys.append(APPARMOR_CONTROL)
    for key in keys:
        candidates = [c for c in raw if isinstance(c, dict) and c.get("id") == key] if isinstance(raw, list) else []
        sample = candidates[0] if len(candidates) == 1 else {}
        value = sample.get("observed")
        state = "not_assessed"
        expected, namespace = "1", PROFILE
        if key.startswith("file.mode."):
            mask, expected = file_policy(key.rsplit(".",1)[1])
            namespace = FILE_PROFILE
            if isinstance(value,str) and re.fullmatch("[0-7]{4}",value) and sample.get("expected")==expected:
                deviates = bool(int(value,8) & mask)
                if sample.get("status") == ("deviation" if deviates else "pass"):
                    state = "open" if deviates else "pass"
        elif key == APPARMOR_CONTROL:
            expected, namespace = "Y", APPARMOR_PROFILE
            if sample.get("expected") == expected:
                if value == "Y" and sample.get("status") == "pass":
                    state = "pass"
                elif value == "N" and sample.get("status") == "deviation":
                    state = "open"
        elif sample.get("expected") == "1":
            if value == "0" and sample.get("status") == "deviation":
                state = "open"
            elif value == "1" and sample.get("status") == "pass":
                state = "pass"
        case = sha256(json.dumps([client_id, host, installation, namespace, key]).encode()).hexdigest() if identifiable else None
        checks.append({"id": key, "case_id": case, "state": state, "expected": expected,
                       "observed": value if state != "not_assessed" else None})
    return {"scan_id": report["scan_id"], "observed_at": report.get("created_at"), "profile": profile,
            "checks": checks, "counts": {s: sum(c["state"] == s for c in checks)
                                         for s in ("open", "pass", "not_assessed")}}


def manual_guide(check):
    """Guidance for the original measured deviation; not a claim about current state."""
    if not check or check["state"] != "open":
        return None
    key = check["id"]
    if key.startswith("file.mode.") and key.split(".")[-1] in ACCOUNT_FILES:
        path = "/etc/" + key.split(".")[-1]
        impact = f"The measured mode on {path} allowed access outside the baseline. This does not establish that anyone used that access."
        inspect = f"Confirm the effective owner, group, mode and ACLs with the account-management owner. Do not copy file contents into the report."
        backup = "Record the existing mode, owner, group and ACLs in the protected change record before modifying permissions."
        change = "Remove only the out-of-policy permissions under the approved account-file policy. Stage first; group access may be required for account updates."
        rollback = "If logins or account-management tools fail, use the recovery console to restore the recorded metadata under change control."
    elif key == APPARMOR_CONTROL:
        impact = "The observed kernel reported AppArmor disabled. This check does not measure SELinux or per-application enforcement."
        inspect = "Confirm the intended confinement system with the host owner. Containers and WSL may expose the host kernel's setting."
        backup = "Save the approved boot settings and profile configuration; verify a working recovery console before the maintenance window."
        change = "If AppArmor is required, stage the distribution-supported enablement procedure and test the affected services. A boot configuration change may require a reboot."
        rollback = "If service access fails, use the recovery console and the saved boot and profile settings to restore the approved previous state."
    elif key in {"fs."+name for name in CONTROLS}:
        impact = "The measured kernel did not apply the expected link protection in shared writable directories. This is not proof of compromise."
        inspect = "Confirm which host owns the kernel setting and which applications use shared temporary directories."
        backup = "Record the current running value and save its persistent configuration before the change."
        change = f"Test {key}=1 in staging, then apply it using the approved configuration system. Legacy jobs using shared files may be affected."
        rollback = "If a workload breaks, restore the previous running value and saved persistent policy, and record the exception."
    else:
        return None
    return {"observed":check["observed"],"expected":check["expected"],"steps":[
        ("What was measured",impact),("Prerequisites",inspect),("Backup",backup),
        ("Manual change and impact",change),("Rollback",rollback),
        ("Verification","Record a newer observation on the same installation and run the work-item retest. Missing evidence cannot verify resolution.")]}


def retest(reviews):
    """Read-only comparison of an explicitly selected evidence sequence; never close a ticket."""
    if not 2 <= len(reviews) <= 16 or len({r["scan_id"] for r in reviews}) != len(reviews):
        raise ValueError("Select 2 to 16 different observations.")
    previous_time = None
    cases = {}
    # A legacy report never measured account-file modes. Keep that gap explicit
    # while retaining the identity and history of its unchanged kernel checks.
    prototypes = {c["id"]: c for r in reviews for c in r["checks"]}
    for index, item in enumerate(reviews):
        try:
            at = datetime.fromisoformat(item["observed_at"])
        except (ValueError, TypeError):
            raise ValueError("An observation has no usable timestamp.") from None
        if at.utcoffset() is None or (previous_time and at <= previous_time):
            raise ValueError("Select observations in strictly increasing time order.")
        previous_time = at
        current = {c["id"]:c for c in item["checks"]}
        for key, prototype in prototypes.items():
            c = current.get(key, {**prototype, "state":"not_assessed"})
            key = c["id"]
            if not c["case_id"] or (index and cases[key]["case_id"] != c["case_id"]):
                raise ValueError("Observations must identify the same organization, host, installation and policy.")
            case = cases.setdefault(key, {"id": key, "case_id": c["case_id"], "history": [], "ever_open": False,
                                         "last_measured": None})
            state = c["state"]
            if state == "not_assessed":
                outcome = "not_verified"
            elif state == "open":
                outcome = "reopened" if case["ever_open"] and case["last_measured"] == "pass" else "open"
                case["ever_open"] = True
            else:
                outcome = "verified_resolved" if case["ever_open"] else "pass"
            if state != "not_assessed":
                case["last_measured"] = state
            case["history"].append({"scan_id": item["scan_id"], "observed_at": item["observed_at"],
                                    "outcome": outcome})
    return {"controls": [{"id": c["id"], "case_id": c["case_id"], "outcome": c["history"][-1]["outcome"],
                          "history": c["history"]} for c in cases.values()]}
