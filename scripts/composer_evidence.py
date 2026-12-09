"""Run on the owner's build host in the project directory; prints evidence to stdout."""
import hashlib
import json
import subprocess
import sys
from pathlib import Path


def collect():
    lock = Path("composer.lock")
    digest = hashlib.sha256(lock.read_bytes()).hexdigest()
    run = subprocess.run(
        ["composer", "--no-plugins", "--no-scripts", "--no-interaction", "audit",
         "--locked", "--no-dev", "--format=json"], capture_output=True, timeout=120,
    )
    if run.returncode not in (0, 1, 2, 3):
        raise ValueError("Composer audit failed.")
    result = json.loads(run.stdout)
    if any(marker in run.stderr.lower() for marker in
           (b"could not be fully loaded", b"from the local cache", b"failed to download", b"timed out")):
        raise ValueError("Registry response incomplete or cached after a connection failure.")
    # Older Composer versions also return a bitmask for abandoned packages.
    if not isinstance(result, dict) or "advisories" not in result or result.get("unreachable-repositories"):
        raise ValueError("Missing advisory results or an advisory repository was unreachable.")
    if run.returncode and not any(result.get(k) for k in ("advisories","abandoned","filter","cooldown")):
        raise ValueError("Composer returned an error without a reported policy result.")
    if digest != hashlib.sha256(lock.read_bytes()).hexdigest():
        raise ValueError("The lockfile changed during the audit.")
    if not isinstance(result["advisories"], (dict, list)) or (
            isinstance(result["advisories"], list) and result["advisories"]):
        raise ValueError("Invalid advisory collection.")
    return {"format":"security360-composer-1","sha256":digest,"audit":result}


if __name__ == "__main__":
    try:
        print(json.dumps(collect()))
    except (ValueError, OSError, subprocess.TimeoutExpired) as exc:
        sys.exit(f"Could not generate Composer evidence: {exc}")
