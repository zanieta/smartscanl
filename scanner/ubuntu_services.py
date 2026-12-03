"""Read selected unit states, without reading logs or changing services."""
from pathlib import Path
import subprocess

UNITS = ("systemd-journald.service", "rsyslog.service", "auditd.service", "ssh.service")
STATES = {"active", "inactive", "failed", "activating", "deactivating", "reloading"}


def service_snapshot():
    if not Path("/run/systemd/system").is_dir():
        return {"status": "unsupported", "units": {}}
    try:
        result = subprocess.run(
            ["/usr/bin/systemctl", "show", "--no-pager", "--property=Id,LoadState,ActiveState", *UNITS],
            capture_output=True, text=True, timeout=4, check=False, env={"LC_ALL":"C","PATH":"/usr/bin:/bin"})
    except (OSError, subprocess.TimeoutExpired, UnicodeError):
        return {"status":"unavailable", "units":{}}
    # systemctl may return nonzero for a missing unit while reporting other units.
    units = dict.fromkeys(UNITS, "unavailable")
    for block in result.stdout.strip().split("\n\n"):
        fields = dict(line.split("=", 1) for line in block.splitlines() if "=" in line)
        name = fields.get("Id")
        if name not in units:
            continue
        if fields.get("LoadState") == "not-found":
            units[name] = "not installed"
        elif fields.get("LoadState") == "loaded" and fields.get("ActiveState") in STATES:
            units[name] = fields["ActiveState"]
    return {"status":"observed" if "unavailable" not in units.values() else "incomplete", "units":units}
