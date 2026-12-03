"""Read a small, fixed Ubuntu baseline on this machine. No network or privilege escalation."""
from datetime import datetime, timezone
import hashlib
import hmac
from pathlib import Path
import platform
import re
import stat
import subprocess
from uuid import uuid4
from scanner.ubuntu_updates import local_updates
from scanner.ubuntu_services import service_snapshot
from scanner.ubuntu_policy import journal_storage, ssh_policy


PROFILE = "ubuntu-link-protection-v1"
FILE_PROFILE = "ubuntu-local-baseline-v2"
APPARMOR_PROFILE = "ubuntu-local-baseline-v3"
APPARMOR_CONTROL = "apparmor.kernel_enabled"
CONTROLS = ("protected_symlinks", "protected_hardlinks")
ACCOUNT_FILES = ("passwd", "group", "shadow", "gshadow")
PACKAGES = ("openssl", "openssh-server", "nginx", "postgresql", "libc6")


def file_policy(name):
    if name not in ACCOUNT_FILES:
        raise ValueError("Unsupported account file")
    private = name in ("shadow", "gshadow")
    return (0o026, "no group write or other read/write") if private else (0o022, "no group/other write")


def file_observation(name):
    mask, expected = file_policy(name)
    try:
        mode = (Path("/etc") / name).lstat().st_mode
    except OSError:
        mode = None
    measured = mode is not None and stat.S_ISREG(mode)
    return {"id": "file.mode." + name, "expected": expected,
            "observed": format(stat.S_IMODE(mode), "04o") if measured else None,
            "status": ("deviation" if mode & mask else "pass") if measured else "not_assessed"}


def _read(path):
    try:
        with Path(path).open("rb") as stream:
            return stream.read(128).decode("ascii").strip()
    except (OSError, UnicodeError):
        return None


def _installation():
    machine = _read("/etc/machine-id")
    if not machine or not re.fullmatch(r"[a-f0-9]{32}", machine) or machine == "0" * 32:
        return None
    return hmac.new(b"DE-Webnet Security360/Ubuntu assessment/v1", bytes.fromhex(machine),
                    hashlib.sha256).hexdigest()


def package_versions():
    try:
        result = subprocess.run(
            ["/usr/bin/dpkg-query", "-W", "-f=${Package}\t${db:Status-Status}\t${Version}\n", *PACKAGES],
            stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, timeout=5, check=False,
            env={"LC_ALL": "C", "PATH": "/usr/bin:/bin"})
    except (OSError, subprocess.TimeoutExpired):
        return {}
    # dpkg returns 1 if some of the fixed names have no record. Keep only measured versions.
    versions = {}
    if result.returncode in (0, 1):
        for line in result.stdout.decode("ascii", errors="replace").splitlines():
            fields = line.split("\t")
            if (len(fields) == 3 and fields[0] in PACKAGES and fields[1] == "installed"
                    and re.fullmatch(r"[0-9][a-zA-Z0-9.:+~_-]{0,127}", fields[2])):
                versions[fields[0]] = fields[2]
    return versions


def collect():
    os_info = platform.freedesktop_os_release() if platform.system() == "Linux" else {}
    if os_info.get("ID") != "ubuntu":
        raise ValueError("This collector requires Ubuntu.")
    controls = []
    for name in CONTROLS:
        measured = _read("/proc/sys/fs/" + name)
        status = {"1": "pass", "0": "deviation"}.get(measured, "not_assessed")
        controls.append({"id": "fs." + name, "expected": "1",
                         "observed": measured if status != "not_assessed" else None, "status": status})
    packages = package_versions()
    controls.extend(file_observation(name) for name in ACCOUNT_FILES)
    flag = _read("/sys/module/apparmor/parameters/enabled")
    controls.append({"id": APPARMOR_CONTROL, "expected": "Y",
                     "observed": flag if flag in ("Y", "N") else None,
                     "status": {"Y":"pass", "N":"deviation"}.get(flag, "not_assessed")})
    return {"scan_id": str(uuid4()), "created_at": datetime.now(timezone.utc).isoformat(),
            "profile": APPARMOR_PROFILE, "host": platform.node(), "installation": _installation(),
            "os": {"id":"ubuntu","version":os_info.get("VERSION_ID"),"codename":os_info.get("VERSION_CODENAME"),
                   "running_kernel":platform.release(), "architecture":platform.machine()},
            "security_updates":local_updates(), "service_snapshot":service_snapshot(),
            "journal_storage":journal_storage(), "ssh_policy":ssh_policy(),
            "summary": f"Ubuntu local baseline: {sum(c['status']=='deviation' for c in controls)} deviations; "
                       f"{sum(c['status']=='not_assessed' for c in controls)} controls not assessed.",
            "controls": controls, "packages": [{"name": p, "version": packages.get(p),
                "status": "observed" if p in packages else "not_assessed"} for p in PACKAGES]}
