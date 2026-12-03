"""Informational on-disk policy only. Do not probe services or read journal entries."""
import re
import subprocess


def _output(argv):
    try:
        result = subprocess.run(argv, capture_output=True, timeout=4, check=False,
                                env={"LC_ALL":"C", "PATH":"/usr/sbin:/usr/bin:/bin",
                                     "SYSTEMD_COLORS":"0"}, stdin=subprocess.DEVNULL)
        if result.returncode or result.stderr.strip() or len(result.stdout) > 262144:
            return None
        return result.stdout.decode("utf-8")
    except (OSError, UnicodeError, subprocess.TimeoutExpired):
        return None


def journal_storage():
    text = _output(["/usr/bin/systemd-analyze","--no-pager","cat-config","systemd/journald.conf"])
    unknown = {"policy":"Not assessed"}
    if not text:
        return unknown
    source, section, result = None, None, None
    for raw in text.splitlines():
        line = raw.strip()
        if re.fullmatch(r"# /(?:etc|run|usr/local/lib|usr/lib|lib)/systemd/journald\.conf(?:\.d/[\w.-]+\.conf)?", line):
            source, section = line[2:], None
        elif line.startswith("# /") and "journald.conf" in line:
            return unknown  # Unrecognized source boundary: do not attribute to a prior file.
        elif line.startswith(("#",";")) or not line:
            continue
        elif line.endswith("\\"):
            return unknown  # Do not misinterpret a continued line as a separate setting.
        elif line.startswith("["):
            section = line
        elif section == "[Journal]" and "=" in line:
            key,value = (part.strip() for part in line.split("=",1))
            if key == "Storage":
                label = {"auto":"Automatic","none":"Disabled","volatile":"Volatile","persistent":"Persistent"}.get(value)
                result = {"policy":label,"source":source} if label and source else unknown
    if result is not None:
        return result
    return {"policy":"Automatic","source":"Default (no explicit Storage setting)"} if source else unknown


def ssh_policy():
    text = _output(["/usr/sbin/sshd","-T"])
    accepted = {"permitrootlogin":{"yes","no","without-password","prohibit-password","forced-commands-only"},
                "passwordauthentication":{"yes","no"}, "pubkeyauthentication":{"yes","no"}}
    values = {}
    for line in (text or "").splitlines():
        fields = line.split()
        if len(fields)==2 and fields[1] in accepted.get(fields[0], ()):
            values[fields[0]] = fields[1]
    return {"status":"Observed","settings":values} if values.keys()==accepted.keys() else {"status":"Not assessed"}
