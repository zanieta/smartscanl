"""Ubuntu deployment-side Composer refresh. Run from the trusted release directory."""
import argparse
import fcntl
import hashlib
import json
import os
from pathlib import Path
import re
import subprocess
import tempfile
import time

if __package__:
    from .composer_evidence import collect
else:
    from composer_evidence import collect


def read_json(path):
    with path.open("rb") as stream:
        data = stream.read(2 * 1024 * 1024 + 1)
    if len(data) > 2 * 1024 * 1024:
        raise ValueError("Evidence exceeds size limit")
    return json.loads(data)


def versions(rows):
    if not isinstance(rows, list) or len(rows) > 10000:
        raise ValueError("Invalid package inventory")
    result = {}
    for row in rows:
        if not isinstance(row, dict):
            raise ValueError("Invalid package entry")
        name, version = row.get("name"), row.get("version")
        if not isinstance(name, str) or not isinstance(version, str) or not version or name in result:
            raise ValueError("Invalid or duplicate package")
        result[name] = version
    return result


def deployment(digest, sample, now):
    lock = versions(read_json(Path("composer.lock"))["packages"])
    inventory = runtime = None
    manifest = Path("vendor/composer/installed.json")
    if manifest.is_file():
        raw = read_json(manifest)
        installed = versions(raw["packages"] if isinstance(raw, dict) else raw)
        matched = sum(installed.get(n) == v for n, v in lock.items())
        missing = len(lock.keys() - installed.keys())
        inventory = dict(matched=matched, missing=missing, different=len(lock)-matched-missing)
    if sample and sample.is_file():
        try:
            raw = read_json(sample)
        except (ValueError, OSError):
            raw = None
        if (isinstance(raw, dict) and raw.get("sha256") == digest and
                raw.get("sapi") in ("fpm-fcgi", "apache2handler", "cgi-fcgi", "litespeed") and
                isinstance(raw.get("version"), str) and re.fullmatch(r"[0-9]{1,3}(\.[0-9]{1,3}){2}", raw["version"]) and
                type(raw.get("at")) is int and 0 <= now - raw["at"] <= 86400):
            runtime = {k:raw[k] for k in ("version","sapi","at")}
    return dict(inventory=inventory, runtime=runtime)


def check_audit(result, lock):
    groups = result["audit"]["advisories"]
    if groups == []:
        return
    if not isinstance(groups, dict):
        raise ValueError("Invalid advisory groups")
    ids = set()
    for name, rows in groups.items():
        if name not in lock or not isinstance(rows, (dict, list)) or not rows:
            raise ValueError("Unrecognized production advisory group")
        for row in rows.values() if isinstance(rows, dict) else rows:
            if not isinstance(row, dict) or row.get("packageName") != name:
                raise ValueError("Invalid advisory entry")
            ids.add(next((v for v in (row.get("cve"), row.get("advisoryId")) if isinstance(v, str) and
                          re.fullmatch(r"CVE-[0-9]{4}-[0-9]{4,10}|(?:PKSA|GHSA)(?:-[A-Za-z0-9]{4}){3}", v)), None))
    if None in ids or len(ids) > 500:
        raise ValueError("Unsupported advisory identifiers")


def save(path, value):
    with tempfile.NamedTemporaryFile(dir=path.parent, delete=False) as stream:
        temp = Path(stream.name)
        try:
            stream.write(json.dumps(value).encode())
            stream.flush()
            os.fsync(stream.fileno())
        except BaseException:
            temp.unlink(missing_ok=True)
            raise
    try:
        os.replace(temp, path)
    finally:
        temp.unlink(missing_ok=True)


def refresh(state, sample=None):
    state.mkdir(mode=0o700, parents=True, exist_ok=True)
    output = state / "audit.json"
    with (state / "refresh.lock").open("a") as guard:
        fcntl.flock(guard, fcntl.LOCK_EX)
        previous = read_json(output) if output.exists() else {}
        now = int(time.time())
        try:
            result = collect()
            production = versions(read_json(Path("composer.lock"))["packages"])
            check_audit(result, production)
            host = deployment(result["sha256"], sample, now)
            if hashlib.sha256(Path("composer.lock").read_bytes()).hexdigest() != result["sha256"]:
                raise ValueError("Deployment changed during refresh")
            result["refresh"] = dict(success=now, attempted=now, failed=False, production=len(production), **host)
            if len(json.dumps(result).encode()) > 2 * 1024 * 1024:
                raise ValueError("Evidence exceeds import limit")
        except (ValueError, KeyError, TypeError, OSError, subprocess.TimeoutExpired):
            # Preserve the successful audit, its lock hash and measurements together.
            previous.setdefault("refresh", {"success":None}).update(attempted=now, failed=True)
            save(output, previous)
            return False
        save(output, result)
        return True


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--state", type=Path, required=True)
    parser.add_argument("--runtime-sample", type=Path)
    args = parser.parse_args()
    ok = refresh(args.state, args.runtime_sample)
    if os.environ.get("SECURITY360_SERVER") or os.environ.get("SECURITY360_CREDENTIAL"):
        from composer_publish import publish
        try:
            publish(read_json(args.state/"audit.json"),os.environ.get("SECURITY360_SERVER",""),
                    os.environ.get("SECURITY360_CREDENTIAL",""))
        except (OSError, ValueError, KeyError, TypeError, ConnectionError):
            parser.exit(1,"Summary delivery failed. Check enrollment, TLS and connectivity. Local evidence retained.\n")
    if not ok:
        parser.exit(1, "Refresh failed; no new advisory result was recorded.\n")
