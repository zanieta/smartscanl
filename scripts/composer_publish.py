"""Deliver aggregate evidence over verified TLS, without redirects or raw package names."""
from http.client import HTTPSConnection, HTTPConnection
import json
import os
import re
import stat
from urllib.parse import urlsplit


def payload(envelope):
    f = envelope["refresh"]
    body = {"attempted":f["attempted"], "snapshot":None}
    if f["failed"]:
        return body
    groups = envelope["audit"]["advisories"] or {}
    ids = set()
    for rows in groups.values():
        for row in rows.values() if isinstance(rows,dict) else rows:
            ids.add(next(v for v in (row.get("cve"),row.get("advisoryId")) if isinstance(v,str) and
                         re.fullmatch(r"CVE-[0-9]{4}-[0-9]{4,10}|(?:PKSA|GHSA)(?:-[A-Za-z0-9]{4}){3}",v)))
    body["snapshot"] = dict(lock_sha256=envelope["sha256"],native=dict(production=f["production"],
        affected=len(groups),advisory_ids=sorted(ids),ignored_present=bool(envelope["audit"].get("ignored-advisories"))),
        runtime={k:f["runtime"][k] for k in ("sapi","version","at")} if f.get("runtime") else None,
        inventory={k:f["inventory"][k] for k in ("matched","different","missing")} if f.get("inventory") else None)
    return body


def publish(envelope,base,path):
    url=urlsplit(base)
    loopback=url.scheme=="http" and url.hostname in ("localhost","127.0.0.1","::1")
    if (not url.hostname or url.username is not None or url.password is not None or url.query or url.fragment
            or url.path not in ("","/") or not (loopback or url.scheme=="https")):
        raise ValueError("A trusted HTTPS origin is required")
    with os.fdopen(os.open(path,os.O_RDONLY|os.O_NONBLOCK|os.O_NOFOLLOW),"rb") as file:
        s=os.fstat(file.fileno())
        if not stat.S_ISREG(s.st_mode) or s.st_uid!=os.geteuid() or s.st_mode&0o077:
            raise ValueError("Expected an owner-only credential file")
        token=file.read(46).rstrip(b"\r\n")
        if not re.fullmatch(rb"[A-Za-z0-9_-]{43}",token) or file.read(1):
            raise ValueError("Invalid credential")
    conn=(HTTPConnection if loopback else HTTPSConnection)(url.hostname,url.port,timeout=10)
    try:
        conn.request("POST","/api/composer-deployments/refresh",json.dumps(payload(envelope)),
                     {"Content-Type":"application/json","Authorization":"Bearer "+token.decode("ascii")})
        if conn.getresponse().status!=204:
            raise ValueError("Server rejected upload")
    finally:
        conn.close()
