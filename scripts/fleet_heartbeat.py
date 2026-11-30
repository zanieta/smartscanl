"""Send one contact signal. No inventory, host identity or scan data is sent."""
import argparse
import os
import re
import stat
import sys
from urllib.parse import urlsplit
import httpx


def send(base,path):
    u=urlsplit(base)
    if (not u.hostname or u.username or u.password or u.query or u.fragment or u.path not in ("","/")
            or not (u.scheme=="https" or (u.scheme=="http" and u.hostname in ("127.0.0.1","::1","localhost")))):
        raise ValueError("Use a trusted HTTPS server (HTTP is allowed only on loopback).")
    with os.fdopen(os.open(path,os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK),"rb") as f:
        info=os.fstat(f.fileno())
        if not stat.S_ISREG(info.st_mode) or info.st_uid!=os.geteuid() or info.st_mode&0o077:
            raise ValueError("Credential file must be regular, owned by this account and private.")
        token=f.read(46).rstrip(b"\r\n")
        if not re.fullmatch(rb"[A-Za-z0-9_-]{43}",token) or f.read(1):
            raise ValueError("Invalid credential file.")
    with httpx.Client(trust_env=False,timeout=5,follow_redirects=False) as client:
        response=client.post(base.rstrip("/")+"/api/fleet/heartbeat",headers={"Authorization":"Bearer "+token.decode("ascii")})
    if response.status_code!=204: raise ValueError(f"Heartbeat not accepted (HTTP {response.status_code}).")


if __name__=="__main__":
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--server",required=True)
    parser.add_argument("--credential-file",required=True)
    args=parser.parse_args()
    try:
        send(args.server,args.credential_file)
    except (OSError,ValueError,httpx.HTTPError) as exc:
        print(f"Heartbeat failed: {type(exc).__name__}: {exc}",file=sys.stderr)
        sys.exit(1)
    print("Heartbeat accepted.")
