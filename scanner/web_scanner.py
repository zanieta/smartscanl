"""Collect response metadata and bounded HTML inventory over validated connections."""
from contextlib import ExitStack
from datetime import datetime, timezone
from http.client import HTTPResponse, HTTPException
import ipaddress
import os
import socket
import ssl
import time
from scanner.homepage_evidence import LIMIT, inventory
from scanner.page_inventory import approved_paths
from scanner.header_policy import inspect as inspect_header_policy
from urllib.parse import urljoin

import httpx
from scanner.web_checks import cookie_inventory

TIMEOUT = 8
REDIRECTS = {301, 302, 303, 307, 308}
PRIVATE = tuple(map(ipaddress.ip_network, ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "fc00::/7")))


def _url(value):
    u = httpx.URL(value)
    if u.scheme not in ("http", "https") or not u.host or u.userinfo or "%" in u.host:
        raise ValueError("Blocked: expected an HTTP(S) destination without credentials.")
    return u.copy_with(fragment=None)


def _address(host, port):
    internal = os.getenv("WEB_SCAN_ALLOW_PRIVATE", "").lower() in ("1", "true", "yes")
    answers = socket.getaddrinfo(host, port, type=socket.SOCK_STREAM)
    for _, _, _, _, addr in answers:
        ip = ipaddress.ip_address(addr[0])
        if getattr(ip, "ipv4_mapped", None):
            ip = ip.ipv4_mapped
        if not (ip.is_global and not ip.is_multicast or internal and any(ip in net for net in PRIVATE)):
            raise ValueError("Blocked: destination is outside the permitted address range.")
    if not answers:
        raise OSError("No destination address")
    return answers[0]


def _fetch(u, approved=()):
    port = u.port or (443 if u.scheme == "https" else 80)
    family, kind, proto, _, addr = _address(u.host, port)
    with ExitStack() as stack:
        sock = stack.enter_context(socket.socket(family, kind, proto))
        sock.settimeout(TIMEOUT)
        sock.connect(addr)
        tls = None
        if u.scheme == "https":
            sock = stack.enter_context(ssl.create_default_context().wrap_socket(sock, server_hostname=u.raw_host.decode()))
            cert = sock.getpeercert()
            expires = ssl.cert_time_to_seconds(cert["notAfter"])
            tls = {"issuer": ", ".join(f"{k}={v}" for part in cert.get("issuer", ()) for k,v in part),
                   "protocol": sock.version(), "cipher": sock.cipher()[0],
                   "not_after": cert["notAfter"], "days_to_expiry": int((expires-datetime.now(timezone.utc).timestamp())//86400)}
        sock.sendall(b"GET "+u.raw_path+b" HTTP/1.1\r\nHost: "+u.netloc+
                     b"\r\nUser-Agent: Security360/passive\r\nConnection: close\r\n\r\n")
        response = stack.enter_context(HTTPResponse(sock))
        response.begin()
        evidence={"status":"not assessed"}
        if (200 <= response.status < 300 and response.headers.get_content_type()=="text/html"
                and response.headers.get("Content-Encoding","identity").lower()=="identity"):
            body=bytearray()
            deadline=time.monotonic()+TIMEOUT
            complete=False
            try:
                while len(body)<=LIMIT and time.monotonic()<deadline:
                    sock.settimeout(max(.01,deadline-time.monotonic()))
                    chunk=response.read1(min(8192,LIMIT+1-len(body)))
                    if not chunk:
                        complete=not response.length
                        break
                    body.extend(chunk)
            except (OSError,HTTPException):
                pass
            evidence=inventory(body[:LIMIT],not complete,u,approved)
        return response.status, response.headers, tls, evidence


def _scope(start, current, target):
    upgrade = current.scheme == "http" and target.scheme == "https" and current.port is None and target.port is None
    if target.host != start.host or not (upgrade or (target.scheme, target.port)==(current.scheme, current.port)):
        raise ValueError("Blocked: redirect leaves the approved website scope.")


def page_coverage(page, evidence, status, paths):
    def entry(label, data, code):
        return {"page":label,"status":data.get("status","not assessed"),"http":code,
                **{k:data[k] for k in ("forms","methods","apis","parameters","outside","unapproved") if k in data}}
    rows=[entry("Submitted page",evidence,status)]
    deadline=time.monotonic()+16  # Bound admission of extra requests, not the in-flight socket timeout.
    linked=set(evidence.get("linked",()))
    results={}
    while path := next((p for p in paths if p in linked and p not in results), None):
        reason = ("Already inspected" if not page.query and page.path==path else
                  "Additional page time budget reached" if time.monotonic()>=deadline else "")
        if reason:
            results[path]={**entry(path,{"status":"skipped"},None),"reason":reason}
            continue
        try:
            code,_,_,data=_fetch(page.copy_with(raw_path=path.encode("ascii")),paths)
            if not 200<=code<300:
                data={"status":"blocked" if code in (401,403,406,429) else "redirect skipped" if code in REDIRECTS else "failed"}
            linked.update(data.get("linked",()))
            results[path]=entry(path,data,code)
        except (ValueError,OSError,HTTPException):
            results[path]=entry(path,{"status":"not assessed"},None)
    for path in paths:
        rows.append(results.get(path) or {**entry(path,{"status":"skipped"},None),"reason":"No eligible link in inspected markup"})
    return rows


def run_web_scan(url, pages=()):
    paths=approved_paths(pages)
    try:
        value = url.strip()
        start = current = _url(value if "://" in value else "https://"+value)
        chain = []
        upgraded = False
        for _ in range(6):
            # Persist origin only: query strings and paths can both contain secrets.
            chain.append(str(current.copy_with(raw_path=b"/")))
            status, headers, tls, evidence = _fetch(current,paths)
            if status in REDIRECTS:
                if not headers.get("Location"):
                    raise OSError("Missing redirect destination")
                target = _url(urljoin(str(current), headers["Location"]))
                _scope(start, current, target)
                upgraded |= current.scheme == "http" and target.scheme == "https"
                current = target
                continue
            if not 200 <= status < 300:
                raise RuntimeError(f"Scan incomplete: website returned HTTP {status}; response was not assessed.")
            safe_headers = {k:"present" for k in ("strict-transport-security","x-frame-options",
                            "x-content-type-options","referrer-policy","permissions-policy") if k in headers}
            for key in ("server","x-powered-by"):
                if key in headers:
                    safe_headers[key] = headers[key][:256]
            if "content-security-policy" in headers:
                directives = [d.strip().lower().split() for d in headers["content-security-policy"].split(";")]
                ancestors = next((d for d in directives if d[:1]==["frame-ancestors"]), [])
                safe_headers["content-security-policy"] = " ".join(ancestors) if ancestors in (
                    ["frame-ancestors","'self'"],["frame-ancestors","'none'"]) else "present"
            from hashlib import sha256
            coverage=page_coverage(current,evidence,status,paths)
            return {"header_policy_flags":inspect_header_policy(headers,current.scheme=="https"),
                    "page_coverage":coverage,"input_url":chain[0], "final_url":chain[-1], "final_key":sha256(str(current).encode()).hexdigest(), "scheme":current.scheme, "host":current.host,
                    "status_code":status, "redirect_chain":chain, "tls":tls, "homepage_evidence":evidence,
                    "http_redirects_to_https":upgraded if start.scheme=="http" else None,
                    "headers":safe_headers,"cookies":cookie_inventory(headers.get_all("Set-Cookie", []))}
        raise OSError("Redirect limit reached")
    except (httpx.InvalidURL, UnicodeError) as exc:
        raise ValueError("Blocked: invalid website URL.") from exc
    except (OSError, HTTPException) as exc:
        raise RuntimeError("Scan incomplete: no usable response within the website scope.") from exc
