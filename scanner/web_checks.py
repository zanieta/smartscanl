"""Passive web checks + banner->CVE mapping.

`parse_web_result` normalizes the raw scan (mirrors scanner/parser.py).
`run_passive_checks` applies the same rule set used in the sample report:
missing security headers, weak cookie flags, no HTTPS redirect, version-banner
disclosure, and TLS expiry.
`banner_to_targets` maps detected server software to (vendor, product) tuples
for the local CVE database (mirrors db/queries.os_to_target).
"""
import re
import hashlib
from scanner.header_policy import quality_findings
from typing import Dict, Any, List, Tuple

# Security headers we expect a hardened site to send: header -> (id, title, severity, fix)
_SECURITY_HEADERS = {
    "strict-transport-security": (
        "WEB-HSTS", "Missing HSTS header", "Medium",
        "Add 'Strict-Transport-Security: max-age=31536000; includeSubDomains' to enforce HTTPS.",
    ),
    "content-security-policy": (
        "WEB-CSP", "Missing Content-Security-Policy", "Medium",
        "Define a Content-Security-Policy to mitigate XSS and content injection.",
    ),
    "x-frame-options": (
        "WEB-XFO", "Missing X-Frame-Options", "Low",
        "Add 'X-Frame-Options: DENY' (or a CSP frame-ancestors directive) to prevent clickjacking.",
    ),
    "x-content-type-options": (
        "WEB-XCTO", "Missing X-Content-Type-Options", "Low",
        "Add 'X-Content-Type-Options: nosniff' to stop MIME-type sniffing.",
    ),
    "referrer-policy": (
        "WEB-REFPOL", "Missing Referrer-Policy", "Low",
        "Add a 'Referrer-Policy' header (e.g. strict-origin-when-cross-origin) to limit referrer leakage.",
    ),
    "permissions-policy": (
        "WEB-PERMPOL", "Missing Permissions-Policy", "Low",
        "Add a 'Permissions-Policy' header to restrict access to browser features.",
    ),
}

# Server software name (from Server / X-Powered-By banners) -> (vendor, product) in NVD terms
_PRODUCT_MAP = {
    "php": ("php", "php"),
    "apache": ("apache", "http_server"),
    "nginx": ("nginx", "nginx"),
    "openssl": ("openssl", "openssl"),
    "iis": ("microsoft", "internet_information_services"),
    "tomcat": ("apache", "tomcat"),
    "express": ("openjsf", "express"),
}

_BANNER_RE = re.compile(r"([A-Za-z][A-Za-z0-9_\-]*)\s*/\s*([0-9][0-9A-Za-z.\-]*)")
_PRODUCT_RE = re.compile(
    r"(?<![A-Za-z0-9_.-])(" + "|".join(map(re.escape, _PRODUCT_MAP)) + r")(?=$|[\s/;(),])",
    re.IGNORECASE,
)


def _parse_cookie(raw: str) -> Dict[str, Any] | None:
    """Inventory named cookies only; do not retain values or unknown attribute text."""
    parts = [p.strip() for p in raw.split(";")]
    name, sep, _ = parts[0].partition("=")
    name = name.strip()
    if not sep or not re.fullmatch(r"[!#$%&'*+.^_`|~a-zA-Z0-9-]+", name):
        return None
    flags = {"name": name, "secure": False, "httponly": False, "samesite": None}
    for part in parts[1:]:
        key, _, value = part.partition("=")
        key = key.strip().lower()
        # RFC6265bis sections 5.6 and 5.7: presence sets these flags, even "=false".
        if key in ("secure", "httponly"):
            flags[key] = True
        elif key == "samesite":
            value = value.strip().lower()
            flags[key] = value if value in ("none", "lax", "strict") else "invalid"
    return flags


def cookie_inventory(fields):
    return [cookie for field in fields if (cookie := _parse_cookie(field)) is not None]


def parse_web_result(raw: Dict[str, Any]) -> Dict[str, Any]:
    """Normalize the raw scan dict into a clean structure for checks + report."""
    headers = raw.get("headers", {})
    cookies = raw["cookies"] if "cookies" in raw else cookie_inventory(raw.get("set_cookie", []))
    return {
        "url": raw.get("input_url", "Unknown"),
        "final_url": raw.get("final_url", raw.get("input_url", "Unknown")),
        "homepage_evidence": raw.get("homepage_evidence"),
        "page_coverage":raw.get("page_coverage"),
        "header_policy_flags":raw.get("header_policy_flags",[]),
        "host": raw.get("host", "Unknown"),
        "status_code": raw.get("status_code"),
        "https": raw.get("scheme") == "https",
        "server": headers.get("server", "Unknown"),
        "powered_by": headers.get("x-powered-by", ""),
        "redirects_to_https": raw.get("http_redirects_to_https"),
        "headers": headers,
        "cookies": cookies,
        "tls": raw.get("tls"),
    }


def run_passive_checks(parsed: Dict[str, Any]) -> List[Dict[str, Any]]:
    """Apply the passive rule set. Returns a list of finding dicts."""
    flags = parsed.get("header_policy_flags") or []
    findings: List[Dict[str, Any]] = quality_findings(flags)
    headers = parsed.get("headers", {})

    # 1. Missing security headers
    for header, (cid, title, severity, fix) in _SECURITY_HEADERS.items():
        if header=="x-frame-options":
            # Only the first directive of that name is effective in a policy.
            # A report-only policy or an unrestricted ancestor list isn't a substitute.
            csp=str(headers.get("content-security-policy",""))
            ancestors=next((v.split()[1:] for v in csp.lower().split(";")
                            if v.split() and v.split()[0]=="frame-ancestors"),[])
            if ancestors in (["'self'"],["'none'"]):
                continue
        if header not in headers:
            findings.append({
                "id": cid, "title": title, "severity": severity,
                "evidence": f"Response did not include the '{header}' header.",
                "fix": fix, "category": "Security Header",
            })

    if "csp_report_only" in flags:
        for finding in findings:
            if finding["id"]=="WEB-CSP":
                finding.update(title="CSP is report-only; no enforcing response header",
                               evidence="The response supplied a report-only CSP header but no enforcing CSP header.",
                               fix="Review policy violations and deploy a tested enforcing Content-Security-Policy header.")

    # 2. Cookie flags
    for cookie_index, cookie in enumerate(parsed.get("cookies", [])):
        name = cookie["name"]
        cookie_key = hashlib.sha256(f"{name}:{cookie_index}".encode()).hexdigest()[:16]
        js_readable_csrf = name.lower() in {"xsrf-token", "csrftoken"}
        same_site = (cookie.get("samesite") or "").lower()
        if same_site == "none" and not cookie["secure"]:
            findings.append({
                "id": f"WEB-COOKIE-SECURE:{cookie_key}", "title": f"Cookie '{name}' declares SameSite=None without Secure",
                "severity": "Low", "category": "Cookie",
                "evidence": "This response declared a cross-site cookie without the required Secure attribute. This is a configuration issue, not proof of CSRF.",
                "fix": "If cross-site use is intended, serve the cookie over HTTPS with Secure. Otherwise choose Lax or Strict as appropriate.",
            })
        elif parsed.get("https") and not cookie["secure"]:
            findings.append({
                "id": f"WEB-COOKIE-SECURE:{cookie_key}", "title": f"Cookie '{name}' missing Secure flag",
                "severity": "Medium",
                "evidence": f"Set-Cookie for '{name}' has no Secure attribute on an HTTPS site.",
                "fix": f"Set the Secure attribute on the '{name}' cookie.",
                "category": "Cookie",
            })
        if not cookie["httponly"]:
            findings.append({
                "id": f"WEB-COOKIE-HTTPONLY:{cookie_key}", "title": f"Cookie '{name}' missing HttpOnly flag",
                "severity": "Informational" if js_readable_csrf else "Low",
                "evidence": f"Set-Cookie for '{name}' has no HttpOnly attribute (may be by design if JS must read it).",
                "fix": f"Set HttpOnly on '{name}' unless client-side JavaScript must read it.",
                "category": "Cookie",
            })
        if same_site and same_site not in {"lax", "strict", "none"}:
            findings.append({
                "id": f"WEB-COOKIE-SAMESITE:{cookie_key}", "title": f"Cookie '{name}' has an invalid SameSite setting",
                "severity": "Low", "category": "Cookie",
                "evidence": "The final SameSite attribute was not Strict, Lax or None. Browser defaults can apply.",
                "fix": "Set an explicit supported SameSite policy appropriate for the cookie.",
            })
        elif not same_site:
            findings.append({
                "id": f"WEB-COOKIE-SAMESITE:{cookie_key}", "title": f"Cookie '{name}' missing SameSite attribute",
                "severity": "Low",
                "evidence": f"Set-Cookie for '{name}' has no SameSite attribute.",
                "fix": f"Set SameSite=Lax (or Strict) on the '{name}' cookie to reduce CSRF risk.",
                "category": "Cookie",
            })

    # 3. No HTTP -> HTTPS redirect
    if parsed.get("redirects_to_https") is False:
        findings.append({
            "id": "WEB-NO-HTTPS-REDIRECT", "title": "No HTTP-to-HTTPS redirect",
            "severity": "Medium",
            "evidence": "The plain-HTTP endpoint did not redirect to HTTPS.",
            "fix": "Force a 301 redirect from HTTP to HTTPS at the web server / edge.",
            "category": "Transport",
        })

    # 4. Version-banner disclosure
    for label, value in (("Server", parsed.get("server", "")), ("X-Powered-By", parsed.get("powered_by", ""))):
        if value and _BANNER_RE.search(value):
            findings.append({
                "id": f"WEB-BANNER:{label.lower()}", "title": f"Software version disclosed via {label}",
                "severity": "Low",
                "evidence": f"{label}: {value}",
                "fix": f"Suppress or genericize the {label} banner so exact versions aren't exposed.",
                "category": "Info Disclosure",
            })

    # 5. TLS expiry
    tls = parsed.get("tls")
    if tls and tls.get("days_to_expiry") is not None:
        days = tls["days_to_expiry"]
        if days < 0:
            findings.append({
                "id": "WEB-TLS-EXPIRED", "title": "TLS certificate expired",
                "severity": "High",
                "evidence": f"Certificate expired {abs(days)} day(s) ago (notAfter: {tls.get('not_after')}).",
                "fix": "Renew and deploy a valid TLS certificate immediately.",
                "category": "TLS",
            })
        elif days < 30:
            findings.append({
                "id": "WEB-TLS-EXPIRING", "title": "TLS certificate expiring soon",
                "severity": "Medium",
                "evidence": f"Certificate expires in {days} day(s) (notAfter: {tls.get('not_after')}).",
                "fix": "Renew the TLS certificate before it expires.",
                "category": "TLS",
            })

    return findings


def missing_header_names(findings):
    flagged = {f["id"] for f in findings}
    return sorted(name for name, (identifier, *_) in _SECURITY_HEADERS.items() if identifier in flagged)


def banner_to_targets(parsed: Dict[str, Any]) -> List[Tuple[str, str]]:
    """Map detected server software banners to (vendor, product) tuples for the local CVE DB."""
    targets: List[Tuple[str, str]] = []
    seen = set()
    banners = f"{parsed.get('server', '')} {parsed.get('powered_by', '')}"

    for match in _PRODUCT_RE.finditer(banners):
        name = match.group(1).lower()
        target = _PRODUCT_MAP.get(name)
        if target and target not in seen:
            seen.add(target)
            targets.append(target)

    # Framework fingerprint from cookies (e.g. Laravel)
    cookie_names = " ".join(c["name"].lower() for c in parsed.get("cookies", []))
    if "laravel_session" in cookie_names and ("laravel", "laravel") not in seen:
        seen.add(("laravel", "laravel"))
        targets.append(("laravel", "laravel"))

    return targets


def banner_version(parsed: dict, vendor: str, product: str) -> str | None:
    banners = f"{parsed.get('server', '')} {parsed.get('powered_by', '')}"
    versions = {match.group(2) for match in _BANNER_RE.finditer(banners)
                if _PRODUCT_MAP.get(match.group(1).lower()) == (vendor, product)}
    return next(iter(versions)) if len(versions) == 1 else None
