from email.message import Message

import pytest

from scanner.header_policy import inspect
from scanner.web_checks import parse_web_result, run_passive_checks, missing_header_names


@pytest.mark.parametrize("values,https,expected",[
    ([("Strict-Transport-Security","includeSubDomains; max-age=00")],True,["hsts_zero"]),
    ([("Strict-Transport-Security",'Max-Age="0"')],True,["hsts_zero"]),
    ([("Strict-Transport-Security","max-age=0")],False,[]),
    ([("Strict-Transport-Security","max-age=60"),("Strict-Transport-Security","max-age=0")],True,[]),
    ([("X-Content-Type-Options","NOSNIFF")],True,[]),
    ([("X-Content-Type-Options","invalid, nosniff")],True,["nosniff_invalid"]),
    ([("Content-Security-Policy-Report-Only","report-uri /private")],True,["csp_report_only"]),
    ([("Content-Security-Policy-Report-Only","x"),("Content-Security-Policy","default-src 'self'")],True,[]),
])
def test_policy_values(values,https,expected):
    headers=Message()
    for key,value in values:
        headers[key]=value
    assert inspect(headers,https)==expected


def test_policy_findings_are_not_missing_headers():
    parsed=parse_web_result({"scheme":"https","headers":{"strict-transport-security":"present",
        "x-content-type-options":"present"},"header_policy_flags":["hsts_zero","nosniff_invalid","csp_report_only"]})
    findings=run_passive_checks(parsed)
    assert {f["id"] for f in findings} >= {"WEB-HSTS-ZERO","WEB-XCTO-VALUE","WEB-CSP"}
    assert "report-only" in next(f["title"] for f in findings if f["id"]=="WEB-CSP")
    assert not set(missing_header_names(findings)) & {"strict-transport-security","x-content-type-options"}
    assert "content-security-policy" in missing_header_names(findings)


def test_component_provenance_and_visible_controls():
    from scanner.homepage_evidence import inventory
    result=inventory(b'<meta name="generator" content="WordPress 6.4.2">'
        b'<script src="/bootstrap@4.0.0/dist/bootstrap.min.js?secret-key"></script>'
        b'<input type="password" value="private-password"><input type="file">',False)
    assert result["assets"][0]["source"]=="asset path" and result["assets"][0]["version"]=="4.0.0"
    assert result["generators"]==[{"name":"WordPress","version":"6.4.2"}]
    assert result["upload_controls"]==result["password_controls"]==1
    assert not any(secret in repr(result) for secret in ("private-password","secret-key"))
