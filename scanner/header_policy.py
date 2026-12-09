"""Flag narrow response-policy errors without retaining raw header values."""
import re


def inspect(headers, https):
    flags = []
    hsts = headers.get_all("strict-transport-security", [])
    if https and hsts:
        # Browsers use the first STS field. Only diagnose an unambiguous zero.
        directives = [part.strip() for part in hsts[0].split(";")]
        ages = [p for p in directives if re.match(r"max-age\b", p, re.I)]
        if len(ages)==1 and re.fullmatch(r'max-age\s*=\s*(?:0+|"0+")', ages[0], re.I):
            flags.append("hsts_zero")
    options = headers.get_all("x-content-type-options", [])
    if options and options[0].partition(",")[0].strip().lower() != "nosniff":
        flags.append("nosniff_invalid")
    if "content-security-policy-report-only" in headers and "content-security-policy" not in headers:
        flags.append("csp_report_only")
    return flags


ISSUES = {
    "hsts_zero": ("WEB-HSTS-ZERO","HSTS is explicitly disabled","Medium",
                  "The first HTTPS Strict-Transport-Security field sets max-age to zero.",
                  "Verify HTTPS coverage, then deploy a positive max-age in stages."),
    "nosniff_invalid": ("WEB-XCTO-VALUE","MIME sniffing protection is not enabled","Low",
                        "The first X-Content-Type-Options value is not nosniff.",
                        "Serve correct MIME types and set X-Content-Type-Options: nosniff."),
}


def quality_findings(flags):
    return [dict(id=i,title=t,severity=s,evidence=e,fix=f,category="Header policy")
            for key,(i,t,s,e,f) in ISSUES.items() if key in flags]
