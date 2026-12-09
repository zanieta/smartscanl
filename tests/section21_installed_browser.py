"""Local QA driver: only loopback QEMU port and disposable account."""
import json
from pathlib import Path
import sys
from email.utils import parsedate_to_datetime

import pyotp
from playwright.sync_api import sync_playwright


def run(port, qa, artifacts):
    base=f"http://127.0.0.1:{int(port)}"
    with sync_playwright() as pw:
        browser=pw.chromium.launch()
        page=browser.new_page()
        page.goto(base+"/login")
        page.locator("#username").fill("section21-qa")
        page.locator("#password").fill(qa["password"])
        page.locator('button[type="submit"]').click()
        page.wait_for_url("**/2fa/verify")
        clock=page.request.get(base+"/login").headers["date"]
        with page.expect_response(lambda r:r.url==base+"/2fa/verify" and r.request.method=="POST") as verify:
            # The real sign-in page submits automatically on the sixth digit.
            page.locator("#code").fill(pyotp.TOTP(qa["totp"]).at(parsedate_to_datetime(clock)))
        assert verify.value.status==303 and "error" not in verify.value.headers.get("location",""), "MFA did not confirm"
        page.wait_for_url(base+"/")
        ids=[]
        for _ in range(2):
            page.goto(base+"/web")
            page.locator("#token").select_option(qa["token"])
            page.locator("#url").fill("https://fixture.example")
            page.locator("#approved-pages").fill("/about,/team")
            page.get_by_text("Optional deployment evidence",exact=True).click()
            page.locator("#access-file").set_input_files(artifacts/"controls.xml")
            with page.expect_response(lambda r:r.url==base+"/scan-web" and r.request.method=="POST",timeout=90000) as res:
                page.locator("#submit-btn").click()
            assert res.value.ok, f"Scan returned {res.value.status}"
            page.wait_for_url("**/web-report/*/html")
            sid=page.url.split("/")[-2]
            report=page.request.get(base+"/web-report/"+sid).json()
            assert len(report["access_review"])==13 and set(report["access_review"].values())=={"passed"}
            assert [row["http"] for row in report["page_coverage"]]==[200]*3
            ids.append(sid)
        assert ids[0]!=ids[1]
        for sid in ids:
            assert page.request.get(base+"/web-report/"+sid).json()["scan_id"]==sid
        pdf=page.request.get(base+"/web-report/"+ids[-1]+"/pdf")
        assert pdf.ok and pdf.body().startswith(b"%PDF")
        (artifacts/"installed-fixture-report.pdf").write_bytes(pdf.body())
        panel=page.get_by_role("region",name="Application access tests")
        assert panel.locator("dd").all_text_contents()==["passed"]*13
        panel.screenshot(path=str(artifacts/"installed-control-results.png"))
        browser.close()
        print("Installed Nginx UI: MFA, 2 scans, 2 saved reports, 13 controls, PDF export passed.")


if __name__=="__main__":
    run(sys.argv[1],json.loads(Path(sys.argv[2]).read_text()),Path(sys.argv[3]))
