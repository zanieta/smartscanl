import os
from pathlib import Path

import pytest


@pytest.mark.skipif(os.getenv("RUN_CONSOLE_BROWSER") != "1", reason="Local browser acceptance")
def test_access_import_rejects_ambiguous_evidence():
    from playwright.sync_api import sync_playwright
    with sync_playwright() as pw:
        browser = pw.chromium.launch()
        page = browser.new_page()
        page.add_script_tag(path=str(Path(__file__).resolve().parents[1]/"static"/"access-review.js"))
        def read(xml):
            return page.evaluate("""async xml => {
                try { return await Security360Access(new File([xml], 'junit.xml'), 'https://fixture.example/'); }
                catch (error) { return {error:error.message}; }
            }""", xml)
        def suite(cases, origin="https://fixture.example"):
            return f'<testsuite name="security360.access@{origin}">{cases}</testsuite>'
        case = '<testcase name="test_other_user_denied"/>'
        meta='<properties><property name="security360.release" value="qa-2"/></properties>'
        assert read(suite(meta+case))["release"]=="qa-2"
        assert "error" in read(suite(meta+meta+case))
        for invalid in [suite(case, "https://other.example"), suite(case+case),
                        suite(""), suite(case)[:-3], "<!DOCTYPE test>"+suite(case)]:
            assert "error" in read(invalid)
        for state, expected in [("<error/>","error"),("<skipped/>","not assessed"),
                                ("<unexpected/>","error"),("<failure/>","failed")]:
            actual = read(suite(f'<testcase name="test_other_user_denied">{state}</testcase>'))
            assert actual == {"test_anonymous_denied":"not assessed","test_other_user_denied":expected,
                              "test_signed_out_denied":"not assessed"}
        assert read(suite('<testcase name="test_other_user_denied" status="notrun"/>'))["test_other_user_denied"]=="error"
        browser.close()
