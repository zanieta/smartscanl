#!/usr/bin/env bash
# Run from the checkout with its QA Python, Chromium and throwaway PostgreSQL DB.
set -euo pipefail
cd "$(dirname "$0")/.."
: "${TEST_DATABASE_URL:?Use the dedicated vulnsense_test PostgreSQL database}"
: "${SECTION21_ARTIFACTS:?Choose an empty output directory for this run}"
python_cmd=${QA_PYTHON:-python}
"$python_cmd" -c 'import graphql, playwright, pytest'
mkdir -p "$SECTION21_ARTIFACTS"
export SECTION21_ARTIFACTS="$(cd "$SECTION21_ARTIFACTS" && pwd)"
[[ ! -e "$SECTION21_ARTIFACTS/controls.xml" ]] || { echo "Use a fresh output directory." >&2; exit 2; }
"$python_cmd" -m pytest -q tests/test_section21_site.py \
    -o junit_suite_name=security360.access@https://fixture.example --junitxml="$SECTION21_ARTIFACTS/controls.xml"
"$python_cmd" -m pytest -q tests/test_section21_workflow.py
