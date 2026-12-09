#!/bin/bash
set -Eeuo pipefail
umask 077
mode=$1
baseline=${2:-2026.11.29-rc10}
[[ $(systemd-detect-virt) == kvm || $(systemd-detect-virt) == qemu ]]
[[ $(hostname) == security360-qa-* && ! -e /opt/vulnsense ]]
dir=/run/security360-qa
stage=prepare
say() { printf 'SECURITY360-QA %s %s\n' "$mode" "$*" >/dev/ttyS0; }
finish() {
    code=$?
    if ((code)); then
        say "FAIL at $stage (exit $code)"
        # Report only the assertion location, never credentials or HTTP bodies.
        grep -E 'File ".*/installed_cookie_gate\.py", line [0-9]+, in ' /root/qa-install.log | tail -1 >/dev/ttyS0 || true
        grep -E '^AssertionError: network gate: status=[a-z]+, count=[0-9]+$' /root/qa-install.log | tail -1 >/dev/ttyS0 || true
        journalctl -u vulnsense.service -o cat --no-pager | grep -oE 'Network workflow failed type=[A-Za-z]+' | tail -1 >/dev/ttyS0 || true
        grep -E 'ERROR: (No matching distribution|Could not find a version)|Failed to fetch|Unable to locate package|curl: \([0-9]+\)|does not support|requires zstd' /root/qa-install.log | tail -5 >/dev/ttyS0 || true
    fi
    sync
    systemctl poweroff --no-block
}
trap finish EXIT
exec >/root/qa-install.log 2>&1
install -d /srv/candidate /srv/previous
tar xzf "$dir/candidate.tgz" -C /srv/candidate
tar xzf "$dir/previous.tgz" -C /srv/previous
base=/srv/candidate
if [[ $mode == upgrade ]]; then
    base=/srv/previous
    export HOME=/root
    [[ $(cat "$base/VERSION") == "$baseline" ]]
fi
export APP_HOST=localhost NVD_API_KEY='' RUN_FULL_SYNC=no OLLAMA_MODEL=smollm2:135m
export ADMIN_PASSWORD=$(openssl rand -hex 24) BREAKGLASS_PASSWORD=$(openssl rand -hex 24)
stage=setup
say "starting unmodified setup.sh, version $(cat "$base/VERSION")"
timeout 1500 bash "$base/install/setup.sh" &
pid=$!
while kill -0 "$pid" 2>/dev/null; do
    sleep 12
    last=$(grep -E '\[setup\]|\[ollama\]' /root/qa-install.log | tail -1 | tr -cd '[:alnum:][:space:].:-' | tail -c 140 || true)
    say "setup: $last"
done
wait "$pid"
cd /opt/vulnsense
systemctl is-active --quiet vulnsense.service
curl --fail --silent --retry 15 --retry-all-errors --retry-delay 2 --max-time 5 http://localhost/login >/dev/null
if [[ $mode == upgrade ]]; then
    stage=preserve
    openssl req -x509 -newkey rsa:2048 -nodes -days 1 -subj /CN=localhost \
        -addext subjectAltName=DNS:localhost -keyout /etc/ssl/private/qa.key -out /etc/ssl/certs/qa.crt
    chmod 600 /etc/ssl/private/qa.key
    sed -i '/listen 80;/a\    listen 443 ssl;\n    ssl_certificate /etc/ssl/certs/qa.crt;\n    ssl_certificate_key /etc/ssl/private/qa.key;' /etc/nginx/sites-available/vulnsense
    sed -i 's/^COOKIE_SECURE=0/COOKIE_SECURE=1/' .env
    nginx -t && systemctl reload nginx
    systemctl restart vulnsense
    runuser -u postgres -- psql -X -v ON_ERROR_STOP=1 -d vulnsense -c "INSERT INTO clients(name) VALUES ('QA-upgrade-marker')"
    oldenv=$(sha256sum .env)
    runuser -u postgres -- psql -X -v ON_ERROR_STOP=1 -d vulnsense -c "INSERT INTO scans(scan_id, scan_type, target, payload) VALUES ('qa-upgrade-host','pc','legacy.example','{\"host\":\"legacy.example\"}')"
    oldproxy=$(sha256sum /etc/nginx/sites-available/vulnsense)
    stage=upgrade
    say "applying candidate update to installed $baseline"
    timeout 600 bash /srv/candidate/install/update.sh /srv/candidate
    [[ $(sha256sum .env) == "$oldenv" && $(sha256sum /etc/nginx/sites-available/vulnsense) == "$oldproxy" ]]
    [[ $(runuser -u postgres -- psql -XAt -d vulnsense -c "SELECT count(*) FROM assets WHERE identity='legacy.example' AND client_id IS NULL") == 1 ]]
    [[ $(runuser -u postgres -- psql -XAt -d vulnsense -c "SELECT count(*) FROM clients WHERE name='QA-upgrade-marker'") == 1 ]]
    backups=(/var/backups/vulnsense-update-*/database.dump)
    [[ ${#backups[@]} == 1 ]]
    runuser -u postgres -- createdb qa_restore
    runuser -u postgres -- pg_restore --exit-on-error --no-owner -d qa_restore <"${backups[0]}"
    for database in vulnsense qa_restore; do
        [[ $(runuser -u postgres -- psql -XAt -d "$database" -c "SELECT count(*) FROM scans WHERE scan_id='qa-upgrade-host' AND payload::json->>'host'='legacy.example'") == 1 ]]
    done
    [[ $(runuser -u postgres -- psql -XAt -d qa_restore -c "SELECT count(*) FROM clients WHERE name='QA-upgrade-marker'") == 1 ]]
    SSL_CERT_FILE=/etc/ssl/certs/qa.crt .venv/bin/python scripts/smoke_stack.py --env-file .env --base-url https://localhost
fi
stage=verify
cmp VERSION /srv/candidate/VERSION
for unit in postgresql nginx vulnsense.service vulnsense-sync.timer; do systemctl is-active --quiet "$unit"; done
nginx -t
if [[ $mode == fresh ]]; then
    .venv/bin/python scripts/smoke_stack.py --env-file .env --base-url http://localhost
fi
curl -fsS --retry 10 --retry-all-errors http://localhost/login >/dev/null
runuser -u vulnsense -- .venv/bin/python -m scripts.ubuntu_evidence | .venv/bin/python -c 'import json,sys; r=json.load(sys.stdin); assert r["os"]["id"]=="ubuntu" and r["os"]["running_kernel"] and r["security_updates"]["status"] in {"observed","stale_index"}'
stage=guide-model
topic=$(OLLAMA_BASE_URL=http://localhost:11434 OLLAMA_MODEL=smollm2:135m .venv/bin/python -c 'from agent.guide_focus import suggest_focus; print(suggest_focus("file.mode.shadow",{"observed":"0644","expected":"no group write or other read/write"}) or "Unavailable")')
say "small-model review focus: $topic"
stage=cookie-report
# Local fixture only, in a VM discarded after this gate. Never edit a deployed .env.
ip address add 10.254.254.2/32 dev lo
install -d /run/systemd/system/vulnsense.service.d
install -o root -g vulnsense -m 0640 .env /run/section21-cookie.env
sed -i -e 's/^WEB_SCAN_ALLOW_PRIVATE=.*/WEB_SCAN_ALLOW_PRIVATE=1/' \
       -e 's|^OLLAMA_BASE_URL=.*|OLLAMA_BASE_URL=http://127.0.0.1:1|' /run/section21-cookie.env
sed -i -e '/^NETWORK_DISCOVERY_ENABLED=/d' -e '/^NETWORK_DISCOVERY_CIDRS=/d' /run/section21-cookie.env
printf '%s\n' 'NETWORK_DISCOVERY_ENABLED=1' 'NETWORK_DISCOVERY_CIDRS=10.254.254.2/32' >>/run/section21-cookie.env
# Rehearsal only: exercise the real queue and database with zero network probes.
install -d -m 0755 /opt/section21-fixture-bin
printf '%s\n' '#!/bin/sh' 'sleep 2' 'printf "%s\n" "<nmaprun/>"' >/opt/section21-fixture-bin/nmap
chmod 0755 /opt/section21-fixture-bin/nmap
printf '%s\n' '[Service]' 'Environment="PATH=/opt/section21-fixture-bin:/usr/local/bin:/usr/bin:/bin"' 'BindReadOnlyPaths=/run/section21-cookie.env:/opt/vulnsense/.env' 'IPAddressDeny=any' 'IPAddressAllow=localhost' 'IPAddressAllow=10.254.254.2/32' >/run/systemd/system/vulnsense.service.d/cookie.conf
systemctl daemon-reload && systemctl restart vulnsense
curl -fsS --retry 15 --retry-all-errors --retry-delay 1 http://localhost/login >/dev/null
PYTHONPATH=/opt/vulnsense .venv/bin/python /srv/candidate/tests/installed_cookie_gate.py "$mode"
say "cookie gate passed: two scans, two policy findings per scan, no sentinel in JSON or HTML"
if [[ -f "$dir/browser-qa.tgz" ]]; then
    stage=contract-browser-dependencies
    qa_tools=$(mktemp -d /var/tmp/browser-qa.XXXXXXXX)
    tar xzf "$dir/browser-qa.tgz" --no-same-owner -C "$qa_tools"
    export PYTHONPATH="/opt/vulnsense:$qa_tools/libs" PLAYWRIGHT_BROWSERS_PATH="$qa_tools/browsers"
    .venv/bin/python -m playwright install-deps chromium
    stage=contract-browser
    .venv/bin/python /srv/candidate/tests/installed_contract_gate.py "$mode"
    say "PASS OpenAPI browser import: positive, unresolved and unknown counts; no raw contract in request or saved report"
fi
say "PASS installed version $(cat VERSION), database, Nginx, login, service, timer and collector"
