#!/bin/bash
# Only invoked inside a disposable copy of the already-rehearsed fresh VM.
set -euo pipefail
[[ $(hostname) == section21-browser-qa && $(systemd-detect-virt) =~ ^(kvm|qemu)$ ]]
mount -o ro,nosuid,nodev LABEL=cidata /mnt
cd /opt/vulnsense
python=.venv/bin/python
install -d -m 0755 /run/section21
ip addr add 10.254.254.1/32 dev lo
echo '10.254.254.1 fixture.example' >> /etc/hosts
openssl req -x509 -newkey rsa:2048 -nodes -days 1 -subj /CN=fixture.example \
    -addext subjectAltName=DNS:fixture.example -keyout /run/section21/key.pem -out /run/section21/fixture.crt 2>/dev/null
install -m 0644 /run/section21/fixture.crt /usr/local/share/ca-certificates/section21.crt
update-ca-certificates >/dev/null
install -m 0644 /mnt/section21_site.py /run/section21/
install -d -o vulnsense /run/section21/storage
cat >/run/section21/fixture.py <<'PY'
from pathlib import Path
from section21_site import create_site
from db.session import SessionLocal
app, _, _ = create_site(Path("/run/section21/storage"), SessionLocal)
PY
systemd-run --unit=section21-fixture --uid=vulnsense --working-directory=/opt/vulnsense \
    --setenv=PYTHONPATH=/opt/vulnsense:/run/section21 /opt/vulnsense/.venv/bin/uvicorn fixture:app --port 8876
cat >/etc/nginx/conf.d/section21.conf <<'NGINX'
server {
    listen 10.254.254.1:443 ssl;
    server_name fixture.example;
    ssl_certificate /run/section21/fixture.crt;
    ssl_certificate_key /run/section21/key.pem;
    location / { proxy_pass http://127.0.0.1:8876; }
}
NGINX
nginx -t && systemctl reload nginx
# Only in this network-isolated disposable guest. No change to installer defaults.
sed -i 's/^WEB_SCAN_ALLOW_PRIVATE=0/WEB_SCAN_ALLOW_PRIVATE=1/;s|^OLLAMA_BASE_URL=.*|OLLAMA_BASE_URL=http://127.0.0.1:1|' .env
"$python" - <<'PY'
import json
from dotenv import load_dotenv
load_dotenv(".env")
import auth
from db.models import User, Client, ClientMembership, ScanToken
from db.session import SessionLocal
with open("/mnt/login.json") as f: qa=json.load(f)
with SessionLocal.begin() as db:
    if not db.query(User).filter_by(username="section21-qa").first():
        user=User(username="section21-qa",role="analyst",is_active=True,totp_secret=qa["totp"],
                  password_hash=auth.hash_password(qa["password"]))
        client=Client(name="Section 2.1 acceptance")
        db.add_all([user,client]); db.flush()
        db.add_all([ClientMembership(user_id=user.id,client_id=client.id),
                    ScanToken(token=qa["token"],client_id=client.id,scan_limit=2)])
PY
systemctl restart vulnsense
curl -fsS --retry 15 --retry-all-errors --retry-delay 1 https://fixture.example/ >/dev/null
curl -fsS --retry 15 --retry-all-errors --retry-delay 1 http://localhost/login >/dev/null
echo SECTION21-INSTALLED-READY >/dev/ttyS0
