"""Optional local model: select a reviewed topic, never generate or execute commands."""
import json
import os
from threading import BoundedSemaphore
from urllib.parse import urlsplit

import httpx

TOPICS = ("Prerequisites", "Backup", "Manual change and impact", "Rollback", "Verification")
_slots = BoundedSemaphore(1)


def suggest_focus(control, guide):
    uri = os.getenv("OLLAMA_BASE_URL","http://localhost:11434").rstrip("/")
    try:
        parts = urlsplit(uri)
        _ = parts.port
    except ValueError:
        return None
    if (parts.scheme not in ("http","https") or parts.hostname not in ("localhost","127.0.0.1","::1")
            or parts.username or parts.password or parts.path or parts.query or parts.fragment):
        return None
    if not _slots.acquire(blocking=False):
        return None
    try:
        payload={"model":os.getenv("OLLAMA_MODEL") or "gpt-oss:latest","stream":False,
                 "format":{"type":"object","properties":{"topic":{"type":"string","enum":list(TOPICS)}},
                           "required":["topic"],"additionalProperties":False},
                 "messages":[{"role":"system","content":"Select one review topic that deserves emphasis before this manual remediation. Return JSON only."},
                             {"role":"user","content":json.dumps({"control":control,"observed":guide["observed"],"expected":guide["expected"]})}],
                 "options":{"temperature":0,"num_predict":96,"num_ctx":2048}}
        with httpx.Client(trust_env=False,timeout=httpx.Timeout(20,connect=2),follow_redirects=False) as client:
            with client.stream("POST",uri+"/api/chat",json=payload) as res:
                res.raise_for_status()
                body=bytearray()
                for chunk in res.iter_bytes():
                    if len(body)+len(chunk)>32768: return None
                    body.extend(chunk)
        topic=json.loads(json.loads(body)["message"]["content"])["topic"]
        return topic if topic in TOPICS else None
    except (httpx.HTTPError,ValueError,KeyError,TypeError):
        return None
    finally:
        _slots.release()
