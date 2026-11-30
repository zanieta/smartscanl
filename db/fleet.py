"""Inbound heartbeat only. No command queue or remote execution capability."""
from datetime import datetime, timedelta, timezone
from hashlib import sha256
import re
import secrets
from uuid import uuid4

from fastapi import HTTPException
from .models import Client, FleetScanner as Scanner
from .store import client_scope


def timestamp():
    return datetime.now(timezone.utc)


def enroll(db,user,client_id,label):
    label=label.strip()
    if not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9._ -]{0,79}",label):
        raise HTTPException(422,"Use a short descriptive scanner label.")
    if not db.get(Client,client_id): raise HTTPException(404,"Organization not found")
    secret=secrets.token_urlsafe(32)
    entry=Scanner(id=str(uuid4()),label=label,client_id=client_id,created_at=timestamp(),created_by=user.id,
                  token_hash=sha256(secret.encode()).hexdigest())
    db.add(entry)
    db.commit()
    return secret


def revoke(db,user,key):
    entry=db.query(Scanner).filter_by(id=key).with_for_update().first()
    if not entry: raise HTTPException(404,"Scanner not found")
    if not entry.revoked_at:
        entry.revoked_at,entry.revoked_by,entry.token_hash=timestamp(),user.id,None
        db.commit()


def beat(db,header):
    match=re.fullmatch(r"Bearer ([A-Za-z0-9_-]{43})",header)
    if not match: raise HTTPException(401,"Invalid scanner credential")
    row=db.query(Scanner).filter_by(token_hash=sha256(match[1].encode()).hexdigest()).with_for_update().first()
    if not row or row.revoked_at: raise HTTPException(401,"Invalid scanner credential")
    now=timestamp()
    if row.last_seen and now-row.last_seen<timedelta(seconds=30):
        raise HTTPException(429,"Heartbeat received recently",headers={"Retry-After":"30"})
    row.last_seen=now
    db.commit()


def roster(db,user,offset):
    now=timestamp()
    scoped=db.query(Scanner).filter(client_scope(Scanner.client_id,user))
    missing=scoped.filter(Scanner.revoked_at.is_(None),Scanner.last_seen < now-timedelta(minutes=15)).count()
    rows=scoped.order_by(Scanner.label,Scanner.id).offset(offset).limit(31).all()
    def status(r):
        if r.revoked_at: return "Revoked"
        if not r.last_seen: return "Never contacted"
        return "Contact overdue" if now-r.last_seen>timedelta(minutes=15) else "Recent contact"
    return [(r,status(r)) for r in rows[:30]],len(rows)>30,missing
