"""An enrollment can write only its own deployment's sanitized summary."""
import hashlib
import re
import secrets
import time
import uuid
from fastapi import HTTPException
from pydantic import BaseModel, ConfigDict, Field, model_validator
from db.models import Client, ComposerDeployment
from scanner.composer_review import Inventory, NativeAudit, Runtime


class Snapshot(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True)
    lock_sha256: str = Field(pattern=r"^[a-f0-9]{64}$")
    native: NativeAudit
    runtime: Runtime | None = None
    inventory: Inventory | None = None


class Upload(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True)
    attempted: int = Field(gt=0, le=2147483647)
    snapshot: Snapshot | None = None

    @model_validator(mode="after")
    def consistent(self):
        s = self.snapshot
        if self.attempted > time.time()+300:
            raise ValueError("Unexpected future timestamp")
        if s:
            n = s.native
            if (n.affected > n.production or bool(n.affected) != bool(n.advisory_ids)
                    or len(n.advisory_ids) != len(set(n.advisory_ids))
                    or (s.inventory and sum(s.inventory.model_dump().values()) != n.production)
                    or (s.runtime and not 0 <= self.attempted-s.runtime.at <= 86400)):
                raise ValueError("Inconsistent summary")
        return self


def enroll(db, client_id, label):
    if not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9 ._-]{0,79}",label):
        raise HTTPException(422,"Invalid deployment label")
    if not db.get(Client,client_id):
        raise HTTPException(404,"Unknown organization")
    token = secrets.token_urlsafe(32)
    db.add(ComposerDeployment(id=str(uuid.uuid4()), client_id=client_id,label=label,
                              credential_hash=hashlib.sha256(token.encode()).hexdigest()))
    db.commit()
    return token


def accept(db, authorization, message):
    match = re.fullmatch(r"Bearer ([A-Za-z0-9_-]{43})",authorization)
    key = hashlib.sha256(match[1].encode()).hexdigest() if match else ""
    row = db.query(ComposerDeployment).filter_by(credential_hash=key).with_for_update().first()
    if row is None:
        raise HTTPException(401,"Invalid deployment credential")
    data = message.snapshot.model_dump() if message.snapshot else None
    if row.attempted == message.attempted and row.failed == (data is None) and (data is None or row.latest["data"] == data):
        return
    if row.attempted and row.attempted >= message.attempted:
        raise HTTPException(409,"An equal or newer attempt already exists")
    row.attempted, row.failed = message.attempted, data is None
    if data is not None:
        row.latest = {"at":message.attempted,"data":data}
    db.commit()
