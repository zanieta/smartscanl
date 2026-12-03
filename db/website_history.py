"""Comparable response observations. Never use AI summaries or CVE counts as evidence of a fix."""
from hashlib import sha256

import httpx

from db.models import WebsiteMeasurement as M
from db.store import client_scope


def identity(url):
    value = url.strip()
    u = httpx.URL(value if "://" in value else "https://" + value).copy_with(fragment=None)
    origin = str(u.copy_with(raw_path=b"/"))
    # Bump this profile if the definition of a measured header changes.
    return origin, sha256(("headers-v1:" + str(u)).encode()).hexdigest()


def previous(db, row):
    if not row.scan_id:
        return None
    return (db.query(M).filter_by(client_id=row.client_id, scope_key=row.scope_key,
                                  final_key=row.final_key, status_code=row.status_code)
            .filter(M.scan_id.is_not(None), (M.measured_at < row.measured_at) |
                    ((M.measured_at == row.measured_at) & (M.id < row.id)))
            .order_by(M.measured_at.desc(), M.id.desc()).first())


def comparison(db, row):
    prior = previous(db, row)
    if prior is None:
        return None
    before, after = set(prior.missing), set(row.missing)
    return dict(prior=prior, new=sorted(after-before), unchanged=sorted(after & before),
                cleared=sorted(before-after))


def visible(db, user):
    return db.query(M).filter(client_scope(M.client_id, user))
