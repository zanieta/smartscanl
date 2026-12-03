"""Read-only console projections from existing, organization-scoped observations."""
import json
from fastapi import HTTPException
from db import store
from db.models import AssetObservation as Obs, Scan, CVEContext
from reports.ubuntu_review import review, retest
from db.remediation import evidence_choices
from sync.intelligence import contextualize


def patch_state(data):
    raw = data.get("security_updates")
    raw = raw if isinstance(raw, dict) else {}
    status, count = raw.get("status"), raw.get("count")
    if status not in ("observed", "stale_index") or type(count) is not int or count < 0:
        return {"label":"Not assessed", "known":False, "packages":[]}
    packages = raw.get("packages")
    return {"label": f"{count} pending" + (" · stale index" if status == "stale_index" else ""),
            "known":True, "published":raw.get("index_published_at"), "stale":status == "stale_index",
            "packages":[p for p in packages[:200] if isinstance(p, dict)] if isinstance(packages,list) else [],
            "truncated":raw.get("truncated") is True}


def _payload(raw):
    try:
        value = json.loads(raw)
    except (ValueError, TypeError):
        return {}
    return value if isinstance(value, dict) else {}


def _scans(db, user, kind):
    return store.report_query(db,user,kind).join(Obs, Obs.scan_id == Scan.scan_id)


def latest_patch_counts(db, user, ids):
    if not ids:
        return {}
    rows = (_scans(db,user,"ubuntu").with_entities(Obs.asset_id,Scan.payload)
            .filter(Obs.asset_id.in_(ids)).distinct(Obs.asset_id)
            .order_by(Obs.asset_id,Obs.seen_at.desc().nullslast(),Obs.scan_id.desc()))
    return {asset_id:patch_state(_payload(payload))["label"] for asset_id,payload in rows}


def detail(db, user, asset, selected, baseline, offset):
    query = _scans(db,user,asset.kind).filter(Obs.asset_id == asset.id)
    ordered = query.order_by(Obs.seen_at.desc().nullslast(),Obs.scan_id.desc())
    history = ordered.with_entities(Scan.scan_id,Obs.seen_at).offset(offset).limit(21).all()
    row = query.filter(Scan.scan_id == selected).first() if selected else ordered.first()
    if row is None:
        raise HTTPException(404,"Observation not found")
    data = _payload(row.payload)
    view = dict(history=history[:20], next_offset=offset+20 if len(history)>20 else None,
                offset=offset, current=row.scan_id, observed_at=row.created_at, os_info={},
                patches=patch_state(data), controls=None, comparison=None, notice=None)
    observation = db.get(Obs,row.scan_id)
    view["choices"] = evidence_choices(asset.kind,observation,None)
    if asset.kind != "ubuntu":
        ids=sorted(view["choices"])[:100]
        view["context"]={cve:[] for cve in ids}
        if ids:
            for entry in db.query(CVEContext).filter(CVEContext.cve_id.in_(ids)).order_by(CVEContext.source):
                view["context"][entry.cve_id].append(contextualize(entry))
        return view
    os_info = data.get("os")
    snapshot = data.get("service_snapshot")
    view["service_snapshot"] = snapshot if isinstance(snapshot,dict) else None
    for key in ("journal_storage","ssh_policy"):
        view[key] = data[key] if isinstance(data.get(key),dict) else {}
    view["os_info"] = os_info if isinstance(os_info,dict) else {}
    try:
        current = review({**data,"scan_id":row.scan_id},row.client_id)
    except ValueError:
        view["notice"] = "This observation has no supported baseline evidence."
        return view
    view["controls"] = current["checks"]
    view["choices"] = evidence_choices(asset.kind,observation,current["checks"])
    if baseline:
        prior = query.filter(Scan.scan_id == baseline).first()
        if prior is None:
            raise HTTPException(404,"Observation not found")
        try:
            first = review({**_payload(prior.payload),"scan_id":prior.scan_id},prior.client_id)
            view["comparison"] = retest([first,current])["controls"]
        except ValueError as exc:
            view["notice"] = str(exc)
    return view
