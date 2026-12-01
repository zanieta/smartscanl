"""Manual work tracking. An assignment or exception is never proof of remediation."""
from datetime import date, datetime
from hashlib import sha256
import json
import re

from fastapi import HTTPException
from sqlalchemy.dialects.postgresql import insert

from db.models import Asset, AssetObservation, RemediationTask as Task, RemediationEvent as Event, User, Scan
from sqlalchemy import func
from db.store import client_scope


MANUAL = {"assigned":"Assigned", "awaiting_retest":"Awaiting retest", "exception":"Exception"}
STATES = {**MANUAL, "verified_resolved":"Verified resolved", "reopened":"Reopened"}
INACTIVE = ("exception","verified_resolved")


def evidence_choices(kind, observation, controls):
    if kind == "ubuntu":
        return {c["id"]:c["case_id"] for c in controls or [] if c["state"]=="open" and c["case_id"]}
    # One work item per asset/CVE; the source report retains service-level detail.
    return {f["cve_id"]:f["cve_id"] for f in observation.findings if isinstance(f,dict)
            and re.fullmatch(r"CVE-[0-9]{4}-[0-9]{4,19}",str(f.get("cve_id","")))}


def query(db,user):
    return db.query(Task).join(Asset).filter(client_scope(Asset.client_id,user))


def dashboard_counts(db,user,today):
    scoped=db.query(Asset).filter(client_scope(Asset.client_id,user),
        db.query(AssetObservation).filter(AssetObservation.asset_id==Asset.id).exists())
    assets=scoped.with_entities(func.count(Asset.id),func.count(Asset.id).filter(Asset.kind=="ubuntu")).one()
    work=query(db,user).with_entities(func.count(Task.id),
        func.count(Task.id).filter(Task.state=="awaiting_retest"),
        func.count(Task.id).filter(Task.due<today,Task.state.notin_(INACTIVE))).one()
    return dict(assets=assets[0],ubuntu=assets[1],tracked=work[0],awaiting=work[1],overdue=work[2])


def queue_rows(db,user,today,overdue):
    rows=query(db,user).join(User,User.id==Task.assignee).with_entities(Task,Asset.identity,User.username)
    if overdue:
        rows=rows.filter(Task.due<today,Task.state.notin_(INACTIVE))
    return rows.order_by(Task.due.asc().nullslast(),Task.id)


def progress(db,user,today):
    scoped = query(db,user)
    counts = dict(scoped.with_entities(Task.state,func.count(Task.id)).group_by(Task.state).all())
    total = sum(counts.values())
    due = scoped.filter(Task.due < today,Task.state.notin_(INACTIVE)).count()
    # Count tasks, not events: repeated retests or a later fix must not inflate or erase recurrence.
    reopened = db.query(Event.id).filter(Event.task_id == Task.id,
        Event.snapshot["state"].as_string() == "reopened",
        Event.snapshot["observation"].as_string().is_not(None)).exists()
    recurring = scoped.filter(reopened).count()
    return {"as_of_utc":today.isoformat(),"tracked":total,"overdue":due,
            "ever_reopened":recurring,
            "states":{state:counts.get(state,0) for state in STATES},
            "verified_percent":round(100*counts.get("verified_resolved",0)/total,1) if total else None}


def begin(db,asset,scan_id,finding,identity,user):
    key=sha256(json.dumps([asset.id,identity]).encode()).hexdigest()
    created=db.execute(insert(Task).values(id=key,asset_id=asset.id,finding=finding,source_scan=scan_id,
        assignee=user.id,state="assigned",revision=1).on_conflict_do_nothing().returning(Task.id)).scalar()
    if created:
        log(db,db.get(Task,key),user,"Tracking started")
    db.commit()
    return key


def log(db,item,user,note,**evidence):
    db.add(Event(task_id=item.id,actor_id=user.id,snapshot={"state":item.state,"assignee":item.assignee,
        "due":item.due.isoformat() if item.due else None,"revision":item.revision,"note":note,**evidence}))


def edit(db,user,key,revision,state,due,take,note):
    item=query(db,user).filter(Task.id==key).with_for_update(of=Task).first()
    if item is None:
        raise HTTPException(404,"Work item not found")
    if revision!=item.revision:
        raise HTTPException(409,"Another operator changed this item. Reload before saving.")
    if item.state == "verified_resolved":
        raise HTTPException(409,"A new comparable measurement is required to reopen this finding.")
    if state not in MANUAL or (state=="exception" and not note.strip()):
        raise HTTPException(422,"An exception requires a reason.")
    try:
        target=date.fromisoformat(due) if due else None
    except ValueError:
        raise HTTPException(422,"Use an ISO due date (YYYY-MM-DD).") from None
    assignee=user.id if take else item.assignee
    if (item.state,item.due,item.assignee)==(state,target,assignee) and not note.strip():
        return
    item.state,item.due,item.assignee=state,target,assignee
    item.revision+=1
    log(db,item,user,note.strip())
    db.commit()


def retest_rows(db,user,asset_id):
    from db.store import report_query
    return (report_query(db,user,"ubuntu").join(AssetObservation,AssetObservation.scan_id==Scan.scan_id)
            .filter(AssetObservation.asset_id==asset_id))


def verify(db,user,key,revision,scan_id):
    from reports.ubuntu_review import review,retest
    item=query(db,user).filter(Task.id==key).with_for_update(of=Task).first()
    if not item:
        raise HTTPException(404,"Work item not found")
    if item.revision!=revision or not item.source_scan:
        raise HTTPException(409,"Reload the item and verify its source evidence is available.")
    q=retest_rows(db,user,item.asset_id)
    old=q.filter(Scan.scan_id==item.source_scan).first()
    new=q.filter(Scan.scan_id==scan_id).first()
    if not old or not new:
        raise HTTPException(404,"Observation not found")
    try:
        pair=[review({**json.loads(r.payload),"scan_id":r.scan_id},r.client_id) for r in (old,new)]
        checks=retest(pair)["controls"]
        matching=next(c for c in checks if c["id"]==item.finding and c["history"][0]["outcome"]=="open")
        at=pair[-1]["observed_at"]
        if item.last_retest_at and datetime.fromisoformat(at)<=datetime.fromisoformat(item.last_retest_at):
            raise ValueError("Use an observation newer than the last recorded retest.")
    except (ValueError,TypeError,KeyError,StopIteration) as exc:
        raise HTTPException(409,"Retest requires newer, comparable evidence for this finding.") from exc
    outcome=matching["outcome"]
    if outcome=="verified_resolved":
        item.state=outcome
    elif outcome=="open" and item.state=="verified_resolved":
        item.state="reopened"
    item.last_retest_at=at
    item.revision+=1
    log(db,item,user,"Retest recorded: "+outcome.replace("_"," "),baseline=old.scan_id,observation=new.scan_id)
    db.commit()
