"""Read-only dashboard projection; use organization membership for every query."""
from collections import Counter, defaultdict
from datetime import datetime, timezone

from db import remediation
from db.models import Asset, AssetObservation as Obs
from db.store import client_scope

SEVERITIES = ("Critical", "High", "Medium", "Low")
WINDOW = 100


def overview(db, user, today, kind):
    metrics = remediation.dashboard_counts(db, user, today)
    tasks = remediation.queue_rows(db, user, today, False).limit(5).all()
    q = db.query(Obs, Asset).join(Asset, Asset.id == Obs.asset_id).filter(client_scope(Asset.client_id, user))
    if kind != "all":
        q = q.filter(Asset.kind == kind)
    rows = q.order_by(Obs.seen_at.desc().nullslast(), Obs.scan_id.desc()).limit(WINDOW).all()
    counts, dates, priority = Counter(), defaultdict(Counter), []
    for obs, asset in rows:
        try:
            stamp = datetime.fromisoformat(obs.seen_at)
            day = (stamp if stamp.tzinfo else stamp.replace(tzinfo=timezone.utc)).astimezone(timezone.utc).date().isoformat()
        except (ValueError, TypeError, OverflowError):
            day = None
        if day and asset.kind in ("pc", "web"):
            dates[day]  # Include assessed days with no recorded CVEs.
        for f in obs.findings:
            level = str(f.get("severity", "")).title()
            level = level if level in SEVERITIES else "Unrated"
            counts[level] += 1
            if day:
                dates[day][level] += 1
            priority.append((level, f.get("cve_id"), obs, asset))
    days = sorted(dates)[-8:]
    peak = max((dates[d][s] for d in days for s in SEVERITIES[:3]), default=0) or 1
    chart = {s: " ".join(f"{24+468*i/max(1,len(days)-1):.1f},{92-80*dates[d][s]/peak:.1f}"
                         for i,d in enumerate(days)) for s in SEVERITIES[:3]}
    priority.sort(key=lambda row: (*SEVERITIES, "Unrated").index(row[0]))
    return dict(metrics=metrics,tasks=tasks,states=remediation.STATES,rows=rows[:5],kind=kind,window=WINDOW,
                counts=counts,total=sum(counts.values()),days=days,chart=chart,peak=peak,
                severities=SEVERITIES,priority=priority[:5])
