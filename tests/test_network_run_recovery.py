"""Exercise job failure bookkeeping with real PostgreSQL locks; no network probes."""
import os

import pytest
from sqlalchemy import create_engine, text
from sqlalchemy.engine import make_url
from sqlalchemy.orm import Session


def test_orphan_recovery_protects_recent_queue(monkeypatch):
    url=os.getenv("TEST_DATABASE_URL")
    if not url: pytest.skip("requires isolated PostgreSQL")
    assert make_url(url).database=="vulnsense_test"
    from sqlalchemy.schema import CreateTable
    from db.models import NetworkScanRun,DiscoveryRun
    from scripts import scan_network as worker
    monkeypatch.setenv("NETWORK_DISCOVERY_ENABLED","1")
    monkeypatch.setenv("NETWORK_DISCOVERY_CIDRS","10.254.254.2/32")
    scope=["10.254.254.2/32"]
    bind=create_engine(url,pool_size=1,max_overflow=0)
    try:
        with bind.begin() as conn:
            for model in (DiscoveryRun,NetworkScanRun):
                ddl=str(CreateTable(model.__table__).compile(dialect=conn.dialect))
                conn.exec_driver_sql(ddl.replace("CREATE TABLE","CREATE TEMP TABLE",1))
        with Session(bind) as db:
            db.add(NetworkScanRun(id="lost",status="running",stage="started",started_at=worker.now(),
                                  operator_id=1,networks=scope,results=[]))
            db.commit()
        first=worker.enqueue(scope,1,bind=bind)
        assert first and worker.enqueue(scope,1,bind=bind) is None
        with Session(bind) as db:
            assert db.get(NetworkScanRun,"lost").status=="interrupted"
            assert db.get(NetworkScanRun,first).status=="queued"
    finally:
        bind.dispose()


def test_worker_busy_does_not_leave_queued_job(monkeypatch):
    url = os.getenv("TEST_DATABASE_URL")
    if not url:
        pytest.skip("requires isolated PostgreSQL test database")
    assert make_url(url).database == "vulnsense_test"
    from db.models import NetworkScanRun
    from scripts import scan_network as worker
    from sqlalchemy.schema import CreateTable

    engine = create_engine(url, pool_size=1, max_overflow=0)
    locker = create_engine(url)
    try:
        with engine.begin() as conn:
            ddl = str(CreateTable(NetworkScanRun.__table__).compile(dialect=conn.dialect))
            conn.exec_driver_sql(ddl.replace("CREATE TABLE", "CREATE TEMP TABLE", 1))
        with Session(engine) as db:
            db.add(NetworkScanRun(id="pending", started_at=worker.now(), status="queued",
                                  stage="queued", operator_id=1, networks=[], results=[]))
            db.add(NetworkScanRun(id="existing", started_at=worker.now(), status="running",
                                  stage="discovering", operator_id=1, networks=[], results=[]))
            db.commit()
        monkeypatch.setattr(worker, "discover", lambda *_: pytest.fail("unexpected discovery"))
        with locker.begin() as holder:
            holder.execute(text("SELECT pg_advisory_xact_lock(:k)"), {"k":worker.LOCK_ID})
            worker.run("pending", bind=engine)
            worker.run("existing", bind=engine)
        with Session(engine) as db:
            row = db.get(NetworkScanRun, "pending")
            assert row.status == "interrupted" and row.finished_at and row.results == []
            assert db.get(NetworkScanRun, "existing").status == "running"
        # Early return on a terminal job must also release its session lock.
        worker.run("pending", bind=engine)
        with locker.begin() as holder:
            assert holder.execute(text("SELECT pg_try_advisory_xact_lock(:k)"),
                                  {"k":worker.LOCK_ID}).scalar_one()
    finally:
        engine.dispose()
        locker.dispose()
