from datetime import datetime, timezone

from sqlalchemy import Column, Integer, String, Float, ForeignKey, Boolean, Text, JSON, Date, DateTime
from sqlalchemy.orm import declarative_base, relationship

Base = declarative_base()


class ComposerDeployment(Base):
    __tablename__ = "composer_deployments"
    id = Column(String(36), primary_key=True)
    client_id = Column(Integer, ForeignKey("clients.id"), nullable=False, index=True)
    label = Column(String(80), nullable=False)
    credential_hash = Column(String(64), unique=True)
    latest = Column(JSON)
    attempted = Column(Integer)
    failed = Column(Boolean, nullable=False, default=False)


class FleetScanner(Base):
    __tablename__ = "fleet_scanners"
    id = Column(String(36), primary_key=True)
    client_id = Column(Integer, ForeignKey("clients.id"), nullable=False, index=True)
    label = Column(String(80), nullable=False)
    token_hash = Column(String(64), nullable=True, unique=True)
    created_at = Column(DateTime(timezone=True), nullable=False)
    created_by = Column(Integer, ForeignKey("users.id"), nullable=False)
    last_seen = Column(DateTime(timezone=True))
    revoked_at = Column(DateTime(timezone=True))
    revoked_by = Column(Integer, ForeignKey("users.id"))


def _now() -> str:
    """UTC timestamp as a sortable ISO string (matches the SyncLog style)."""
    return datetime.now(timezone.utc).isoformat()

class CVE(Base):
    __tablename__ = "cves"
    
    cve_id = Column(String, primary_key=True)
    description = Column(String)
    cvss_score = Column(Float)
    severity = Column(String)
    cvss_version = Column(String)
    published = Column(String)
    last_modified = Column(String)
    source = Column(String, default="nvd")
    
    cpe_matches = relationship("CPEMatch", back_populates="cve", cascade="all, delete-orphan")

class CPEMatch(Base):
    __tablename__ = "cpe_matches"
    
    id = Column(Integer, primary_key=True, autoincrement=True)
    cve_id = Column(String, ForeignKey("cves.cve_id"), index=True)
    part = Column(String)
    vendor = Column(String, index=True)
    product = Column(String, index=True)
    version_start = Column(String, nullable=True)
    version_end = Column(String, nullable=True)
    version = Column(String, nullable=True)
    # NULL identifies legacy rows whose version boundaries were lossy.
    match_criteria = Column(JSON, nullable=True)
    
    cve = relationship("CVE", back_populates="cpe_matches")

class DiscoveryRun(Base):
    __tablename__ = "discovery_runs"

    id = Column(String, primary_key=True)
    started_at = Column(String, nullable=False, index=True)
    finished_at = Column(String, nullable=True)
    status = Column(String, nullable=False)
    networks = Column(JSON, nullable=False)
    hosts = Column(JSON, nullable=False)
    error = Column(String, nullable=True)


class DeviceAudit(Base):
    __tablename__ = 'device_audits'
    key = Column(String, primary_key=True)
    target = Column(String, nullable=False)
    action = Column(String, nullable=False)
    operator_id = Column(Integer, nullable=False)
    created_at = Column(String, nullable=False)
    result = Column(JSON, nullable=False)


class NetworkScanRun(Base):
    __tablename__ = 'network_scan_runs'
    id = Column(String, primary_key=True)
    started_at = Column(String, nullable=False, index=True)
    finished_at = Column(String)
    status = Column(String, nullable=False)
    stage = Column(String, nullable=False)
    networks = Column(JSON, nullable=False)
    profile_id = Column(String, nullable=False, default='')
    operator_id = Column(Integer, nullable=False)
    results = Column(JSON, nullable=False)
    error = Column(String)


class SyncLog(Base):
    __tablename__ = "sync_log"

    id = Column(Integer, primary_key=True, autoincrement=True)
    feed = Column(String)
    started_at = Column(String)
    finished_at = Column(String)
    records_added = Column(Integer, default=0)
    records_updated = Column(Integer, default=0)
    status = Column(String)
    last_modified_cursor = Column(String)


# ===================== Accounts, clients, tokens, scans =====================

class User(Base):
    """A person who signs into the console. Accounts are created by an admin."""
    __tablename__ = "users"

    id = Column(Integer, primary_key=True, autoincrement=True)
    username = Column(String, unique=True, index=True, nullable=False)
    full_name = Column(String, nullable=True)
    email = Column(String, nullable=True)
    password_hash = Column(String, nullable=False)   # pbkdf2 "algo$iters$salt$hash"
    role = Column(String, default="analyst")         # "admin" | "analyst"
    is_active = Column(Boolean, default=True)
    created_at = Column(String, default=_now)

    # --- two-factor auth (TOTP, RFC 6238) ---
    totp_secret = Column(String, nullable=True)      # base32; NULL = not yet enrolled
    totp_last_counter = Column(Integer, nullable=True)  # highest accepted 30s step (replay guard)
    totp_failures = Column(Integer, default=0)       # consecutive bad codes
    is_2fa_exempt = Column(Boolean, default=False)   # break-glass account only


class Client(Base):
    """A managed entity that scans roll up to. Tokens are issued per client."""
    __tablename__ = "clients"

    id = Column(Integer, primary_key=True, autoincrement=True)
    name = Column(String, unique=True, index=True, nullable=False)
    contact = Column(String, nullable=True)
    notes = Column(String, nullable=True)
    created_at = Column(String, default=_now)

    tokens = relationship("ScanToken", back_populates="client", cascade="all, delete-orphan")
    scans = relationship("Scan", back_populates="client")


class ClientMembership(Base):
    __tablename__ = "client_memberships"
    user_id = Column(Integer, ForeignKey("users.id", ondelete="CASCADE"), primary_key=True)
    client_id = Column(Integer, ForeignKey("clients.id", ondelete="CASCADE"), primary_key=True)


class MembershipEvent(Base):
    __tablename__ = "membership_events"
    id = Column(Integer, primary_key=True)
    actor_id = Column(Integer, nullable=False)
    user_id = Column(Integer, nullable=False)
    client_id = Column(Integer, nullable=False)
    action = Column(String, nullable=False)
    created_at = Column(String, default=_now, nullable=False)


class ScanToken(Base):
    """A floating scan credential issued to a client with an admin-set quota.

    A token is spendable until ``uses`` reaches ``scan_limit``; then it is
    exhausted and a new one must be generated. Each spend is recorded in
    TokenUsage so usage is attributable to the operator who ran the scan.
    """
    __tablename__ = "scan_tokens"

    id = Column(Integer, primary_key=True, autoincrement=True)
    token = Column(String, unique=True, index=True, nullable=False)
    client_id = Column(Integer, ForeignKey("clients.id"), index=True, nullable=False)
    scan_limit = Column(Integer, default=5)          # admin chooses the quota
    uses = Column(Integer, default=0)
    is_active = Column(Boolean, default=True)        # admin can revoke early
    created_by = Column(Integer, ForeignKey("users.id"), nullable=True)
    created_at = Column(String, default=_now)

    client = relationship("Client", back_populates="tokens")
    usages = relationship("TokenUsage", back_populates="token_ref", cascade="all, delete-orphan")

    @property
    def remaining(self) -> int:
        return max(0, (self.scan_limit or 0) - (self.uses or 0))

    @property
    def is_spendable(self) -> bool:
        return bool(self.is_active) and self.remaining > 0


class TokenUsage(Base):
    """One row per scan a token paid for — who ran it, against what, when."""
    __tablename__ = "token_usage"

    id = Column(Integer, primary_key=True, autoincrement=True)
    token_id = Column(Integer, ForeignKey("scan_tokens.id"), index=True)
    operator_id = Column(Integer, ForeignKey("users.id"), nullable=True)
    target = Column(String)
    scan_id = Column(String)
    scan_type = Column(String)                       # "pc" | "web"
    created_at = Column(String, default=_now)

    token_ref = relationship("ScanToken", back_populates="usages")


class Scan(Base):
    """Persisted scan so history and per-client rollups survive restarts.

    The full report dict is kept in ``payload`` (JSON text) so the existing
    report/PDF renderers can be hydrated straight back from the DB.
    """
    __tablename__ = "scans"

    scan_id = Column(String, primary_key=True)
    scan_type = Column(String, index=True)           # "pc" | "web"
    client_id = Column(Integer, ForeignKey("clients.id"), index=True, nullable=True)
    operator_id = Column(Integer, ForeignKey("users.id"), nullable=True)
    target = Column(String)
    summary = Column(Text)
    critical_count = Column(Integer, default=0)
    high_count = Column(Integer, default=0)
    cves_found = Column(Integer, default=0)
    payload = Column(Text)                           # full report JSON
    created_at = Column(String, default=_now, index=True)

    client = relationship("Client", back_populates="scans")


class WebsiteMeasurement(Base):
    __tablename__ = "website_measurements"
    id = Column(Integer, primary_key=True)
    client_id = Column(Integer, ForeignKey("clients.id"), index=True)
    scan_id = Column(String, ForeignKey("scans.scan_id", ondelete="CASCADE"), unique=True)
    origin = Column(String, nullable=False)
    scope_key = Column(String(64), nullable=False, index=True)
    final_key = Column(String(64))
    measured_at = Column(String, nullable=False, index=True)
    status_code = Column(Integer)
    missing = Column(JSON)  # null for incomplete attempts


class Asset(Base):
    __tablename__ = "assets"
    id = Column(String(64), primary_key=True)
    client_id = Column(Integer, ForeignKey("clients.id"), index=True)
    identity = Column(String, nullable=False)
    kind = Column(String, nullable=False)
    owner = Column(String, nullable=True)
    tags = Column(JSON, nullable=False, default=list)
    exposure = Column(String, nullable=False, default="unknown")


class ReassessmentRequest(Base):
    __tablename__ = "reassessment_requests"
    id = Column(Integer, primary_key=True)
    asset_id = Column(String(64), ForeignKey("assets.id", ondelete="CASCADE"), nullable=False, index=True)
    requester_id = Column(Integer, ForeignKey("users.id"), nullable=False)
    requested_at = Column(String, nullable=False, default=_now)
    reviewer_id = Column(Integer, ForeignKey("users.id"))
    reviewed_at = Column(String)


class AssetObservation(Base):
    __tablename__ = "asset_observations"
    scan_id = Column(String, ForeignKey("scans.scan_id", ondelete="CASCADE"), primary_key=True)
    asset_id = Column(String(64), ForeignKey("assets.id"), nullable=False, index=True)
    seen_at = Column(String, index=True)
    services = Column(JSON, nullable=False)
    findings = Column(JSON, nullable=False)
    uncertain_count = Column(Integer, nullable=False)


class CVEContext(Base):
    __tablename__ = "cve_context"
    cve_id = Column(String, primary_key=True)
    source = Column(String, primary_key=True)
    as_of = Column(String, nullable=False)
    details = Column(JSON, nullable=False)


class RemediationTask(Base):
    __tablename__ = "remediation_tasks"
    id = Column(String(64), primary_key=True)
    asset_id = Column(String(64), ForeignKey("assets.id"), nullable=False, index=True)
    finding = Column(String(128), nullable=False)
    source_scan = Column(String, ForeignKey("scans.scan_id", ondelete="SET NULL"))
    last_retest_at = Column(String, nullable=True)
    assignee = Column(Integer, ForeignKey("users.id"), nullable=False)
    due = Column(Date, index=True)
    state = Column(String(32), nullable=False)
    revision = Column(Integer, nullable=False)


class RemediationEvent(Base):
    __tablename__ = "remediation_events"
    id = Column(Integer, primary_key=True)
    task_id = Column(String(64), ForeignKey("remediation_tasks.id"), nullable=False, index=True)
    actor_id = Column(Integer, ForeignKey("users.id"), nullable=False)
    recorded_at = Column(String, default=_now, nullable=False)
    snapshot = Column(JSON, nullable=False)
