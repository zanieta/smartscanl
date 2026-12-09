"""Review owner-supplied Composer evidence independently from website findings."""
from typing import Annotated, Literal
from datetime import datetime, timezone
import time
from pydantic import BaseModel, ConfigDict, Field, model_validator
from db.queries import find_cves



ComposerName = Literal["twig/twig", "phpmailer/phpmailer", "symfony/symfony"]
COMPOSER_CPE = {
    "twig/twig": ("symfony", "twig"),
    "phpmailer/phpmailer": ("phpmailer_project", "phpmailer"),
    "symfony/symfony": ("sensiolabs", "symfony"),
}


class NativeAudit(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True)
    production: int = Field(ge=0, le=10000)
    affected: int = Field(ge=0, le=10000)
    advisory_ids: list[Annotated[str, Field(pattern=r"^(CVE-[0-9]{4}-[0-9]{4,10}|(PKSA|GHSA)(-[a-zA-Z0-9]{4}){3})$")]] = Field(max_length=500)
    ignored_present: bool


Count = Annotated[int, Field(ge=0, le=10000)]
Stamp = Annotated[int, Field(gt=0, le=253402300799)]


class Inventory(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True)
    matched: Count
    missing: Count
    different: Count


class Runtime(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True)
    sapi: Literal["fpm-fcgi","apache2handler","cgi-fcgi","litespeed"]
    version: str = Field(pattern=r"^[0-9]{1,3}(\.[0-9]{1,3}){2}$")
    at: Stamp


class Refresh(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True)
    success: Stamp
    attempted: Stamp
    failed: bool
    inventory: Inventory | None = None
    runtime: Runtime | None = None


class ComposerEvidence(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True)
    packages: dict[ComposerName, Annotated[str, Field(pattern=r"^(0|[1-9][0-9]{0,5})(\.(0|[1-9][0-9]{0,5})){2}$")]]
    skipped: int = Field(ge=0, le=10000)
    native: NativeAudit | None = None
    refresh: Refresh | None = None

    @model_validator(mode="after")
    def consistent_counts(self):
        n = self.native
        if n and (n.production != self.skipped + len(self.packages) or n.affected > n.production
                  or bool(n.affected) != bool(n.advisory_ids) or len(set(n.advisory_ids)) != len(n.advisory_ids)):
            raise ValueError("Inconsistent Composer evidence counts")
        f = self.refresh
        if f and (not n or f.success > f.attempted or f.attempted > time.time()+300
                  or (not f.failed and f.success != f.attempted)
                  or (f.inventory and sum(f.inventory.model_dump().values()) != n.production)
                  or (f.runtime and not 0 <= f.success-f.runtime.at <= 86400)):
            raise ValueError("Inconsistent refresh evidence")
        return self


def compare_composer(db, evidence):
    if evidence is None:
        return None
    rows = []
    for name, version in sorted(evidence.packages.items()):
        matches = find_cves(db, *COMPOSER_CPE[name], version=version, part="a")
        rows.append({"name": name, "version": version, "advisories": [
            m["cve_id"] for m in matches if m["match_status"] == "version_match"
        ]})
    f = evidence.refresh
    summary = None if not f else dict(**f.model_dump(), stale=f.failed or time.time()-f.success > 8*86400,
                                     success_utc=datetime.fromtimestamp(f.success, timezone.utc).isoformat())
    return {"packages": rows, "skipped": evidence.skipped, "refresh":summary,
            "native": evidence.native.model_dump() if evidence.native else None}
