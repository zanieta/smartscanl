"""Review owner-supplied Composer evidence independently from website findings."""
from typing import Annotated, Literal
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


class ComposerEvidence(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True)
    packages: dict[ComposerName, Annotated[str, Field(pattern=r"^(0|[1-9][0-9]{0,5})(\.(0|[1-9][0-9]{0,5})){2}$")]]
    skipped: int = Field(ge=0, le=10000)
    native: NativeAudit | None = None

    @model_validator(mode="after")
    def consistent_counts(self):
        n = self.native
        if n and (n.production != self.skipped + len(self.packages) or n.affected > n.production
                  or bool(n.affected) != bool(n.advisory_ids) or len(set(n.advisory_ids)) != len(n.advisory_ids)):
            raise ValueError("Inconsistent Composer evidence counts")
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
    return {"packages": rows, "skipped": evidence.skipped,
            "native": evidence.native.model_dump() if evidence.native else None}
