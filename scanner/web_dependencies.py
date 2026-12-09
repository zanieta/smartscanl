"""Review operator-supplied npm and Composer evidence, not deployed bytes."""
from typing import Literal
from pydantic import BaseModel, ConfigDict, Field
from db.queries import find_cves


CPE = {"jquery":("jquery","jquery"), "bootstrap":("getbootstrap","bootstrap")}

class LockedDependency(BaseModel):
    model_config = ConfigDict(extra="forbid")
    name: Literal["jquery","bootstrap"]
    version: str = Field(pattern=r"^(0|[1-9][0-9]{0,5})\.(0|[1-9][0-9]{0,5})\.(0|[1-9][0-9]{0,5})$")


def compare(db, assets, locked):
    rows=[]
    for name in sorted({d.name for d in locked}):
        versions=sorted({d.version for d in locked if d.name==name})
        refs=[a for a in assets if a.get("name")==name]
        observed=sorted({a["version"] for a in refs if a.get("version")})
        row=dict(name=name, locked=versions, observed=observed, advisories=[])
        if not refs:
            row["status"]="No reference observed on submitted page"
        elif len(versions)!=1 or (observed and observed!=versions) or any(
            a.get("source")=="conflicting asset path and integrity declaration" for a in refs
        ):
            row["status"]="Conflicting versions; lookup skipped"
        else:
            row["status"]="Reference and lockfile agree" if observed else "Lockfile version only; served version unknown"
            matches=find_cves(db,*CPE[name],version=versions[0],part="a")
            row["advisories"]=[m["cve_id"] for m in matches if m["match_status"]=="version_match"]
            row["lookup"]=True
        rows.append(row)
    return rows
