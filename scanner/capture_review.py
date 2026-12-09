"""Only bounded category counts are accepted, never capture content."""
from typing import Annotated, Literal
from pydantic import BaseModel, ConfigDict, Field, model_validator

Count = Annotated[int, Field(strict=True, ge=0, le=200)]

Outcome = Literal["passed", "failed", "not assessed", "error"]


class BrowserCoverage(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True)
    origin: str = Field(min_length=1, max_length=512)
    release: str = Field(pattern=r"^[A-Za-z0-9._-]{1,64}$")
    rendered: Count
    login_required: Count
    unverified: Count

    @model_validator(mode="after")
    def bounded(self):
        if not 1 <= self.rendered + self.login_required + self.unverified <= 20:
            raise ValueError("Expected 1 to 20 approved browser routes")
        return self


class PhpSourceReview(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True)
    files: int = Field(ge=1, le=128)
    output_encoding: int = Field(ge=0, le=10000)
    query_construction: int = Field(ge=0, le=10000)
    resource_destination: int = Field(ge=0, le=10000)
    dynamic_code: int = Field(ge=0, le=10000)


class AccessReview(BaseModel):
    model_config = ConfigDict(extra="forbid")
    release: str | None = Field(default=None, pattern=r"^[A-Za-z0-9._-]{1,64}$")
    test_anonymous_denied: Outcome
    test_other_user_denied: Outcome
    test_signed_out_denied: Outcome
    test_allowed_upload_accepted: Outcome | None = None
    test_disallowed_upload_rejected: Outcome | None = None
    test_oversize_upload_rejected: Outcome | None = None
    test_sql_parameters_bound: Outcome | None = None
    test_output_encoded: Outcome | None = None
    test_csrf_enforced: Outcome | None = None
    test_outbound_destination_restricted: Outcome | None = None
    test_session_revoked: Outcome | None = None
    test_rest_object_policy: Outcome | None = None
    test_graphql_field_policy: Outcome | None = None


class CaptureReview(BaseModel):
    model_config = ConfigDict(extra="forbid")
    skipped: Count
    blocked: Count
    name_only: Count
    config_body: Count
    database_body: Count
    listing_body: Count
    private_key_marker: Count = 0
    other: Count

    @model_validator(mode="after")
    def bounded_total(self):
        if sum(self.model_dump().values()) > 200:
            raise ValueError("Capture exceeds the 200-entry limit")
        return self


OperationCount = Annotated[int, Field(strict=True, ge=0, le=4000)]

FileCount = Annotated[int, Field(strict=True, ge=0, le=5000)]


class IntegrityReview(BaseModel):
    model_config = ConfigDict(extra="forbid")
    release: str | None = Field(default=None, pattern=r"^[A-Za-z0-9._-]{1,64}$")
    added: FileCount
    changed: FileCount
    missing: FileCount
    unchanged: FileCount
    script_differences: FileCount
    known_digest_matches: FileCount | None = None

    @model_validator(mode="after")
    def valid_file_counts(self):
        common=self.changed+self.unchanged
        if self.known_digest_matches is not None and self.known_digest_matches>common+self.added:
            raise ValueError("Indicator matches exceed current manifest entries")
        if not 0 < common+self.missing <= 5000 or common+self.added > 5000 or self.script_differences>self.added+self.changed:
            raise ValueError("Invalid manifest totals")
        return self


class ContractReview(BaseModel):
    model_config = ConfigDict(extra="forbid")
    auth_declared: OperationCount
    anonymous_allowed: OperationCount
    unspecified: OperationCount
    unknown: OperationCount
    multipart: OperationCount
    unresolved_bodies: OperationCount = 0
    unresolved_paths: Annotated[int, Field(strict=True, ge=0, le=500)]

    @model_validator(mode="after")
    def valid_totals(self):
        operations=self.auth_declared+self.anonymous_allowed+self.unspecified+self.unknown
        if operations > 8*(500-self.unresolved_paths) or self.multipart+self.unresolved_bodies>operations:
            raise ValueError("Invalid operation totals")
        return self
