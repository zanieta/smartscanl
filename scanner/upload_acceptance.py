"""Test assertions for an application's own in-process upload fixture. No HTTP client."""
from dataclasses import dataclass
from typing import Literal


@dataclass(frozen=True)
class UploadObservation:
    # Map from the actual handler result, not the expected test outcome.
    decision: Literal["accepted", "type_rejected", "size_rejected", "other"]
    # Check the application's isolated storage after the handler returns.
    stored: bool


def check_upload(observed: UploadObservation, expected: Literal["accepted", "type_rejected", "size_rejected"]) -> None:
    if expected not in {"accepted", "type_rejected", "size_rejected"}:
        raise ValueError("Unknown upload expectation")
    if observed.decision != expected:
        raise AssertionError(f"Expected {expected}, observed {observed.decision}")
    if observed.stored is not (expected == "accepted"):
        raise AssertionError("Storage observation does not match upload policy")
