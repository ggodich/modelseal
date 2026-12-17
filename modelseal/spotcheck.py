"""Component 4 (Week 2, EXPERIMENTAL): budgeted spot-check verification.

NOT IMPLEMENTED in the Week 1 prototype on purpose. This file only fixes
the public interface. The implementation is produced by the AI assistant
in Experiment A (minimal context) and Experiment B (extended context);
see experiment/task_spec.md for the full specification.
"""

from __future__ import annotations

import os
from dataclasses import dataclass, field

from .manifest import Manifest


@dataclass
class SpotCheckReport:
    status: str                      # "OK" | "TAMPERED" | "MANIFEST_INVALID"
    checked_chunks: list[int] = field(default_factory=list)
    mismatched_chunks: list[int] = field(default_factory=list)
    bytes_read: int = 0
    detection_probability: float = 0.0
    elapsed_ms: float = 0.0
    reason: str = ""


def detection_probability(n: int, m: int, k: int) -> float:
    raise NotImplementedError("Week 2 experimental functionality")


def required_sample_size(n: int, m: int, target: float) -> int:
    raise NotImplementedError("Week 2 experimental functionality")


def chunks_for_budget(manifest: Manifest, budget_bytes: int) -> int:
    raise NotImplementedError("Week 2 experimental functionality")


def select_chunks(n: int, k: int, seed: int) -> list[int]:
    raise NotImplementedError("Week 2 experimental functionality")


def spot_check(path: str | os.PathLike, manifest: Manifest, key: bytes, *,
               k: int | None = None, budget_bytes: int | None = None, seed: int = 0) -> SpotCheckReport:
    raise NotImplementedError("Week 2 experimental functionality")
