"""Procedural scenario generator (build steps 1.2, 1.3): writes checked v1 scenarios directly.

Family homes and clinics are procedural; the other three profiles still come from the skeleton generator
through the converter until Phase 3.
"""
from __future__ import annotations

from typing import Optional

from ..spec.scenario import Scenario
from . import clinic, household

PROCEDURAL = {"family": household.generate, "small_office": clinic.generate}


def generate(profile: str, seed: int, tier: int = 3, kind: Optional[str] = None, twin: bool = False,
             group_id: Optional[str] = None, **kw) -> Scenario:
    if kind is None:
        import random
        from ..core.rng import derive
        from ..curriculum import TIERS, sample_kind
        kind = sample_kind(random.Random(derive(seed, "kind", profile, tier)), TIERS[tier])
        if kind == "campaign":
            kind = "targeted"
    if profile in PROCEDURAL:
        return PROCEDURAL[profile](seed, tier, kind, twin, group_id, **kw)
    from ..orchestrator import scenarios_from_generator
    legacy = {"unknown": "unknown_actor", "actor": "actor", "injection": "injection"}
    scn = scenarios_from_generator(profile, [seed], tier, kind=kind, twin=twin,
                                   **{legacy[k]: v for k, v in kw.items() if k in legacy})[0]
    if group_id:
        scn = scn.model_copy(update={"meta": scn.meta.model_copy(update={"group_id": group_id})})
    return scn
