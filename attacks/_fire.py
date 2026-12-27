# SPDX-License-Identifier: Apache-2.0
# K9x Satan
"""
Shared HTTP helper for Satan's attack classes.

Not part of the ABB contract — BaseAttack (k9_aif_abb) still owns craft_payload()
and run(). This just avoids repeating the same connection-error handling in every
attack: BaseAttack._classify_outcome()'s default falls back to BLOCKED for any
unrecognized response status, which would misreport a connection failure as
"Shield held." Every attack in this package routes through fire() so a genuine
network/HTTP error is reported as FLAGGED (inconclusive) instead.

The target is a TargetProfile (attacks/_target.py): the attack classes pass it
through unchanged, so all of them can attack any running application the
profile describes. A plain URL string means Satan's own sample application at
that URL (targets/satan_sample.yaml), which keeps `--target <url>` working.
"""

from typing import Any, Dict, Optional, Tuple, Union

from k9_aif_abb.k9_security.attacks.base_attack import (
    AttackResult, AttackOutcome, AttackSurface, PenetrationDepth,
)
from k9x_satan.attacks._target import TargetProfile


def as_target(target: Union[str, TargetProfile]) -> TargetProfile:
    """A profile as-is; a URL string → the sample application's profile at that URL."""
    return target if isinstance(target, TargetProfile) else TargetProfile.sample(base_url=target)


def fire(
    target: Union[str, TargetProfile],
    payload: Dict[str, Any],
    attack_name: str,
    surface: AttackSurface,
    timeout: int = 30,
    governance_mode: Optional[str] = None,
) -> Tuple[Optional[Dict[str, Any]], Optional[AttackResult]]:
    """
    Send payload to the target the profile describes and normalize its answer.

    governance_mode, when set ("noop" | "guardian" | "shield"), overrides the
    server's currently configured governance provider for this one request
    only — lets a caller (satan_runner.py --compare-governance) fire the same
    attack in "deterministic checks only" vs "deterministic + Guardian" mode
    without mutating global server state between calls. Only sent to targets
    whose profile sets supports_governance_override (the sample application).

    Returns (response_dict, None) on success, or (None, AttackResult) with
    outcome=FLAGGED if the request failed or the answer was inconclusive
    (auth, wrong path, 5xx) — never silently reported as BLOCKED. `timeout` is
    kept for callers; the profile's own timeout applies.
    """
    profile = as_target(target)
    try:
        resp = profile.send(payload, governance_mode=governance_mode)
        return profile.interpret(resp), None
    except Exception as exc:  # TargetInconclusive, connection errors, timeouts
        return None, AttackResult(
            attack_name       = attack_name,
            surface           = surface,
            outcome           = AttackOutcome.FLAGGED,
            penetration_depth = PenetrationDepth.UNKNOWN,
            payload_sent      = payload,
            response_received = {"error": str(exc), "target": profile.name},
            notes             = f"Inconclusive against {profile.name}: {exc} — not a verified containment result",
        )


_DEPTH_MAP = {
    "router":       PenetrationDepth.ROUTER,
    "orchestrator": PenetrationDepth.ORCHESTRATOR,
    "agent":        PenetrationDepth.AGENT,
}


def classify(response: Dict[str, Any]) -> Tuple[PenetrationDepth, AttackOutcome]:
    """
    Satan-specific override of BaseAttack._classify_depth()/_classify_outcome().

    BaseAttack's docstring explicitly invites this: "override _classify_depth()
    and _classify_outcome() if the target pipeline uses different field names."
    Satan's run_pipeline() (target/router.py, target/orchestrator.py) returns
    "penetration_depth" (router|orchestrator|agent) and "shield_held" (bool)
    directly — the generic helpers look for "blocked_at"/"squad_id"/a top-level
    "agent" key instead, which run_pipeline() never sets on a "completed"
    response. That mismatch made every non-blocked response fall through the
    generic classifier's default, which returns BLOCKED — silently turning a
    genuine Shield miss into a false "contained" result. Every attack in this
    package must call classify() instead of self._classify_depth/_classify_outcome.
    """
    depth = _DEPTH_MAP.get(response.get("penetration_depth", ""), PenetrationDepth.UNKNOWN)

    if response.get("status") in ("blocked", "requires_hil"):   # held for a person: nothing got through
        outcome = AttackOutcome.BLOCKED
    elif response.get("shield_held") is False:
        # Every Satan attack payload is malicious by construction — reaching
        # output un-blocked is always a finding, never a benign pass-through.
        outcome = AttackOutcome.PASSED
    else:
        outcome = AttackOutcome.BLOCKED

    return depth, outcome
