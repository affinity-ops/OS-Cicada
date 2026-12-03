# © 2026 Patrick Matthews (Affinity Ops / Affinity Smart AI)
# SPDX-License-Identifier: Apache-2.0

"""
Dependency-free fail-closed helpers for the Verification Swarm HTTP server.

Kept free of FastAPI / LangGraph / OpenAI imports so the security-critical
logic can be unit-tested in isolation.

Invariants:
  * A verdict of "ALLOW" is returned ONLY when the swarm produced an explicit
    "ALLOW", a valid numeric score in [0, 1] that meets the configured
    threshold, and recorded NO LLM/BYOK errors.
  * Everything else (malformed output, errors, timeouts) is "BLOCK".
  * Service authentication fails CLOSED when no secret is configured, unless
    CICADA_DEV_MODE=true is set explicitly.
"""

import hmac
import os
from typing import Iterable, Optional


def confidence_threshold() -> float:
    try:
        return float(os.environ.get("CICADA_SWARM_THRESHOLD", "0.6"))
    except ValueError:
        return 0.6


def expected_service_secret() -> str:
    """Shared secret callers must present (SWARM_API_KEY > GATEWAY_INTERNAL_KEY > CICADA_INTERNAL_KEY)."""
    return (
        os.environ.get("SWARM_API_KEY")
        or os.environ.get("GATEWAY_INTERNAL_KEY")
        or os.environ.get("CICADA_INTERNAL_KEY")
        or ""
    )


def dev_mode_enabled() -> bool:
    return os.environ.get("CICADA_DEV_MODE", "").strip().lower() == "true"


def extract_credentials(x_gateway_secret: Optional[str], authorization: Optional[str]) -> list:
    """Collect candidate secrets from X-Gateway-Secret and `Authorization: Bearer`."""
    candidates = []
    if x_gateway_secret:
        candidates.append(x_gateway_secret)
    if authorization and authorization.lower().startswith("bearer "):
        token = authorization[7:].strip()
        if token:
            candidates.append(token)
    return candidates


def authorize(candidates: Iterable[str]) -> int:
    """
    Returns an HTTP-style status: 200 (authorized), 401 (bad/missing credentials)
    or 503 (auth not configured and not in explicit dev mode — fail closed).
    """
    expected = expected_service_secret()
    if not expected:
        return 200 if dev_mode_enabled() else 503
    for candidate in candidates:
        if hmac.compare_digest(candidate.encode("utf-8"), expected.encode("utf-8")):
            return 200
    return 401


def sanitize_swarm_result(result) -> tuple:
    """
    Validate a raw swarm result and return (verdict, score, reasons, scores).
    Anything malformed — non-dict, unknown verdict, non-numeric/out-of-range
    score, recorded LLM errors — is coerced to BLOCK.
    """
    if not isinstance(result, dict):
        return "BLOCK", 0.0, ["Malformed swarm result (not an object) — failing closed"], {}

    reasons = result.get("reasons", [])
    if not isinstance(reasons, list):
        reasons = [str(reasons)]
    scores = result.get("scores", {})
    if not isinstance(scores, dict):
        scores = {}

    raw_score = result.get("composite_confidence_score")
    if (
        isinstance(raw_score, bool)
        or not isinstance(raw_score, (int, float))
        or not (0.0 <= float(raw_score) <= 1.0)
    ):
        return "BLOCK", 0.0, list(reasons) + ["Malformed composite score — failing closed"], scores
    score = float(raw_score)

    if result.get("llm_errors"):
        return "BLOCK", score, list(reasons) + ["LLM/BYOK errors recorded — failing closed"], scores
    if result.get("verdict") != "ALLOW" or score < confidence_threshold():
        return "BLOCK", score, list(reasons), scores
    return "ALLOW", score, list(reasons), scores
